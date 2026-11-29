use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crc32fast::Hasher as Crc32Hasher;
use md5::Md5;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::error::{CoreError, CoreResult};
use crate::models::{Download, DownloadStatus};

const MAX_CHECKSUM_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HASH_READ_BUF_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumKind {
    Sfv,
    Md5,
    Sha256,
}

impl ChecksumKind {
    pub fn from_filename(filename: &str) -> Option<Self> {
        let lower = filename.trim().to_ascii_lowercase();
        if lower.ends_with(".sfv") {
            Some(Self::Sfv)
        } else if lower.ends_with(".md5") {
            Some(Self::Md5)
        } else if lower.ends_with(".sha256") || lower.ends_with(".sha256sum") {
            Some(Self::Sha256)
        } else {
            None
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Sfv => "crc32",
            Self::Md5 => "md5",
            Self::Sha256 => "sha256",
        }
    }
}

pub fn is_checksum_file(filename: &str) -> bool {
    ChecksumKind::from_filename(filename).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumEntry {
    pub expected_hex: String,
    pub target_rel: String,
}

pub fn parse_checksum_file(kind: ChecksumKind, content: &str) -> Vec<ChecksumEntry> {
    let normalized = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut entries = Vec::new();

    for raw_line in normalized.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }

        match kind {
            ChecksumKind::Sfv => {
                if let Some((file_part, hex_part)) = rsplit_whitespace_once(line) {
                    let hex = hex_part.trim().to_ascii_lowercase();
                    let target = file_part.trim();
                    if hex.len() == 8
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        && !target.is_empty()
                    {
                        entries.push(ChecksumEntry {
                            expected_hex: hex,
                            target_rel: target.to_string(),
                        });
                    }
                }
            }
            ChecksumKind::Md5 | ChecksumKind::Sha256 => {
                let expected_len = if kind == ChecksumKind::Md5 { 32 } else { 64 };
                if let Some((target, hex)) = parse_bsd_checksum_line(line, expected_len) {
                    entries.push(ChecksumEntry {
                        expected_hex: hex,
                        target_rel: target,
                    });
                    continue;
                }

                if let Some((hex_part, file_part)) = split_whitespace_once(line) {
                    let hex = hex_part.trim().to_ascii_lowercase();
                    let target = file_part.trim().trim_start_matches('*').trim();
                    if hex.len() == expected_len
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        && !target.is_empty()
                    {
                        entries.push(ChecksumEntry {
                            expected_hex: hex,
                            target_rel: target.to_string(),
                        });
                    }
                }
            }
        }
    }

    entries
}

fn split_whitespace_once(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(char::is_whitespace)?;
    let left = &s[..idx];
    let right = s[idx..].trim_start();
    if left.is_empty() || right.is_empty() {
        None
    } else {
        Some((left, right))
    }
}

fn rsplit_whitespace_once(s: &str) -> Option<(&str, &str)> {
    let idx = s.rfind(char::is_whitespace)?;
    let left = s[..idx].trim_end();
    let right = &s[idx + 1..];
    if left.is_empty() || right.is_empty() {
        None
    } else {
        Some((left, right))
    }
}

fn parse_bsd_checksum_line(line: &str, expected_len: usize) -> Option<(String, String)> {
    let open = line.find('(')?;
    let close = line.rfind(") = ")?;
    if close <= open + 1 {
        return None;
    }
    let algo = line[..open].trim().to_ascii_uppercase();
    if !matches!(algo.as_str(), "MD5" | "SHA256" | "SHA2-256") {
        return None;
    }
    let target = line[open + 1..close].trim();
    let hex = line[close + 4..].trim().to_ascii_lowercase();
    if hex.len() == expected_len && hex.bytes().all(|b| b.is_ascii_hexdigit()) && !target.is_empty()
    {
        Some((target.to_string(), hex))
    } else {
        None
    }
}

pub fn resolve_safe_target(base_dir: &Path, raw_rel: &str) -> Option<PathBuf> {
    let mut cleaned = raw_rel.trim().replace('\\', "/");
    while let Some(stripped) = cleaned.strip_prefix("./") {
        cleaned = stripped.to_string();
    }
    if cleaned.is_empty() {
        return None;
    }

    let rel_path = Path::new(&cleaned);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    let joined = base_dir.join(rel_path);
    if let (Ok(base_canon), Ok(target_canon)) = (
        std::fs::canonicalize(base_dir),
        std::fs::canonicalize(&joined),
    ) {
        if !target_canon.starts_with(&base_canon) {
            return None;
        }
    }
    Some(joined)
}

pub async fn compute_file_digest(path: &Path, kind: ChecksumKind) -> CoreResult<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut buf = vec![0u8; HASH_READ_BUF_BYTES];

    match kind {
        ChecksumKind::Sfv => {
            let mut hasher = Crc32Hasher::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(format!("{:08x}", hasher.finalize()))
        }
        ChecksumKind::Md5 => {
            let mut hasher = Md5::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(bytes_to_lower_hex(&hasher.finalize()))
        }
        ChecksumKind::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(bytes_to_lower_hex(&hasher.finalize()))
        }
    }
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct PackageChecksumOutcome {
    pub has_checksum_files: bool,
    pub all_passed: bool,
    pub per_download_status: HashMap<String, String>,
    pub per_download_error: HashMap<String, String>,
    pub summary_error: Option<String>,
}

pub async fn verify_package_checksums(
    save_dir: &Path,
    downloads: &[Download],
) -> PackageChecksumOutcome {
    let checksum_dls: Vec<&Download> = downloads
        .iter()
        .filter(|d| {
            !d.disabled
                && matches!(
                    d.status,
                    DownloadStatus::Completed | DownloadStatus::Extracted
                )
                && ChecksumKind::from_filename(&d.filename).is_some()
        })
        .collect();

    if checksum_dls.is_empty() {
        return PackageChecksumOutcome {
            has_checksum_files: false,
            all_passed: true,
            ..Default::default()
        };
    }

    let mut target_by_name: HashMap<String, &Download> = HashMap::new();
    for dl in downloads {
        if !dl.disabled {
            target_by_name.insert(dl.filename.to_ascii_lowercase(), dl);
        }
    }

    let mut outcome = PackageChecksumOutcome {
        has_checksum_files: true,
        all_passed: true,
        ..Default::default()
    };

    for cs_dl in checksum_dls {
        let Some(kind) = ChecksumKind::from_filename(&cs_dl.filename) else {
            continue;
        };
        let cs_path = save_dir.join(&cs_dl.filename);
        let content = match read_checksum_text(&cs_path).await {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("failed reading {}: {err}", cs_dl.filename);
                outcome.all_passed = false;
                outcome
                    .per_download_status
                    .insert(cs_dl.id.clone(), format!("failed: {msg}"));
                outcome
                    .per_download_error
                    .insert(cs_dl.id.clone(), msg.clone());
                if outcome.summary_error.is_none() {
                    outcome.summary_error = Some(msg);
                }
                continue;
            }
        };

        let entries = parse_checksum_file(kind, &content);
        if entries.is_empty() {
            let msg = format!("no valid {} entries in {}", kind.label(), cs_dl.filename);
            outcome.all_passed = false;
            outcome
                .per_download_status
                .insert(cs_dl.id.clone(), format!("failed: {msg}"));
            outcome
                .per_download_error
                .insert(cs_dl.id.clone(), msg.clone());
            if outcome.summary_error.is_none() {
                outcome.summary_error = Some(msg);
            }
            continue;
        }

        let mut verified_count = 0usize;
        let mut first_fail: Option<String> = None;

        for entry in &entries {
            let Some(target_path) = resolve_safe_target(save_dir, &entry.target_rel) else {
                let msg = format!("unsafe target path '{}'", entry.target_rel);
                outcome.all_passed = false;
                if first_fail.is_none() {
                    first_fail = Some(msg);
                }
                continue;
            };

            let target_key = Path::new(&entry.target_rel)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&entry.target_rel)
                .to_ascii_lowercase();
            let matching_target_dl = target_by_name.get(&target_key).copied();

            let actual = match compute_file_digest(&target_path, kind).await {
                Ok(h) => h,
                Err(err) => {
                    let msg = format!(
                        "{}: unavailable ({err})",
                        Path::new(&entry.target_rel)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&entry.target_rel)
                    );
                    outcome.all_passed = false;
                    if let Some(tdl) = matching_target_dl {
                        outcome
                            .per_download_status
                            .insert(tdl.id.clone(), format!("failed: {msg}"));
                        outcome
                            .per_download_error
                            .insert(tdl.id.clone(), msg.clone());
                    }
                    if first_fail.is_none() {
                        first_fail = Some(msg);
                    }
                    continue;
                }
            };

            if actual == entry.expected_hex {
                verified_count += 1;
                if let Some(tdl) = matching_target_dl {
                    outcome
                        .per_download_status
                        .insert(tdl.id.clone(), format!("passed ({})", kind.label()));
                }
            } else {
                let msg = format!(
                    "{} ({} mismatch: expected {}, got {})",
                    entry.target_rel,
                    kind.label(),
                    entry.expected_hex,
                    actual
                );
                outcome.all_passed = false;
                if let Some(tdl) = matching_target_dl {
                    outcome
                        .per_download_status
                        .insert(tdl.id.clone(), format!("failed: {msg}"));
                    outcome
                        .per_download_error
                        .insert(tdl.id.clone(), msg.clone());
                }
                if first_fail.is_none() {
                    first_fail = Some(msg);
                }
            }
        }

        if let Some(err_msg) = first_fail {
            outcome
                .per_download_status
                .insert(cs_dl.id.clone(), format!("failed: {err_msg}"));
            outcome
                .per_download_error
                .insert(cs_dl.id.clone(), err_msg.clone());
            if outcome.summary_error.is_none() {
                outcome.summary_error = Some(err_msg);
            }
        } else {
            outcome.per_download_status.insert(
                cs_dl.id.clone(),
                format!("passed ({verified_count}/{} verified)", entries.len()),
            );
        }
    }

    outcome
}

async fn read_checksum_text(path: &Path) -> CoreResult<String> {
    let meta = tokio::fs::metadata(path).await?;
    if meta.len() > MAX_CHECKSUM_FILE_BYTES {
        return Err(CoreError::InvalidInput(
            "checksum file exceeded 4 MiB safety limit".to_string(),
        ));
    }
    Ok(tokio::fs::read_to_string(path).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DownloadPriority, DownloadStatus};

    fn dummy_download(id: &str, pkg: &str, filename: &str) -> Download {
        Download {
            id: id.to_string(),
            package_id: pkg.to_string(),
            url: format!("https://example.org/{filename}"),
            source_url: None,
            filename: filename.to_string(),
            total_bytes: None,
            downloaded_bytes: 0,
            status: DownloadStatus::Completed,
            supports_range: true,
            error: None,
            checksum_status: None,
            created_at: 0,
            headers: None,
            is_media: false,
            media_formats: Vec::new(),
            selected_format: None,
            auto_extract: true,
            priority: DownloadPriority::Normal,
            disabled: false,
            mirrors: Vec::new(),
        }
    }

    #[test]
    fn parses_sfv_md5_sha256_and_rejects_traversal() {
        let sfv = parse_checksum_file(
            ChecksumKind::Sfv,
            "; Generated\nGame Part 01.rar DeadBeef\nbadline\n",
        );
        assert_eq!(sfv.len(), 1);
        assert_eq!(sfv[0].target_rel, "Game Part 01.rar");
        assert_eq!(sfv[0].expected_hex, "deadbeef");

        let sha = parse_checksum_file(
            ChecksumKind::Sha256,
            &format!(
                "# sha256\n{}  *release.7z\nSHA256 (bsd.zip) = {}\n",
                "a".repeat(64),
                "B".repeat(64)
            ),
        );
        assert_eq!(sha.len(), 2);
        assert_eq!(sha[0].target_rel, "release.7z");
        assert_eq!(sha[0].expected_hex, "a".repeat(64));
        assert_eq!(sha[1].target_rel, "bsd.zip");
        assert_eq!(sha[1].expected_hex, "b".repeat(64));

        assert!(resolve_safe_target(Path::new("."), "../etc/passwd").is_none());
        assert!(resolve_safe_target(Path::new("."), "/abs/file").is_none());
    }

    #[tokio::test]
    async fn verifies_sfv_and_sha256_valid_and_corrupted_files() {
        let dir = std::env::temp_dir().join(format!("winchr_cs_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let payload = b"hello winchr checksum payload";
        std::fs::write(dir.join("data.bin"), payload).unwrap();

        let crc = compute_file_digest(&dir.join("data.bin"), ChecksumKind::Sfv)
            .await
            .unwrap();
        let sha = compute_file_digest(&dir.join("data.bin"), ChecksumKind::Sha256)
            .await
            .unwrap();

        std::fs::write(dir.join("check.sfv"), format!("data.bin {crc}\n")).unwrap();
        std::fs::write(dir.join("check.sha256"), format!("{sha}  data.bin\n")).unwrap();

        let dls = vec![
            dummy_download("d1", "p1", "data.bin"),
            dummy_download("d2", "p1", "check.sfv"),
            dummy_download("d3", "p1", "check.sha256"),
        ];
        let ok = verify_package_checksums(&dir, &dls).await;
        assert!(ok.has_checksum_files);
        assert!(ok.all_passed);
        assert!(ok.per_download_status["d2"].starts_with("passed"));
        assert!(ok.per_download_status["d3"].starts_with("passed"));

        // Corrupt target file and re-verify
        std::fs::write(dir.join("data.bin"), b"corrupted!").unwrap();
        let bad = verify_package_checksums(&dir, &dls).await;
        assert!(!bad.all_passed);
        assert!(bad.per_download_status["d1"].starts_with("failed:"));
        assert!(bad.per_download_status["d2"].starts_with("failed:"));
        assert!(bad.per_download_status["d3"].starts_with("failed:"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
