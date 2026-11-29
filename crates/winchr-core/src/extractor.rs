use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::grabber::sanitize_filename;

const NON_EXTRACT_ZIP_EXTENSIONS: [&str; 6] = [".apk", ".jar", ".cbz", ".docx", ".xlsx", ".epub"];

const RAR_MAGIC: &[u8] = b"Rar!\x1a\x07";
const SEVENZ_MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    SevenZ,
    Rar,
    SplitNumeric,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitFormat {
    Archive(ArchiveKind),
    RawHJSplit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePart {
    pub group_key: String,
    pub part_number: u32,
    pub is_first_volume: bool,
    pub kind: ArchiveKind,
}

pub fn is_non_extract_zip_container(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    NON_EXTRACT_ZIP_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Inspects magic bytes of Volume 1 (`.001`) to decide between archive extraction vs raw HJSplit concatenation.
pub fn inspect_split_magic(bytes: &[u8], volume1_name: &str) -> SplitFormat {
    let lower = volume1_name.trim().to_ascii_lowercase();
    if let Some((stem, _ext)) = lower.rsplit_once('.') {
        if is_non_extract_zip_container(stem) {
            return SplitFormat::RawHJSplit;
        }
    }

    if bytes.starts_with(RAR_MAGIC) {
        SplitFormat::Archive(ArchiveKind::Rar)
    } else if bytes.starts_with(SEVENZ_MAGIC) {
        SplitFormat::Archive(ArchiveKind::SevenZ)
    } else if bytes.starts_with(ZIP_MAGIC) {
        SplitFormat::Archive(ArchiveKind::Zip)
    } else {
        SplitFormat::RawHJSplit
    }
}

pub async fn detect_split_volume_format(volume1_path: &Path) -> CoreResult<SplitFormat> {
    let mut file = tokio::fs::File::open(volume1_path).await?;
    let mut buf = [0u8; 16];
    let n = file.read(&mut buf).await?;
    let name = volume1_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    Ok(inspect_split_magic(&buf[..n], name))
}

/// Classifies supported archive and multi-part volume filenames.
///
/// Supported patterns:
/// - `.part1.rar`, `.part01.rar`, `.part2.rar`, ...
/// - `.rar`, `.r00`, `.r01`, ...
/// - `.zip`, `.z01`, `.z02`, ...
/// - `.7z`, `.7z.001`, `.001`, `.002`, ...
///
/// Explicitly skips ZIP-backed non-archive formats (`.apk`, `.jar`, `.cbz`, `.docx`, `.xlsx`, `.epub`).
pub fn classify_archive(filename: &str) -> Option<ArchivePart> {
    let lower = filename.trim().to_ascii_lowercase();
    if lower.is_empty() || is_non_extract_zip_container(&lower) {
        return None;
    }

    // 1. Modern RAR multi-part: <name>.part<digits>.rar
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some((base, part_str)) = stem.rsplit_once(".part") {
            if !base.is_empty()
                && !part_str.is_empty()
                && part_str.bytes().all(|b| b.is_ascii_digit())
            {
                let part_num = part_str.parse::<u32>().unwrap_or(0);
                return Some(ArchivePart {
                    group_key: format!("{base}.part.rar"),
                    part_number: part_num,
                    is_first_volume: part_num == 1,
                    kind: ArchiveKind::Rar,
                });
            }
        }
        if !stem.is_empty() {
            return Some(ArchivePart {
                group_key: format!("{stem}.rar_legacy"),
                part_number: 0,
                is_first_volume: true,
                kind: ArchiveKind::Rar,
            });
        }
    }

    // 2. Legacy RAR volumes: <name>.r00, <name>.r01, ...
    if let Some((base, ext)) = lower.rsplit_once('.') {
        if !base.is_empty()
            && ext.len() >= 3
            && ext.starts_with('r')
            && ext[1..].bytes().all(|b| b.is_ascii_digit())
        {
            let num = ext[1..].parse::<u32>().unwrap_or(0);
            return Some(ArchivePart {
                group_key: format!("{base}.rar_legacy"),
                part_number: num.saturating_add(1),
                is_first_volume: false,
                kind: ArchiveKind::Rar,
            });
        }
    }

    // 3. ZIP and split ZIP volumes: <name>.zip + <name>.z01, .z02, ...
    if let Some(base) = lower.strip_suffix(".zip") {
        if !base.is_empty() {
            return Some(ArchivePart {
                group_key: format!("{base}.zip_split"),
                part_number: u32::MAX,
                is_first_volume: true,
                kind: ArchiveKind::Zip,
            });
        }
    }
    if let Some((base, ext)) = lower.rsplit_once('.') {
        if !base.is_empty()
            && ext.len() >= 3
            && ext.starts_with('z')
            && ext[1..].bytes().all(|b| b.is_ascii_digit())
        {
            let num = ext[1..].parse::<u32>().unwrap_or(0);
            return Some(ArchivePart {
                group_key: format!("{base}.zip_split"),
                part_number: num,
                is_first_volume: false,
                kind: ArchiveKind::Zip,
            });
        }
    }

    // 4. 7z single archive
    if let Some(base) = lower.strip_suffix(".7z") {
        if !base.is_empty() {
            return Some(ArchivePart {
                group_key: format!("{base}.7z"),
                part_number: 1,
                is_first_volume: true,
                kind: ArchiveKind::SevenZ,
            });
        }
    }

    // 5. Split numeric volumes: <name>.001, <name>.7z.001, <name>.zip.001, ...
    if let Some((base, ext)) = lower.rsplit_once('.') {
        if !base.is_empty() && ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) {
            let num = ext.parse::<u32>().unwrap_or(0);
            return Some(ArchivePart {
                group_key: format!("{base}.split_num"),
                part_number: num,
                is_first_volume: num == 1,
                kind: ArchiveKind::SplitNumeric,
            });
        }
    }

    None
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ExtractorTool {
    SevenZip,
    Unrar,
}

struct ToolCandidate {
    bin: &'static str,
    tool: ExtractorTool,
}

fn candidate_tools(kind: ArchiveKind) -> Vec<ToolCandidate> {
    let mut out = vec![
        ToolCandidate {
            bin: "7z",
            tool: ExtractorTool::SevenZip,
        },
        ToolCandidate {
            bin: "7zz",
            tool: ExtractorTool::SevenZip,
        },
    ];

    #[cfg(windows)]
    {
        out.push(ToolCandidate {
            bin: r"C:\Program Files\7-Zip\7z.exe",
            tool: ExtractorTool::SevenZip,
        });
        out.push(ToolCandidate {
            bin: r"C:\Program Files (x86)\7-Zip\7z.exe",
            tool: ExtractorTool::SevenZip,
        });
    }

    if kind == ArchiveKind::Rar {
        out.push(ToolCandidate {
            bin: "unrar",
            tool: ExtractorTool::Unrar,
        });
        #[cfg(windows)]
        out.push(ToolCandidate {
            bin: r"C:\Program Files\WinRAR\UnRAR.exe",
            tool: ExtractorTool::Unrar,
        });
    }

    out
}

pub fn detect_archive_tools() -> (Option<String>, Option<String>) {
    let seven_zip = find_command_path(&[
        "7z",
        "7zz",
        #[cfg(windows)]
        r"C:\Program Files\7-Zip\7z.exe",
        #[cfg(windows)]
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ]);
    let unrar = find_command_path(&[
        "unrar",
        #[cfg(windows)]
        r"C:\Program Files\WinRAR\UnRAR.exe",
    ]);
    (seven_zip, unrar)
}

pub(crate) fn find_command_path(candidates: &[&str]) -> Option<String> {
    let path_var = std::env::var_os("PATH");
    for candidate in candidates {
        let p = Path::new(candidate);
        if p.components().count() > 1 || p.is_absolute() {
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
            continue;
        }
        if let Some(ref paths) = path_var {
            for dir in std::env::split_paths(paths) {
                let full = dir.join(candidate);
                if full.is_file() {
                    return Some(full.to_string_lossy().into_owned());
                }
                #[cfg(windows)]
                {
                    if !candidate.to_ascii_lowercase().ends_with(".exe") {
                        let exe = dir.join(format!("{candidate}.exe"));
                        if exe.is_file() {
                            return Some(exe.to_string_lossy().into_owned());
                        }
                    }
                }
            }
        }
    }
    None
}

struct StagingGuard {
    dir: PathBuf,
    active: bool,
}

impl StagingGuard {
    fn new(dir: PathBuf) -> Self {
        Self { dir, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

pub async fn extract_archive_with_passwords(
    archive_path: &Path,
    output_dir: &Path,
    kind: ArchiveKind,
    passwords: &[String],
) -> CoreResult<Option<String>> {
    extract_archive_with_parts(
        archive_path,
        &[archive_path.to_path_buf()],
        output_dir,
        kind,
        passwords,
    )
    .await
}

pub async fn extract_archive_with_parts(
    archive_path: &Path,
    ordered_parts: &[PathBuf],
    output_dir: &Path,
    kind: ArchiveKind,
    passwords: &[String],
) -> CoreResult<Option<String>> {
    if !tokio::fs::try_exists(archive_path).await.unwrap_or(false) {
        return Err(CoreError::Extraction(format!(
            "archive file not found: {}",
            archive_path.display()
        )));
    }

    if let Some(name) = archive_path.file_name().and_then(|s| s.to_str()) {
        if is_non_extract_zip_container(name) {
            return Ok(None);
        }
    }

    tokio::fs::create_dir_all(output_dir).await?;

    let effective_split = if kind == ArchiveKind::SplitNumeric {
        Some(detect_split_volume_format(archive_path).await?)
    } else {
        None
    };

    let staging_dir = output_dir.join(format!(".winchr_extract_{}", Uuid::new_v4()));
    if tokio::fs::try_exists(&staging_dir).await.unwrap_or(false) {
        let _ = tokio::fs::remove_dir_all(&staging_dir).await;
    }
    tokio::fs::create_dir_all(&staging_dir).await?;
    let mut staging_guard = StagingGuard::new(staging_dir.clone());

    let matched_password = match effective_split {
        Some(SplitFormat::RawHJSplit) => {
            concatenate_hjsplit_volumes(archive_path, ordered_parts, &staging_dir).await?;
            None
        }
        Some(SplitFormat::Archive(actual_kind)) => {
            run_archive_extract_loop(archive_path, &staging_dir, actual_kind, passwords).await?
        }
        None => run_archive_extract_loop(archive_path, &staging_dir, kind, passwords).await?,
    };

    if !dir_has_non_zero_output(&staging_dir).await? {
        return Err(CoreError::Extraction(
            "archive extraction produced empty or zero-byte output".to_string(),
        ));
    }

    move_dir_contents(&staging_dir, output_dir).await?;
    let _ = tokio::fs::remove_dir_all(&staging_dir).await;
    staging_guard.disarm();

    Ok(matched_password)
}

async fn run_archive_extract_loop(
    archive_path: &Path,
    staging_dir: &Path,
    kind: ArchiveKind,
    passwords: &[String],
) -> CoreResult<Option<String>> {
    let tools = candidate_tools(kind);
    let mut found_any_tool = false;
    let mut last_error: Option<String> = None;

    for candidate in tools {
        let first_attempt = run_extractor(
            candidate.bin,
            candidate.tool,
            archive_path,
            staging_dir,
            None,
        )
        .await;

        match first_attempt {
            Err(RunError::NotFound) => continue,
            Ok(()) => {
                info!(
                    "extracted {} using {}",
                    archive_path.display(),
                    candidate.bin
                );
                return Ok(None);
            }
            Err(RunError::Failed { exit_code, output }) => {
                found_any_tool = true;
                let needs_password = looks_like_password_error(&output);

                if needs_password && !passwords.is_empty() {
                    for pw in passwords {
                        reset_staging_dir(staging_dir).await?;
                        match run_extractor(
                            candidate.bin,
                            candidate.tool,
                            archive_path,
                            staging_dir,
                            Some(pw.as_str()),
                        )
                        .await
                        {
                            Ok(()) => {
                                info!(
                                    "extracted {} using {} with saved password",
                                    archive_path.display(),
                                    candidate.bin
                                );
                                return Ok(Some(pw.clone()));
                            }
                            Err(RunError::NotFound) => break,
                            Err(RunError::Failed { .. }) => continue,
                        }
                    }
                    last_error = Some(
                        "archive is password-protected and no saved password matched".to_string(),
                    );
                    continue;
                }

                let summary = summarize_tool_output(&output);
                last_error = Some(match exit_code {
                    Some(code) if !summary.is_empty() => {
                        format!("{} exited with {code}: {summary}", candidate.bin)
                    }
                    Some(code) => format!("{} exited with status {code}", candidate.bin),
                    None => format!("{} terminated abnormally", candidate.bin),
                });
                warn!(
                    "extraction attempt via {} failed for {}: {}",
                    candidate.bin,
                    archive_path.display(),
                    last_error.as_deref().unwrap_or("")
                );
            }
        }
    }

    if !found_any_tool {
        return Err(CoreError::Extraction(
            "no archive extractor executable found (checked 7z, 7zz, unrar)".to_string(),
        ));
    }

    Err(CoreError::Extraction(
        last_error.unwrap_or_else(|| "archive extraction failed".to_string()),
    ))
}

async fn reset_staging_dir(staging_dir: &Path) -> CoreResult<()> {
    if tokio::fs::try_exists(staging_dir).await.unwrap_or(false) {
        tokio::fs::remove_dir_all(staging_dir).await?;
    }
    tokio::fs::create_dir_all(staging_dir).await?;
    Ok(())
}

async fn concatenate_hjsplit_volumes(
    first_volume: &Path,
    ordered_parts: &[PathBuf],
    staging_dir: &Path,
) -> CoreResult<()> {
    let raw_name = first_volume
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CoreError::Extraction("invalid split volume filename".to_string()))?;

    let (stem, _) = raw_name
        .rsplit_once('.')
        .ok_or_else(|| CoreError::Extraction("missing numeric split extension".to_string()))?;

    let safe_name = sanitize_filename(stem);
    if safe_name.is_empty() {
        return Err(CoreError::Extraction(
            "could not determine safe rejoined filename from split volume".to_string(),
        ));
    }

    let mut parts: Vec<PathBuf> = ordered_parts.to_vec();
    if parts.is_empty() {
        parts.push(first_volume.to_path_buf());
    }

    let dest_file_path = staging_dir.join(&safe_name);
    let mut out = tokio::fs::File::create(&dest_file_path).await?;
    let mut buf = vec![0u8; 64 * 1024];

    for part in &parts {
        let mut src = tokio::fs::File::open(part).await?;
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).await?;
        }
    }

    out.flush().await?;
    out.sync_all().await?;
    info!(
        "concatenated {} HJSplit volume(s) into {}",
        parts.len(),
        safe_name
    );
    Ok(())
}

async fn dir_has_non_zero_output(dir: &Path) -> CoreResult<bool> {
    let mut stack = vec![dir.to_path_buf()];
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;

    while let Some(cur) = stack.pop() {
        let mut entries = tokio::fs::read_dir(&cur).await?;
        while let Some(entry) = entries.next_entry().await? {
            let meta = entry.metadata().await?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                file_count += 1;
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }

    Ok(file_count > 0 && total_bytes > 0)
}

async fn move_dir_contents(src_dir: &Path, dst_dir: &Path) -> CoreResult<()> {
    let mut stack = vec![(src_dir.to_path_buf(), dst_dir.to_path_buf())];

    while let Some((cur_src, cur_dst)) = stack.pop() {
        tokio::fs::create_dir_all(&cur_dst).await?;
        let mut entries = tokio::fs::read_dir(&cur_src).await?;
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let name_path = Path::new(&name);
            if name_path
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
            {
                return Err(CoreError::Extraction(
                    "unsafe path component encountered in extraction output".to_string(),
                ));
            }

            let src_path = entry.path();
            let dst_path = cur_dst.join(&name);
            let meta = tokio::fs::symlink_metadata(&src_path).await?;

            if meta.is_dir() {
                if !tokio::fs::try_exists(&dst_path).await.unwrap_or(false)
                    && tokio::fs::rename(&src_path, &dst_path).await.is_ok()
                {
                    continue;
                }
                stack.push((src_path, dst_path));
            } else if meta.is_file() {
                move_file_replace(&src_path, &dst_path).await?;
            }
        }
    }

    Ok(())
}

async fn move_file_replace(src: &Path, dst: &Path) -> CoreResult<()> {
    if tokio::fs::try_exists(dst).await.unwrap_or(false) {
        let _ = tokio::fs::remove_file(dst).await;
    }
    match tokio::fs::rename(src, dst).await {
        Ok(()) => Ok(()),
        Err(_) => {
            tokio::fs::copy(src, dst).await?;
            let _ = tokio::fs::remove_file(src).await;
            Ok(())
        }
    }
}

pub(crate) fn build_extractor_args(
    tool: ExtractorTool,
    archive_path: &Path,
    staging_dir: &Path,
    has_password: bool,
) -> Vec<OsString> {
    match tool {
        ExtractorTool::SevenZip => {
            let mut args = vec![OsString::from("x"), OsString::from("-y")];
            if !has_password {
                // Pass empty password on the initial pass so encrypted archives fail fast without
                // blocking; when supplying a password via piped stdin, omit `-p` because bare `-p`
                // forces an empty password in 7-Zip instead of prompting on stdin.
                args.push(OsString::from("-p"));
            }
            args.push(OsString::from(format!("-o{}", staging_dir.display())));
            args.push(archive_path.as_os_str().to_os_string());
            args
        }
        ExtractorTool::Unrar => {
            let mut args = vec![OsString::from("x"), OsString::from("-o+")];
            if has_password {
                args.push(OsString::from("-p"));
            } else {
                args.push(OsString::from("-p-"));
            }
            args.push(archive_path.as_os_str().to_os_string());
            args.push(staging_dir.as_os_str().to_os_string());
            args
        }
    }
}

enum RunError {
    NotFound,
    Failed {
        exit_code: Option<i32>,
        output: String,
    },
}

async fn run_extractor(
    bin: &str,
    tool: ExtractorTool,
    archive_path: &Path,
    staging_dir: &Path,
    password: Option<&str>,
) -> Result<(), RunError> {
    let args = build_extractor_args(tool, archive_path, staging_dir, password.is_some());
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if password.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(RunError::NotFound),
        Err(err) => {
            return Err(RunError::Failed {
                exit_code: None,
                output: err.to_string(),
            })
        }
    };

    if let Some(pw) = password {
        if let Some(mut stdin) = child.stdin.take() {
            let line = format!("{pw}\n");
            let _ = stdin.write_all(line.as_bytes()).await;
            let _ = stdin.flush().await;
            drop(stdin);
        }
    }

    let output = match child.wait_with_output().await {
        Ok(out) => out,
        Err(err) => {
            return Err(RunError::Failed {
                exit_code: None,
                output: err.to_string(),
            })
        }
    };

    if output.status.success() {
        return Ok(());
    }

    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
    }

    Err(RunError::Failed {
        exit_code: output.status.code(),
        output: combined,
    })
}

fn looks_like_password_error(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("wrong password")
        || lower.contains("incorrect password")
        || lower.contains("encrypted")
        || lower.contains("password")
}

fn summarize_tool_output(output: &str) -> String {
    output
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_single_and_multipart_archive_volumes() {
        let p1 = classify_archive("release.part1.rar").unwrap();
        assert!(p1.is_first_volume);
        assert_eq!(p1.part_number, 1);
        assert_eq!(p1.kind, ArchiveKind::Rar);

        let p01 = classify_archive("Release.Part01.RAR").unwrap();
        assert!(p01.is_first_volume);
        assert_eq!(p01.group_key, p1.group_key);

        let p2 = classify_archive("release.part02.rar").unwrap();
        assert!(!p2.is_first_volume);
        assert_eq!(p2.part_number, 2);
        assert_eq!(p2.group_key, p1.group_key);

        let n1 = classify_archive("backup.7z.001").unwrap();
        assert!(n1.is_first_volume);
        assert_eq!(n1.part_number, 1);
        assert_eq!(n1.kind, ArchiveKind::SplitNumeric);

        let n2 = classify_archive("backup.7z.002").unwrap();
        assert!(!n2.is_first_volume);
        assert_eq!(n2.group_key, n1.group_key);

        let raw_split = classify_archive("disk.001").unwrap();
        assert!(raw_split.is_first_volume);
        assert_eq!(raw_split.kind, ArchiveKind::SplitNumeric);

        let zip = classify_archive("bundle.zip").unwrap();
        assert!(zip.is_first_volume);
        assert_eq!(zip.kind, ArchiveKind::Zip);

        let z01 = classify_archive("bundle.z01").unwrap();
        assert!(!z01.is_first_volume);
        assert_eq!(z01.group_key, zip.group_key);

        let sz = classify_archive("pack.7z").unwrap();
        assert!(sz.is_first_volume);
        assert_eq!(sz.kind, ArchiveKind::SevenZ);

        let rar = classify_archive("old.rar").unwrap();
        assert!(rar.is_first_volume);
        let r00 = classify_archive("old.r00").unwrap();
        assert!(!r00.is_first_volume);
        assert_eq!(r00.group_key, rar.group_key);

        assert!(classify_archive("video.mp4").is_none());
        assert!(classify_archive("README.md").is_none());

        // Excluded ZIP-backed container formats must never be auto-extracted
        for non_archive in [
            "app.apk",
            "library.jar",
            "volume.cbz",
            "report.docx",
            "sheet.xlsx",
            "book.epub",
            "BOOK.EPUB",
        ] {
            assert!(
                classify_archive(non_archive).is_none(),
                "{non_archive} must not be classified for auto-extraction"
            );
        }
    }

    #[test]
    fn inspects_split_magic_bytes_for_archives_and_hjsplit() {
        assert_eq!(
            inspect_split_magic(b"Rar!\x1a\x07\x01\x00test", "set.001"),
            SplitFormat::Archive(ArchiveKind::Rar)
        );
        assert_eq!(
            inspect_split_magic(b"7z\xbc\xaf\x27\x1c\x00\x04test", "backup.001"),
            SplitFormat::Archive(ArchiveKind::SevenZ)
        );
        assert_eq!(
            inspect_split_magic(b"PK\x03\x04\x14\x00test", "split.zip.001"),
            SplitFormat::Archive(ArchiveKind::Zip)
        );
        assert_eq!(
            inspect_split_magic(b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81", "movie.mkv.001"),
            SplitFormat::RawHJSplit
        );
        // Split non-archive ZIP container should rejoin as RawHJSplit, never unpack XML/images
        assert_eq!(
            inspect_split_magic(b"PK\x03\x04\x14\x00test", "novel.epub.001"),
            SplitFormat::RawHJSplit
        );
        assert_eq!(
            inspect_split_magic(b"PK\x03\x04\x14\x00test", "comic.cbz.001"),
            SplitFormat::RawHJSplit
        );
    }

    #[test]
    fn extractor_cli_args_never_contain_passwords() {
        let secret = "SuperSecretArchivePassword42!";
        let archive = Path::new("/tmp/test.7z");
        let staging = Path::new("/tmp/.winchr_extract_abc");

        let sz_no_pw: Vec<String> =
            build_extractor_args(ExtractorTool::SevenZip, archive, staging, false)
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
        assert!(
            sz_no_pw.iter().any(|a| a == "-p"),
            "expected bare -p on unauthenticated 7z pass: {sz_no_pw:?}"
        );

        let sz_with_pw: Vec<String> =
            build_extractor_args(ExtractorTool::SevenZip, archive, staging, true)
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
        assert!(
            sz_with_pw.iter().all(|a| a != "-p" && !a.contains(secret)),
            "7z password pass must omit -p (stdin prompt) and never leak password: {sz_with_pw:?}"
        );

        let unrar_no_pw: Vec<String> =
            build_extractor_args(ExtractorTool::Unrar, archive, staging, false)
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
        assert!(
            unrar_no_pw.iter().any(|a| a == "-p-"),
            "expected -p- on unauthenticated unrar pass: {unrar_no_pw:?}"
        );

        let unrar_with_pw: Vec<String> =
            build_extractor_args(ExtractorTool::Unrar, archive, staging, true)
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
        assert!(
            unrar_with_pw.iter().any(|a| a == "-p"),
            "expected stdin password prompt flag -p for unrar: {unrar_with_pw:?}"
        );
        assert!(
            unrar_with_pw.iter().all(|a| !a.contains(secret)),
            "password must never appear in CLI arguments: {unrar_with_pw:?}"
        );
    }

    #[tokio::test]
    async fn joins_hjsplit_volumes_through_isolated_staging_dir() {
        let dir = std::env::temp_dir().join(format!("winchr_hjsplit_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let p1 = dir.join("film.bin.001");
        let p2 = dir.join("film.bin.002");
        let p3 = dir.join("film.bin.003");
        std::fs::write(&p1, b"HEADER-").unwrap();
        std::fs::write(&p2, b"MIDDLE-").unwrap();
        std::fs::write(&p3, b"END").unwrap();

        let matched = extract_archive_with_parts(
            &p1,
            &[p1.clone(), p2.clone(), p3.clone()],
            &dir,
            ArchiveKind::SplitNumeric,
            &[],
        )
        .await
        .unwrap();
        assert!(matched.is_none());

        let joined = std::fs::read(dir.join("film.bin")).unwrap();
        assert_eq!(joined, b"HEADER-MIDDLE-END");

        // Ensure isolated staging folder was cleaned up after atomic move
        let leftover_staging = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".winchr_extract_")
            });
        assert!(!leftover_staging);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
