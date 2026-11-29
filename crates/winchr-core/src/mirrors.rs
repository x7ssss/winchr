use url::Url;

use crate::models::{MirrorEntry, ProbedUrl};

const KNOWN_HOSTER_WORDS: &[&str] = &[
    "1fichier",
    "rapidgator",
    "nitroflare",
    "ddownload",
    "katfile",
    "turbobit",
    "uploaded",
    "uploadgig",
    "keep2share",
    "filejoker",
    "mediafire",
    "pixeldrain",
    "gofile",
    "mixdrop",
    "sendcm",
    "filefactory",
    "hexupload",
    "fikper",
    "tezfiles",
    "daofile",
    "anonfiles",
    "krakenfiles",
    "buzzheavier",
    "vikingfile",
    "mirror",
];

const BRACKET_ONLY_HOSTER_WORDS: &[&str] = &["mega", "rg", "k2s", "ddl", "ul", "nf", "bunkr"];

const HOSTER_TLDS: &[&str] = &[
    "com", "net", "org", "to", "io", "cc", "me", "co", "sx", "nz", "pw", "tv", "bz",
];

/// Normalizes a filename for fuzzy mirror comparison across hosters:
/// - case-insensitive
/// - collapses `.`, `_`, `-`, `+`, whitespace, and brackets into uniform spaces
/// - strips common hoster-injected bracket tags / prefix / suffix markers
/// - normalizes `part01` / `part 01` / `part_01` -> `part1` while preserving part number distinction
/// - preserves extension (so `.rar` != `.zip` and `.001` != `.002`)
pub fn normalize_filename_for_mirror(filename: &str) -> String {
    let base = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .trim();
    if base.is_empty() {
        return String::new();
    }

    let (raw_stem, raw_ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.trim().is_empty() && !e.trim().is_empty() => (s, Some(e)),
        _ => (base, None),
    };

    let lowered = raw_stem.to_lowercase();
    let without_brackets = strip_hoster_bracket_groups(&lowered);

    let mut tokens: Vec<String> = without_brackets
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '.' | '_' | '-' | '+' | '[' | ']' | '(' | ')')
        })
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();

    strip_leading_hoster_tokens(&mut tokens);
    strip_trailing_hoster_tokens(&mut tokens);

    let collapsed = collapse_part_tokens(tokens);
    let stem = collapsed.join(" ");

    match raw_ext
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty())
    {
        Some(ext) if !stem.is_empty() => format!("{stem}.{ext}"),
        Some(ext) => ext,
        None => stem,
    }
}

fn strip_hoster_bracket_groups(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let open = chars[i];
        if open == '[' || open == '(' {
            let close = if open == '[' { ']' } else { ')' };
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == close) {
                let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                if is_bracket_hoster_tag(&inner) {
                    out.push(' ');
                    i = i + 1 + rel_end + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    out
}

fn is_bracket_hoster_tag(inner: &str) -> bool {
    let parts: Vec<&str> = inner
        .split(|c: char| c.is_whitespace() || matches!(c, '.' | '_' | '-' | ':'))
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return true;
    }
    let first = parts[0];
    let is_hoster = is_any_hoster_word(first, true)
        || (first.starts_with("mirror") && first[6..].chars().all(|c| c.is_ascii_digit()));
    if !is_hoster {
        return false;
    }
    if parts.len() == 1 {
        return true;
    }
    if parts.len() == 2 {
        return HOSTER_TLDS.contains(&parts[1]) || parts[1].chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn is_any_hoster_word(word: &str, allow_short_bracket_alias: bool) -> bool {
    if KNOWN_HOSTER_WORDS.contains(&word) {
        return true;
    }
    if allow_short_bracket_alias && BRACKET_ONLY_HOSTER_WORDS.contains(&word) {
        return true;
    }
    if let Some(rest) = word.strip_prefix("mirror") {
        return rest.is_empty() || rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn strip_leading_hoster_tokens(tokens: &mut Vec<String>) {
    loop {
        if tokens.len() >= 3
            && is_any_hoster_word(&tokens[0], true)
            && HOSTER_TLDS.contains(&tokens[1].as_str())
        {
            tokens.drain(0..2);
            continue;
        }
        if tokens.len() >= 2 && is_any_hoster_word(&tokens[0], false) {
            tokens.remove(0);
            continue;
        }
        break;
    }
}

fn strip_trailing_hoster_tokens(tokens: &mut Vec<String>) {
    loop {
        let len = tokens.len();
        if len >= 3
            && is_any_hoster_word(&tokens[len - 2], true)
            && HOSTER_TLDS.contains(&tokens[len - 1].as_str())
        {
            tokens.truncate(len - 2);
            continue;
        }
        if len >= 2 && is_any_hoster_word(&tokens[len - 1], false) {
            tokens.pop();
            continue;
        }
        break;
    }
}

fn collapse_part_tokens(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;

    while i < tokens.len() {
        let tok = &tokens[i];
        if (tok == "part" || tok == "pt")
            && i + 1 < tokens.len()
            && tokens[i + 1].chars().all(|c| c.is_ascii_digit())
        {
            let trimmed_num = trim_leading_zeros(&tokens[i + 1]);
            out.push(format!("{tok}{trimmed_num}"));
            i += 2;
            continue;
        }

        if let Some(num) = tok.strip_prefix("part") {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                out.push(format!("part{}", trim_leading_zeros(num)));
                i += 1;
                continue;
            }
        }
        if let Some(num) = tok.strip_prefix("pt") {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                out.push(format!("pt{}", trim_leading_zeros(num)));
                i += 1;
                continue;
            }
        }

        out.push(tok.clone());
        i += 1;
    }

    out
}

fn trim_leading_zeros(digits: &str) -> &str {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        "0"
    } else {
        trimmed
    }
}

pub fn is_generic_filename(normalized: &str) -> bool {
    matches!(
        normalized,
        "" | "download.bin" | "invalid url" | "invalid_url" | "index.html" | "file"
    )
}

pub fn extract_mirror_host(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    let mut norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(port) = parsed.port() {
        return format!("{norm}:{port}");
    }
    if let Some(stripped) = norm.strip_prefix("www.") {
        if !stripped.is_empty() {
            norm = stripped.to_string();
        }
    }
    norm
}

/// Returns true if sizes match within 1% when both sizes are known,
/// or if either size is unknown (`None`).
pub fn sizes_match_within_tolerance(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(sa), Some(sb)) => {
            if sa == sb {
                return true;
            }
            if sa == 0 || sb == 0 {
                return false;
            }
            let max_s = sa.max(sb) as u128;
            let diff = sa.abs_diff(sb) as u128;
            diff * 100 <= max_s
        }
        _ => true,
    }
}

pub fn probed_to_mirror_entry(probed: &ProbedUrl, active: bool) -> MirrorEntry {
    let source = probed
        .source_url
        .clone()
        .unwrap_or_else(|| probed.url.clone());
    let resolved_url = if source != probed.url || probed.online {
        Some(probed.url.clone())
    } else {
        None
    };
    let host = extract_mirror_host(&source);
    MirrorEntry {
        url: source,
        resolved_url,
        host,
        filename: Some(probed.filename.clone()),
        total_bytes: probed.total_bytes,
        supports_range: probed.supports_range,
        online: probed.online,
        error: probed.error.clone(),
        headers: probed.headers.clone(),
        active,
    }
}

struct MirrorGroup {
    norm_name: String,
    hosts: Vec<String>,
    candidates: Vec<ProbedUrl>,
}

/// Collapses probed items that represent the same file (matching normalized filename,
/// file size within 1% if both are known, and distinct hosts) into a single primary
/// `ProbedUrl` carrying all candidates in `mirrors`.
pub fn collapse_probed_mirrors(probed: Vec<ProbedUrl>) -> Vec<ProbedUrl> {
    let mut groups: Vec<MirrorGroup> = Vec::new();

    for item in probed {
        let norm = normalize_filename_for_mirror(&item.filename);
        let source_or_url = item.source_url.as_deref().unwrap_or(&item.url);
        let host = extract_mirror_host(source_or_url);

        if !item.is_media && !is_generic_filename(&norm) && !host.is_empty() {
            if let Some(group) = groups.iter_mut().find(|g| {
                g.norm_name == norm
                    && !g.hosts.iter().any(|h| h == &host)
                    && g.candidates.iter().all(|existing| {
                        sizes_match_within_tolerance(existing.total_bytes, item.total_bytes)
                    })
            }) {
                group.hosts.push(host);
                group.candidates.push(item);
                continue;
            }
        }

        groups.push(MirrorGroup {
            norm_name: norm,
            hosts: if host.is_empty() {
                Vec::new()
            } else {
                vec![host]
            },
            candidates: vec![item],
        });
    }

    let mut out = Vec::with_capacity(groups.len());
    for mut group in groups {
        if group.candidates.len() == 1 {
            out.push(group.candidates.remove(0));
            continue;
        }

        let primary_idx = group.candidates.iter().position(|c| c.online).unwrap_or(0);
        let mut primary = group.candidates.remove(primary_idx);

        let mut mirrors = Vec::with_capacity(group.candidates.len() + 1);
        mirrors.push(probed_to_mirror_entry(&primary, true));
        for backup in &group.candidates {
            mirrors.push(probed_to_mirror_entry(backup, false));
        }

        primary.mirrors = mirrors;
        out.push(primary);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_probe(url: &str, filename: &str, total_bytes: Option<u64>, online: bool) -> ProbedUrl {
        ProbedUrl {
            url: url.to_string(),
            source_url: Some(url.to_string()),
            filename: filename.to_string(),
            total_bytes,
            supports_range: true,
            online,
            error: if online {
                None
            } else {
                Some("HTTP 404".to_string())
            },
            debrid_failed: false,
            headers: None,
            is_media: false,
            media_formats: Vec::new(),
            selected_format: None,
            mirrors: Vec::new(),
        }
    }

    #[test]
    fn normalizes_fuzzy_filenames_and_preserves_distinct_parts() {
        assert_eq!(
            normalize_filename_for_mirror("Game.Part01.rar"),
            "game part1.rar"
        );
        assert_eq!(
            normalize_filename_for_mirror("Game_Part01.rar"),
            "game part1.rar"
        );
        assert_eq!(
            normalize_filename_for_mirror("game-part-01.rar"),
            "game part1.rar"
        );
        assert_eq!(
            normalize_filename_for_mirror("[1fichier.com]_Game.Part01.rar"),
            "game part1.rar"
        );
        assert_eq!(
            normalize_filename_for_mirror("Game.Part01-rapidgator.net.rar"),
            "game part1.rar"
        );
        assert_eq!(
            normalize_filename_for_mirror("1fichier_Game_Part1.rar"),
            "game part1.rar"
        );

        assert_ne!(
            normalize_filename_for_mirror("Game.Part01.rar"),
            normalize_filename_for_mirror("Game.Part02.rar")
        );
        assert_ne!(
            normalize_filename_for_mirror("Game.Part01.rar"),
            normalize_filename_for_mirror("Game.Part10.rar")
        );
        assert_ne!(
            normalize_filename_for_mirror("Game.Part01.rar"),
            normalize_filename_for_mirror("Game.Part01.zip")
        );
        assert_ne!(
            normalize_filename_for_mirror("Archive.7z.001"),
            normalize_filename_for_mirror("Archive.7z.002")
        );
        assert_eq!(
            normalize_filename_for_mirror("Mega.Man.zip"),
            "mega man.zip"
        );
    }

    #[test]
    fn enforces_one_percent_size_tolerance() {
        assert!(sizes_match_within_tolerance(Some(1000), Some(1000)));
        assert!(sizes_match_within_tolerance(Some(1000), Some(1010))); // 0.99%
        assert!(!sizes_match_within_tolerance(Some(1000), Some(1020))); // 1.96%
        assert!(sizes_match_within_tolerance(Some(1000), None));
        assert!(sizes_match_within_tolerance(None, None));
        assert!(!sizes_match_within_tolerance(Some(0), Some(100)));
    }

    #[test]
    fn collapses_different_host_mirrors_and_keeps_parts_and_same_host_separate() {
        let items = vec![
            mk_probe(
                "https://1fichier.com/?abc",
                "Game.Part01.rar",
                Some(100_000),
                true,
            ),
            mk_probe(
                "https://rapidgator.net/file/def/Game_Part01.rar",
                "Game_Part01.rar",
                Some(100_500), // 0.5% within 1%
                true,
            ),
            mk_probe(
                "https://nitroflare.com/view/ghi/Game-Part-01.rar",
                "[nitroflare]_Game.Part01.rar",
                Some(150_000), // >1% size mismatch -> separate!
                true,
            ),
            mk_probe(
                "https://1fichier.com/?part2",
                "Game.Part02.rar",
                Some(100_000),
                true,
            ),
            mk_probe(
                "https://1fichier.com/?dup_same_host",
                "Game.Part01.rar",
                Some(100_000),
                true,
            ),
        ];

        let collapsed = collapse_probed_mirrors(items);
        assert_eq!(collapsed.len(), 4);

        assert_eq!(collapsed[0].mirrors.len(), 2);
        assert_eq!(collapsed[0].mirrors[0].host, "1fichier.com");
        assert!(collapsed[0].mirrors[0].active);
        assert_eq!(collapsed[0].mirrors[1].host, "rapidgator.net");
        assert!(!collapsed[0].mirrors[1].active);

        assert!(collapsed[1].mirrors.is_empty()); // nitroflare >1% size diff
        assert!(collapsed[2].mirrors.is_empty()); // Part02
        assert!(collapsed[3].mirrors.is_empty()); // same host 1fichier.com
    }

    #[test]
    fn prefers_online_candidate_as_primary_mirror() {
        let items = vec![
            mk_probe(
                "https://1fichier.com/?dead",
                "Game.Part01.rar",
                Some(1024),
                false,
            ),
            mk_probe(
                "https://rapidgator.net/file/ok",
                "Game_Part01.rar",
                Some(1024),
                true,
            ),
        ];

        let collapsed = collapse_probed_mirrors(items);
        assert_eq!(collapsed.len(), 1);
        assert!(collapsed[0].online);
        assert_eq!(collapsed[0].url, "https://rapidgator.net/file/ok");
        assert_eq!(collapsed[0].mirrors.len(), 2);
        assert!(collapsed[0].mirrors[0].active);
        assert_eq!(collapsed[0].mirrors[0].host, "rapidgator.net");
        assert!(!collapsed[0].mirrors[1].active);
        assert_eq!(collapsed[0].mirrors[1].host, "1fichier.com");
    }
}
