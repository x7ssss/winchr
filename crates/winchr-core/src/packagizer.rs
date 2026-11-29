use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{CoreError, CoreResult};
use crate::grabber::sanitize_filename;
use crate::models::DownloadPriority;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RuleConditions {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub extension: Option<String>,
    #[serde(default)]
    pub min_size_bytes: Option<u64>,
    #[serde(default)]
    pub max_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RuleActions {
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub save_dir: Option<String>,
    #[serde(default)]
    pub auto_extract: Option<bool>,
    #[serde(default)]
    pub priority: Option<DownloadPriority>,
    #[serde(default)]
    pub disable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagizerRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub stop_on_match: bool,
    #[serde(default)]
    pub conditions: RuleConditions,
    #[serde(default)]
    pub actions: RuleActions,
    pub created_at: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PackagizerRuleInput {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub stop_on_match: bool,
    #[serde(default)]
    pub conditions: RuleConditions,
    #[serde(default)]
    pub actions: RuleActions,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagizerEvaluation {
    pub url: String,
    pub matched_rule_ids: Vec<String>,
    pub matched_rule_names: Vec<String>,
    pub package_name: String,
    pub filename: String,
    pub save_dir: String,
    pub auto_extract: bool,
    pub priority: DownloadPriority,
    pub disabled: bool,
}

pub fn validate_rule_input(input: &PackagizerRuleInput) -> CoreResult<()> {
    if input.name.trim().is_empty() {
        return Err(CoreError::InvalidInput(
            "rule name cannot be empty".to_string(),
        ));
    }

    for (label, pattern, case_insensitive) in [
        ("url", input.conditions.url.as_deref(), false),
        ("host", input.conditions.host.as_deref(), true),
        ("filename", input.conditions.filename.as_deref(), false),
        ("extension", input.conditions.extension.as_deref(), true),
    ] {
        if let Some(pat) = pattern.map(str::trim).filter(|s| !s.is_empty()) {
            compile_regex(pat, case_insensitive).map_err(|e| {
                CoreError::InvalidInput(format!("invalid {label} regex '{pat}': {e}"))
            })?;
        }
    }

    if let (Some(min), Some(max)) = (
        input.conditions.min_size_bytes,
        input.conditions.max_size_bytes,
    ) {
        if min > max {
            return Err(CoreError::InvalidInput(
                "min_size_bytes cannot exceed max_size_bytes".to_string(),
            ));
        }
    }

    if let Some(ref save_dir) = input.actions.save_dir {
        let trimmed = save_dir.trim();
        if !trimmed.is_empty()
            && Path::new(trimmed)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(CoreError::InvalidInput(
                "rule action save_dir cannot contain '..'".to_string(),
            ));
        }
    }

    Ok(())
}

fn compile_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .build()
}

pub fn evaluate_rules(
    rules: &[PackagizerRule],
    url: &str,
    initial_filename: &str,
    initial_package_name: &str,
    default_save_dir: &str,
    total_bytes: Option<u64>,
) -> PackagizerEvaluation {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    evaluate_rules_at(
        rules,
        url,
        initial_filename,
        initial_package_name,
        default_save_dir,
        total_bytes,
        now_secs,
    )
}

/// Pure dry-run entry point for live rule testing in UI/API without initiating downloads.
pub fn test_rules(
    rules: &[PackagizerRule],
    sample_url: &str,
    sample_filename: Option<&str>,
    sample_size: Option<u64>,
    default_save_dir: &str,
) -> PackagizerEvaluation {
    let trimmed_url = sample_url.trim();
    let derived_filename = sample_filename
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_sample_filename(trimmed_url));
    let derived_package = Path::new(&derived_filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("package")
        .to_string();

    evaluate_rules(
        rules,
        trimmed_url,
        &derived_filename,
        &derived_package,
        default_save_dir,
        sample_size,
    )
}

pub(crate) fn evaluate_rules_at(
    rules: &[PackagizerRule],
    url: &str,
    initial_filename: &str,
    initial_package_name: &str,
    default_save_dir: &str,
    total_bytes: Option<u64>,
    now_unix_secs: i64,
) -> PackagizerEvaluation {
    let mut ordered: Vec<&PackagizerRule> = rules.iter().filter(|r| r.enabled).collect();
    ordered.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.created_at.cmp(&b.created_at))
    });

    let parsed_host = Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default();

    let mut cur_filename = if initial_filename.trim().is_empty() {
        derive_sample_filename(url)
    } else {
        initial_filename.to_string()
    };
    let mut cur_package = if initial_package_name.trim().is_empty() {
        "package".to_string()
    } else {
        initial_package_name.to_string()
    };
    let mut cur_save_dir = default_save_dir.to_string();
    let mut cur_auto_extract = true;
    let mut cur_priority = DownloadPriority::Normal;
    let mut cur_disabled = false;
    let mut matched_ids = Vec::new();
    let mut matched_names = Vec::new();
    let date_str = format_utc_date(now_unix_secs);

    for rule in ordered {
        let Some(captures) = match_conditions(
            &rule.conditions,
            url,
            &parsed_host,
            &cur_filename,
            total_bytes,
        ) else {
            continue;
        };

        matched_ids.push(rule.id.clone());
        matched_names.push(rule.name.clone());

        let snap_filename = cur_filename.clone();
        let snap_package = cur_package.clone();
        let (stem, ext) = split_filename_ext(&snap_filename);
        let ctx = PlaceholderContext {
            filename: &snap_filename,
            filename_no_ext: stem,
            ext,
            host: &parsed_host,
            package_name: &snap_package,
            date: &date_str,
            captures: &captures,
        };

        if let Some(ref tpl) = rule.actions.package_name {
            let expanded = expand_template(tpl, &ctx);
            let cleaned = sanitize_package_name(&expanded);
            if !cleaned.is_empty() {
                cur_package = cleaned;
            }
        }

        if let Some(ref tpl) = rule.actions.filename {
            let expanded = expand_template(tpl, &ctx);
            let cleaned = sanitize_filename(&expanded);
            if !cleaned.is_empty() {
                cur_filename = cleaned;
            }
        }

        if let Some(ref tpl) = rule.actions.save_dir {
            let expanded = expand_template(tpl, &ctx);
            let trimmed = expanded.trim();
            if !trimmed.is_empty()
                && !Path::new(trimmed)
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                cur_save_dir = trimmed.to_string();
            }
        }

        if let Some(auto_extract) = rule.actions.auto_extract {
            cur_auto_extract = auto_extract;
        }
        if let Some(priority) = rule.actions.priority {
            cur_priority = priority;
        }
        if let Some(disable) = rule.actions.disable {
            cur_disabled = disable;
        }

        if rule.stop_on_match {
            break;
        }
    }

    PackagizerEvaluation {
        url: url.to_string(),
        matched_rule_ids: matched_ids,
        matched_rule_names: matched_names,
        package_name: cur_package,
        filename: cur_filename,
        save_dir: cur_save_dir,
        auto_extract: cur_auto_extract,
        priority: cur_priority,
        disabled: cur_disabled,
    }
}

fn match_conditions(
    cond: &RuleConditions,
    url: &str,
    host: &str,
    filename: &str,
    total_bytes: Option<u64>,
) -> Option<Vec<String>> {
    if let Some(min) = cond.min_size_bytes {
        let actual = total_bytes?;
        if actual < min {
            return None;
        }
    }
    if let Some(max) = cond.max_size_bytes {
        let actual = total_bytes?;
        if actual > max {
            return None;
        }
    }

    let mut primary_captures: Option<Vec<String>> = None;
    let mut fallback_captures: Option<Vec<String>> = None;

    if let Some(pat) = cond.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let re = compile_regex(pat, false).ok()?;
        let caps = re.captures(url)?;
        let list = collect_captures(&caps);
        if list.len() > 1 {
            primary_captures = Some(list);
        } else {
            fallback_captures = Some(list);
        }
    }

    if let Some(pat) = cond
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let re = compile_regex(pat, false).ok()?;
        let caps = re.captures(filename)?;
        let list = collect_captures(&caps);
        if primary_captures.is_none() && list.len() > 1 {
            primary_captures = Some(list);
        } else if fallback_captures.is_none() {
            fallback_captures = Some(list);
        }
    }

    if let Some(pat) = cond
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let re = compile_regex(pat, true).ok()?;
        let caps = re.captures(host)?;
        let list = collect_captures(&caps);
        if primary_captures.is_none() && list.len() > 1 {
            primary_captures = Some(list);
        } else if fallback_captures.is_none() {
            fallback_captures = Some(list);
        }
    }

    if let Some(pat) = cond
        .extension
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (_, ext) = split_filename_ext(filename);
        let re = compile_regex(pat, true).ok()?;
        if !re.is_match(ext) {
            return None;
        }
    }

    Some(primary_captures.or(fallback_captures).unwrap_or_default())
}

fn collect_captures(caps: &regex::Captures<'_>) -> Vec<String> {
    (0..caps.len())
        .map(|i| {
            caps.get(i)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default()
        })
        .collect()
}

struct PlaceholderContext<'a> {
    filename: &'a str,
    filename_no_ext: &'a str,
    ext: &'a str,
    host: &'a str,
    package_name: &'a str,
    date: &'a str,
    captures: &'a [String],
}

fn expand_template(template: &str, ctx: &PlaceholderContext<'_>) -> String {
    let mut out = String::with_capacity(template.len());
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i] == '<' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '>') {
                let tag: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                let replacement = match tag.as_str() {
                    "filename" => Some(ctx.filename),
                    "filename_no_ext" => Some(ctx.filename_no_ext),
                    "ext" => Some(ctx.ext),
                    "host" => Some(ctx.host),
                    "package_name" => Some(ctx.package_name),
                    "date" => Some(ctx.date),
                    _ => None,
                };
                if let Some(val) = replacement {
                    out.push_str(val);
                    i += rel_end + 2;
                    continue;
                }
            }
        } else if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            let num_str: String = chars[i + 1..j].iter().collect();
            if let Ok(idx) = num_str.parse::<usize>() {
                if let Some(captured) = ctx.captures.get(idx) {
                    out.push_str(captured);
                }
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    out
}

fn split_filename_ext(filename: &str) -> (&str, &str) {
    let trimmed = filename.trim();
    match trimmed.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (trimmed, ""),
    }
}

fn sanitize_package_name(raw: &str) -> String {
    raw.trim()
        .replace("..", "_")
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn derive_sample_filename(url: &str) -> String {
    if let Ok(parsed) = Url::parse(url) {
        if let Some(seg) = parsed
            .path_segments()
            .and_then(|mut s| s.rfind(|p| !p.is_empty()))
        {
            let cleaned = sanitize_filename(seg);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
    }
    "download.bin".to_string()
}

pub(crate) fn format_utc_date(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packagizer_matches_regex_captures_placeholders_and_stop_on_match() {
        let rules = vec![
            PackagizerRule {
                id: "r1".to_string(),
                name: "Disabled rule".to_string(),
                enabled: false,
                priority: 200,
                stop_on_match: true,
                conditions: RuleConditions {
                    url: Some(".*".to_string()),
                    ..RuleConditions::default()
                },
                actions: RuleActions {
                    disable: Some(true),
                    ..RuleActions::default()
                },
                created_at: 1,
            },
            PackagizerRule {
                id: "r2".to_string(),
                name: "Series release rule".to_string(),
                enabled: true,
                priority: 100,
                stop_on_match: true,
                conditions: RuleConditions {
                    url: Some(
                        r"https://cdn\.example\.org/shows/([^/]+)/S(\d+)E(\d+)\.mkv$".to_string(),
                    ),
                    host: Some(r"^cdn\.example\.org$".to_string()),
                    extension: Some(r"^mkv$".to_string()),
                    min_size_bytes: Some(1_000),
                    ..RuleConditions::default()
                },
                actions: RuleActions {
                    package_name: Some("$1 - Season $2".to_string()),
                    filename: Some("<filename_no_ext>_Ep$3.<ext>".to_string()),
                    save_dir: Some("/downloads/<host>/<date>/<filename_no_ext>".to_string()),
                    auto_extract: Some(false),
                    priority: Some(DownloadPriority::High),
                    disable: Some(false),
                },
                created_at: 2,
            },
            PackagizerRule {
                id: "r3".to_string(),
                name: "Fallback lower priority".to_string(),
                enabled: true,
                priority: 10,
                stop_on_match: false,
                conditions: RuleConditions {
                    url: Some(".*".to_string()),
                    ..RuleConditions::default()
                },
                actions: RuleActions {
                    package_name: Some("SHOULD_NOT_RUN".to_string()),
                    disable: Some(true),
                    ..RuleActions::default()
                },
                created_at: 3,
            },
        ];

        // 2023-11-14 is unix_secs 1_700_000_000
        let eval = evaluate_rules_at(
            &rules,
            "https://cdn.example.org/shows/Andor/S01E06.mkv",
            "S01E06.mkv",
            "S01E06",
            "/downloads",
            Some(500_000_000),
            1_700_000_000,
        );

        assert_eq!(eval.matched_rule_ids, vec!["r2".to_string()]);
        assert_eq!(eval.package_name, "Andor - Season 01");
        assert_eq!(eval.filename, "S01E06_Ep06.mkv");
        assert_eq!(
            eval.save_dir,
            "/downloads/cdn.example.org/2023-11-14/S01E06"
        );
        assert!(!eval.auto_extract);
        assert_eq!(eval.priority, DownloadPriority::High);
        assert!(!eval.disabled);

        // When stop_on_match is false on r2 (size mismatch skips r2, falls through to r3)
        let small = evaluate_rules_at(
            &rules,
            "https://cdn.example.org/shows/Andor/S01E06.mkv",
            "S01E06.mkv",
            "S01E06",
            "/downloads",
            Some(50),
            1_700_000_000,
        );
        assert_eq!(small.matched_rule_ids, vec!["r3".to_string()]);
        assert_eq!(small.package_name, "SHOULD_NOT_RUN");
        assert!(small.disabled);
    }

    #[test]
    fn utc_date_formatting_handles_known_timestamps() {
        assert_eq!(format_utc_date(0), "1970-01-01");
        assert_eq!(format_utc_date(1_700_000_000), "2023-11-14");
    }
}
