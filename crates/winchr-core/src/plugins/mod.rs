use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::time::Duration;

use futures_util::StreamExt;
use mlua::{Lua, LuaOptions, LuaSerdeExt, StdLib, Table, Value};
use reqwest::header::{HeaderName, HeaderValue, CONTENT_LENGTH};
use scraper::{Html, Selector};
use tracing::{info, warn};
use url::Url;

use crate::debrid::host_matches;
use crate::error::{CoreError, CoreResult};
use crate::http::{HttpClient, HttpResponse};
use crate::models::PluginInfo;

const LUA_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PLUGIN_BYTES: usize = 256 * 1024;
const STARTER_MARKER_FILE: &str = ".starter_v030";
const BLOCKED_GLOBALS: [&str; 7] = [
    "os", "io", "package", "debug", "dofile", "loadfile", "require",
];

pub const BUILTIN_STARTER_PLUGINS: [(&str, &str); 5] = [
    ("gofile.lua", include_str!("../../../../plugins/gofile.lua")),
    (
        "pixeldrain.lua",
        include_str!("../../../../plugins/pixeldrain.lua"),
    ),
    (
        "buzzheavier.lua",
        include_str!("../../../../plugins/buzzheavier.lua"),
    ),
    (
        "fuckingfast.lua",
        include_str!("../../../../plugins/fuckingfast.lua"),
    ),
    (
        "mediafire.lua",
        include_str!("../../../../plugins/mediafire.lua"),
    ),
];

#[derive(Debug, Clone)]
pub struct ResolvedPluginLink {
    pub url: String,
    pub filename: Option<String>,
    pub headers: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone)]
struct PluginSpec {
    filename: String,
    name: String,
    version: Option<String>,
    domains: Vec<String>,
    domain_set: HashSet<String>,
    source: String,
}

pub struct PluginManager {
    plugins_dir: PathBuf,
    http_client: HttpClient,
    plugins: RwLock<Vec<PluginSpec>>,
}

impl PluginManager {
    pub fn load_from_dir(
        plugins_dir: impl AsRef<Path>,
        http_client: HttpClient,
    ) -> CoreResult<Self> {
        let manager = Self {
            plugins_dir: plugins_dir.as_ref().to_path_buf(),
            http_client,
            plugins: RwLock::new(Vec::new()),
        };
        if let Err(err) = manager.reload() {
            warn!(
                "failed initial plugin load from {}: {err}",
                manager.plugins_dir.display()
            );
        }
        Ok(manager)
    }

    pub fn reload(&self) -> CoreResult<usize> {
        if !self.plugins_dir.exists() {
            if let Ok(mut guard) = self.plugins.write() {
                guard.clear();
            }
            return Ok(0);
        }

        let mut paths = Vec::new();
        for entry in std::fs::read_dir(&self.plugins_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("lua"))
                    .unwrap_or(false)
            {
                paths.push(path);
            }
        }
        paths.sort();

        let mut loaded = Vec::new();
        for path in paths {
            let filename = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown.lua")
                .to_string();
            match std::fs::read_to_string(&path) {
                Ok(source) => match self.inspect_plugin(&filename, source) {
                    Ok(spec) => {
                        info!(
                            plugin = %spec.name,
                            file = %spec.filename,
                            domains = ?spec.domains,
                            "loaded Lua plugin"
                        );
                        loaded.push(spec);
                    }
                    Err(err) => {
                        warn!("skipping invalid Lua plugin {filename}: {err}");
                    }
                },
                Err(err) => {
                    warn!("failed reading Lua plugin {filename}: {err}");
                }
            }
        }

        let count = loaded.len();
        if let Ok(mut guard) = self.plugins.write() {
            *guard = loaded;
        }
        Ok(count)
    }

    fn inspect_plugin(&self, filename: &str, source: String) -> CoreResult<PluginSpec> {
        let lua = create_sandboxed_lua(self.http_client.clone())?;
        let plugin_tbl: Table = lua
            .load(&source)
            .set_name(filename)
            .eval()
            .map_err(|e| CoreError::Plugin(format!("eval error in {filename}: {e}")))?;

        let name: String = plugin_tbl
            .get::<Option<String>>("name")
            .map_err(|e| CoreError::Plugin(e.to_string()))?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::Plugin("plugin missing non-empty 'name'".to_string()))?;

        let version: Option<String> = plugin_tbl
            .get::<Option<String>>("version")
            .map_err(|e| CoreError::Plugin(e.to_string()))?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let domains_tbl: Table = plugin_tbl
            .get("domains")
            .map_err(|e| CoreError::Plugin(format!("plugin missing 'domains' array: {e}")))?;
        let mut domains = Vec::new();
        let mut domain_set = HashSet::new();
        for pair in domains_tbl.sequence_values::<String>() {
            let d = pair
                .map_err(|e| CoreError::Plugin(format!("invalid domain entry: {e}")))?
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if !d.is_empty() && domain_set.insert(d.clone()) {
                domains.push(d);
            }
        }
        if domains.is_empty() {
            return Err(CoreError::Plugin(
                "plugin 'domains' must contain at least one domain".to_string(),
            ));
        }

        let _resolve: mlua::Function = plugin_tbl
            .get("resolve")
            .map_err(|e| CoreError::Plugin(format!("plugin missing 'resolve' function: {e}")))?;

        Ok(PluginSpec {
            filename: filename.to_string(),
            name,
            version,
            domains,
            domain_set,
            source,
        })
    }

    pub fn list_plugins(&self) -> Vec<PluginInfo> {
        let Ok(guard) = self.plugins.read() else {
            return Vec::new();
        };
        guard
            .iter()
            .map(|p| PluginInfo {
                name: p.name.clone(),
                version: p.version.clone(),
                domains: p.domains.clone(),
                filename: p.filename.clone(),
            })
            .collect()
    }

    pub fn install_starter_plugins(&self) -> CoreResult<usize> {
        let marker = self.plugins_dir.join(STARTER_MARKER_FILE);
        if marker.exists() {
            return Ok(0);
        }

        std::fs::create_dir_all(&self.plugins_dir)?;
        let mut installed = 0usize;
        for (filename, content) in BUILTIN_STARTER_PLUGINS {
            let target = self.plugins_dir.join(filename);
            if !target.exists() {
                std::fs::write(&target, content)?;
                installed += 1;
            }
        }
        std::fs::write(&marker, "installed\n")?;
        let _ = self.reload()?;
        Ok(installed)
    }

    pub async fn install_from_url(&self, raw_url: &str) -> CoreResult<PluginInfo> {
        self.install_from_url_with_policy(raw_url, false).await
    }

    pub(crate) async fn install_from_url_with_policy(
        &self,
        raw_url: &str,
        allow_http_loopback: bool,
    ) -> CoreResult<PluginInfo> {
        let parsed = validate_plugin_install_url(raw_url, allow_http_loopback)?;
        let resp = self
            .http_client
            .get(parsed.clone())
            .without_cookies()
            .timeout(Duration::from_secs(20))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            return Err(CoreError::Protocol(format!(
                "plugin download returned HTTP {status}"
            )));
        }

        if let Some(len) = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        {
            if len > MAX_PLUGIN_BYTES {
                return Err(CoreError::InvalidInput(format!(
                    "plugin size ({len} bytes) exceeds 256 KiB limit"
                )));
            }
        }

        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > MAX_PLUGIN_BYTES {
                return Err(CoreError::InvalidInput(
                    "plugin download exceeded 256 KiB limit".to_string(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }

        let source = String::from_utf8(buf).map_err(|_| {
            CoreError::InvalidInput("plugin file must be valid UTF-8 Lua source".to_string())
        })?;
        let url_hint = parsed
            .path_segments()
            .and_then(|mut segs| segs.next_back())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.install_from_source(url_hint.as_deref(), source)
    }

    pub fn install_from_source(
        &self,
        filename_hint: Option<&str>,
        source: String,
    ) -> CoreResult<PluginInfo> {
        if source.len() > MAX_PLUGIN_BYTES {
            return Err(CoreError::InvalidInput(
                "plugin source exceeded 256 KiB limit".to_string(),
            ));
        }

        let spec = self.inspect_plugin("candidate.lua", source.clone())?;
        let final_filename = sanitize_plugin_filename(filename_hint, &spec.name)?;
        validate_plugin_filename(&final_filename)?;

        std::fs::create_dir_all(&self.plugins_dir)?;
        let target = self.plugins_dir.join(&final_filename);
        let temp = self.plugins_dir.join(format!(".{final_filename}.tmp"));
        std::fs::write(&temp, source.as_bytes())?;
        if let Err(err) = std::fs::rename(&temp, &target) {
            let _ = std::fs::remove_file(&temp);
            return Err(CoreError::Io(err));
        }

        let _ = self.reload()?;
        Ok(PluginInfo {
            name: spec.name,
            version: spec.version,
            domains: spec.domains,
            filename: final_filename,
        })
    }

    pub fn delete_plugin(&self, filename: &str) -> CoreResult<bool> {
        let safe_name = validate_plugin_filename(filename)?;
        if !self.plugins_dir.exists() {
            return Ok(false);
        }
        let target = self.plugins_dir.join(safe_name);
        if !target.exists() {
            return Ok(false);
        }

        let meta = std::fs::symlink_metadata(&target)?;
        if !meta.file_type().is_file() {
            return Err(CoreError::InvalidInput(
                "plugin target is not a regular file".to_string(),
            ));
        }

        let dir_canon = std::fs::canonicalize(&self.plugins_dir)?;
        let target_canon = std::fs::canonicalize(&target)?;
        if target_canon.parent() != Some(dir_canon.as_path()) {
            return Err(CoreError::InvalidInput(
                "invalid plugin path outside plugins directory".to_string(),
            ));
        }

        std::fs::remove_file(&target_canon)?;
        let _ = self.reload()?;
        Ok(true)
    }

    pub async fn resolve_url(&self, raw_url: &str) -> CoreResult<Option<Vec<ResolvedPluginLink>>> {
        let parsed = Url::parse(raw_url.trim())?;
        let Some(host) = parsed.host_str() else {
            return Ok(None);
        };

        let matched = {
            let Ok(guard) = self.plugins.read() else {
                return Ok(None);
            };
            guard
                .iter()
                .find(|spec| host_matches(host, &spec.domain_set))
                .cloned()
        };

        let Some(spec) = matched else {
            return Ok(None);
        };

        let lua = create_sandboxed_lua(self.http_client.clone())?;
        let plugin_tbl: Table = lua
            .load(&spec.source)
            .set_name(&spec.filename)
            .eval()
            .map_err(|e| CoreError::Plugin(format!("plugin {} eval error: {e}", spec.name)))?;

        let resolve_fn: mlua::Function = plugin_tbl
            .get("resolve")
            .map_err(|e| CoreError::Plugin(format!("plugin {} missing resolve: {e}", spec.name)))?;

        let result = resolve_fn
            .call_async::<Value>(parsed.to_string())
            .await
            .map_err(|e| CoreError::Plugin(format!("plugin {} resolve error: {e}", spec.name)))?;

        parse_resolve_output(result)
    }
}

pub fn create_sandboxed_lua(http_client: HttpClient) -> CoreResult<Lua> {
    let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
    let lua = Lua::new_with(libs, LuaOptions::default())
        .map_err(|e| CoreError::Plugin(format!("failed to create sandboxed Lua VM: {e}")))?;

    lua.set_memory_limit(LUA_MEMORY_LIMIT_BYTES)
        .map_err(|e| CoreError::Plugin(format!("failed to set Lua memory limit: {e}")))?;

    let globals = lua.globals();
    for blocked in BLOCKED_GLOBALS {
        globals
            .set(blocked, Value::Nil)
            .map_err(|e| CoreError::Plugin(format!("failed to clear global {blocked}: {e}")))?;
    }

    let winchr = lua
        .create_table()
        .map_err(|e| CoreError::Plugin(e.to_string()))?;

    // winchr.http_get(url, headers_table?) -> { status, body, headers }
    {
        let client = http_client.clone();
        let get_fn = lua
            .create_async_function(move |lua, (url, headers_tbl): (String, Option<Table>)| {
                let c = client.clone();
                async move {
                    let parsed = validate_http_url(&url)?;
                    let custom_headers = parse_lua_headers(headers_tbl)?;
                    let resp = c
                        .get(parsed)
                        .headers(custom_headers)
                        .timeout(Duration::from_secs(20))
                        .send()
                        .await
                        .map_err(|e| mlua::Error::RuntimeError(format!("http_get error: {e}")))?;
                    build_lua_http_response(&lua, resp).await
                }
            })
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
        winchr
            .set("http_get", get_fn)
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
    }

    // winchr.http_post(url, body, headers_table?) -> { status, body, headers }
    {
        let client = http_client;
        let post_fn = lua
            .create_async_function(
                move |lua, (url, body, headers_tbl): (String, Option<String>, Option<Table>)| {
                    let c = client.clone();
                    async move {
                        let parsed = validate_http_url(&url)?;
                        let custom_headers = parse_lua_headers(headers_tbl)?;
                        let resp = c
                            .post(parsed)
                            .headers(custom_headers)
                            .body(body.unwrap_or_default())
                            .timeout(Duration::from_secs(20))
                            .send()
                            .await
                            .map_err(|e| {
                                mlua::Error::RuntimeError(format!("http_post error: {e}"))
                            })?;
                        build_lua_http_response(&lua, resp).await
                    }
                },
            )
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
        winchr
            .set("http_post", post_fn)
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
    }

    // winchr.json_decode(str) -> table
    {
        let json_fn = lua
            .create_function(|lua, raw: String| {
                let parsed: serde_json::Value = serde_json::from_str(&raw)
                    .map_err(|e| mlua::Error::RuntimeError(format!("json_decode error: {e}")))?;
                lua.to_value(&parsed)
            })
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
        winchr
            .set("json_decode", json_fn)
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
    }

    // winchr.html_select(html, css_selector) -> [{ text, attrs }]
    {
        let html_fn = lua
            .create_function(|lua, (html_src, css_selector): (String, String)| {
                let doc = Html::parse_document(&html_src);
                let selector = Selector::parse(&css_selector).map_err(|e| {
                    mlua::Error::RuntimeError(format!("invalid CSS selector: {e:?}"))
                })?;
                let results = lua.create_table()?;
                for (idx, el) in doc.select(&selector).enumerate() {
                    let entry = lua.create_table()?;
                    let text: String = el.text().collect::<String>().trim().to_string();
                    entry.set("text", text)?;

                    let attrs = lua.create_table()?;
                    for (k, v) in el.value().attrs() {
                        attrs.set(k, v)?;
                    }
                    entry.set("attrs", attrs)?;
                    results.set(idx + 1, entry)?;
                }
                Ok(results)
            })
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
        winchr
            .set("html_select", html_fn)
            .map_err(|e| CoreError::Plugin(e.to_string()))?;
    }

    globals
        .set("winchr", winchr)
        .map_err(|e| CoreError::Plugin(e.to_string()))?;

    Ok(lua)
}

fn validate_http_url(raw: &str) -> mlua::Result<Url> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| mlua::Error::RuntimeError(format!("invalid url: {e}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(mlua::Error::RuntimeError(format!(
            "unsupported URL scheme '{}': only http/https allowed",
            parsed.scheme()
        )));
    }
    Ok(parsed)
}

fn parse_lua_headers(tbl: Option<Table>) -> mlua::Result<Vec<(String, String)>> {
    let Some(t) = tbl else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for pair in t.pairs::<String, String>() {
        let (k, v) = pair?;
        HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| mlua::Error::RuntimeError(format!("invalid header name '{k}': {e}")))?;
        HeaderValue::from_str(&v)
            .map_err(|e| mlua::Error::RuntimeError(format!("invalid header value: {e}")))?;
        out.push((k, v));
    }
    Ok(out)
}

async fn build_lua_http_response(lua: &Lua, resp: HttpResponse) -> mlua::Result<Table> {
    let status = resp.status().as_u16();
    let final_url = resp.final_url().to_string();
    let resp_headers = lua.create_table()?;
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            resp_headers.set(k.as_str().to_ascii_lowercase(), s)?;
        }
    }
    let body = resp
        .text()
        .await
        .map_err(|e| mlua::Error::RuntimeError(format!("failed reading HTTP body: {e}")))?;

    let out = lua.create_table()?;
    out.set("status", status)?;
    out.set("url", final_url)?;
    out.set("body", body)?;
    out.set("headers", resp_headers)?;
    Ok(out)
}

fn validate_plugin_install_url(raw: &str, allow_http_loopback: bool) -> CoreResult<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput(
            "plugin URL is required".to_string(),
        ));
    }
    let parsed = Url::parse(trimmed)?;
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let is_loopback_http = allow_http_loopback
        && parsed.scheme().eq_ignore_ascii_case("http")
        && parsed
            .host_str()
            .is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "::1"));
    if !is_https && !is_loopback_http {
        return Err(CoreError::InvalidInput(
            "plugin install URL must use https://".to_string(),
        ));
    }
    if parsed.host_str().unwrap_or("").trim().is_empty() {
        return Err(CoreError::InvalidInput(
            "plugin install URL must contain a host".to_string(),
        ));
    }
    Ok(parsed)
}

pub fn validate_plugin_filename(filename: &str) -> CoreResult<&str> {
    let trimmed = filename.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(CoreError::InvalidInput(
            "invalid plugin filename".to_string(),
        ));
    }
    if trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(CoreError::InvalidInput(
            "plugin filename contains disallowed path characters".to_string(),
        ));
    }
    if !trimmed.to_ascii_lowercase().ends_with(".lua") {
        return Err(CoreError::InvalidInput(
            "plugin filename must end with .lua".to_string(),
        ));
    }
    let mut components = Path::new(trimmed).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(trimmed),
        _ => Err(CoreError::InvalidInput(
            "invalid plugin filename path".to_string(),
        )),
    }
}

fn sanitize_plugin_filename(url_hint: Option<&str>, plugin_name: &str) -> CoreResult<String> {
    let raw_stem = url_hint
        .and_then(|s| s.rsplit(['/', '\\']).next())
        .map(|s| {
            if s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".lua") {
                &s[..s.len() - 4]
            } else {
                s
            }
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && !matches!(*s, "raw" | "plugin" | "index" | "download"))
        .unwrap_or(plugin_name);

    let mut clean = String::with_capacity(raw_stem.len().min(64));
    let mut prev_sep = false;
    for ch in raw_stem.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            clean.push(lower);
            prev_sep = false;
        } else if (lower == '_' || lower == '-' || lower == ' ' || lower == '.')
            && !clean.is_empty()
            && !prev_sep
        {
            clean.push(if lower == '-' { '-' } else { '_' });
            prev_sep = true;
        }
        if clean.len() >= 64 {
            break;
        }
    }

    let trimmed = clean.trim_matches(|c| c == '_' || c == '-');
    let stem = if trimmed.is_empty() {
        "custom_plugin"
    } else {
        trimmed
    };
    Ok(format!("{stem}.lua"))
}

fn parse_resolve_output(val: Value) -> CoreResult<Option<Vec<ResolvedPluginLink>>> {
    match val {
        Value::Nil => Ok(None),
        Value::String(s) => {
            let url = s
                .to_str()
                .map_err(|e| CoreError::Plugin(e.to_string()))?
                .trim()
                .to_string();
            if url.is_empty() {
                Ok(None)
            } else {
                Ok(Some(vec![ResolvedPluginLink {
                    url,
                    filename: None,
                    headers: None,
                }]))
            }
        }
        Value::Table(t) => {
            if let Some(single_url) = t
                .get::<Option<String>>("url")
                .map_err(|e| CoreError::Plugin(e.to_string()))?
            {
                let link = parse_link_table(single_url, &t)?;
                return Ok(Some(vec![link]));
            }

            let mut links = Vec::new();
            for item in t.sequence_values::<Value>() {
                let item = item.map_err(|e| CoreError::Plugin(e.to_string()))?;
                match item {
                    Value::String(s) => {
                        let url = s
                            .to_str()
                            .map_err(|e| CoreError::Plugin(e.to_string()))?
                            .trim()
                            .to_string();
                        if !url.is_empty() {
                            links.push(ResolvedPluginLink {
                                url,
                                filename: None,
                                headers: None,
                            });
                        }
                    }
                    Value::Table(sub) => {
                        let url: String = sub.get("url").map_err(|e| {
                            CoreError::Plugin(format!("link item missing 'url': {e}"))
                        })?;
                        links.push(parse_link_table(url, &sub)?);
                    }
                    _ => {
                        return Err(CoreError::Plugin(
                            "resolve() list items must be URL strings or tables with 'url'"
                                .to_string(),
                        ));
                    }
                }
            }

            if links.is_empty() {
                Ok(None)
            } else {
                Ok(Some(links))
            }
        }
        _ => Err(CoreError::Plugin(
            "resolve() must return nil, a URL string, a link table, or an array of links"
                .to_string(),
        )),
    }
}

fn parse_link_table(url: String, t: &Table) -> CoreResult<ResolvedPluginLink> {
    let url = url.trim().to_string();
    if url.is_empty() {
        return Err(CoreError::Plugin(
            "resolved link 'url' cannot be empty".to_string(),
        ));
    }
    let filename = t
        .get::<Option<String>>("filename")
        .map_err(|e| CoreError::Plugin(e.to_string()))?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let headers = match t
        .get::<Option<Table>>("headers")
        .map_err(|e| CoreError::Plugin(e.to_string()))?
    {
        Some(h_tbl) => {
            let mut map = HashMap::new();
            for pair in h_tbl.pairs::<String, String>() {
                let (k, v) = pair.map_err(|e| CoreError::Plugin(e.to_string()))?;
                map.insert(k, v);
            }
            if map.is_empty() {
                None
            } else {
                Some(map)
            }
        }
        None => None,
    };

    Ok(ResolvedPluginLink {
        url,
        filename,
        headers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookies::{parse_netscape_cookies, CookieJar};
    use std::sync::Arc;

    #[test]
    fn lua_sandbox_blocks_dangerous_globals() {
        let jar = Arc::new(CookieJar::default());
        let http = HttpClient::with_standard(reqwest::Client::new(), jar).unwrap();
        let lua = create_sandboxed_lua(http).unwrap();

        let checks: [(&str, bool); 9] = [
            ("return os == nil", true),
            ("return io == nil", true),
            ("return package == nil", true),
            ("return debug == nil", true),
            ("return dofile == nil", true),
            ("return loadfile == nil", true),
            ("return require == nil", true),
            ("return os and os.execute ~= nil or false", false),
            ("return io and io.open ~= nil or false", false),
        ];

        for (expr, expected) in checks {
            let actual: bool = lua.load(expr).eval().unwrap();
            assert_eq!(actual, expected, "sandbox check failed for: {expr}");
        }

        // Calling blocked globals errors cleanly.
        assert!(lua.load("os.execute('echo hi')").exec().is_err());
        assert!(lua.load("io.open('Cargo.toml', 'r')").exec().is_err());
    }

    #[tokio::test]
    async fn loads_and_executes_example_direct_plugin() {
        let plugins_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins");
        let jar = Arc::new(CookieJar::default());
        let http = HttpClient::with_standard(reqwest::Client::new(), jar).unwrap();
        let manager = PluginManager::load_from_dir(&plugins_dir, http).unwrap();

        let listed = manager.list_plugins();
        let example = listed
            .iter()
            .find(|p| p.filename == "example_direct.lua")
            .expect("example_direct.lua should be loaded");
        assert_eq!(example.name, "Example Direct");
        assert!(example.domains.contains(&"example.org".to_string()));

        let resolved = manager
            .resolve_url("https://example.org/releases/winchr-0.1.0.tar.gz")
            .await
            .unwrap()
            .expect("example.org should match example_direct.lua");
        assert_eq!(resolved.len(), 1);
        assert_eq!(
            resolved[0].url,
            "https://example.org/releases/winchr-0.1.0.tar.gz"
        );
        assert_eq!(resolved[0].filename.as_deref(), Some("winchr-0.1.0.tar.gz"));
        assert_eq!(
            resolved[0]
                .headers
                .as_ref()
                .and_then(|h| h.get("User-Agent"))
                .map(String::as_str),
            Some("winchr/0.1")
        );
    }

    #[tokio::test]
    async fn lua_host_helpers_json_html_and_cookies_work() {
        let cookies = parse_netscape_cookies("127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tval99\n");
        let jar = Arc::new(CookieJar::new(cookies));
        let http = HttpClient::with_standard(reqwest::Client::new(), jar).unwrap();
        let lua = create_sandboxed_lua(http).unwrap();

        let decoded: String = lua
            .load(r#"local t = winchr.json_decode('{"a":{"b":"ok"}}'); return t.a.b"#)
            .eval()
            .unwrap();
        assert_eq!(decoded, "ok");

        let selected: (String, String) = lua
            .load(
                r#"
                local items = winchr.html_select('<div><a class="dl" href="/f.zip">  Download File </a></div>', 'a.dl')
                return items[1].text, items[1].attrs.href
                "#,
            )
            .eval()
            .unwrap();
        assert_eq!(selected.0, "Download File");
        assert_eq!(selected.1, "/f.zip");
    }

    struct TempPluginDir(PathBuf);

    impl Drop for TempPluginDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn starter_plugins_seed_without_overwriting_edits_or_deletions() {
        let dir = TempPluginDir(
            std::env::temp_dir().join(format!("winchr-starter-{}", uuid::Uuid::new_v4())),
        );
        let jar = Arc::new(CookieJar::default());
        let http = HttpClient::with_standard(reqwest::Client::new(), jar).unwrap();
        let manager = PluginManager::load_from_dir(&dir.0, http).unwrap();

        let installed = manager.install_starter_plugins().unwrap();
        assert_eq!(installed, 5);

        let plugins = manager.list_plugins();
        assert_eq!(plugins.len(), 5);
        for expected in [
            "gofile.lua",
            "pixeldrain.lua",
            "buzzheavier.lua",
            "fuckingfast.lua",
            "mediafire.lua",
        ] {
            let entry = plugins
                .iter()
                .find(|p| p.filename == expected)
                .unwrap_or_else(|| panic!("missing starter plugin {expected}"));
            assert_eq!(entry.version.as_deref(), Some("0.3.0"));
        }

        // Edit one plugin and delete another; re-running starter installer preserves both decisions.
        std::fs::write(dir.0.join("gofile.lua"), "-- user edit\nreturn { name = 'CustomGo', version = '9.9', domains = { 'gofile.io' }, resolve = function(u) return u end }\n").unwrap();
        assert!(manager.delete_plugin("mediafire.lua").unwrap());

        assert_eq!(manager.install_starter_plugins().unwrap(), 0);
        manager.reload().unwrap();
        let after = manager.list_plugins();
        assert_eq!(after.len(), 4);
        assert_eq!(
            after
                .iter()
                .find(|p| p.filename == "gofile.lua")
                .unwrap()
                .name,
            "CustomGo"
        );
        assert!(after.iter().all(|p| p.filename != "mediafire.lua"));
    }

    #[tokio::test]
    async fn all_five_starter_plugins_resolve_with_mlua() {
        let jar = Arc::new(CookieJar::default());
        let http = HttpClient::with_standard(reqwest::Client::new(), jar).unwrap();

        async fn run_plugin_with_mock_http(
            http: HttpClient,
            filename: &str,
            source: &str,
            mock_lua: &str,
            target_url: &str,
        ) -> Vec<ResolvedPluginLink> {
            let lua = create_sandboxed_lua(http).unwrap();
            lua.load(mock_lua).exec().unwrap();
            let tbl: Table = lua.load(source).set_name(filename).eval().unwrap();
            let resolve_fn: mlua::Function = tbl.get("resolve").unwrap();
            let val: Value = resolve_fn.call_async(target_url.to_string()).await.unwrap();
            parse_resolve_output(val).unwrap().unwrap()
        }

        // 1. GoFile
        let gofile_links = run_plugin_with_mock_http(
            http.clone(),
            "gofile.lua",
            BUILTIN_STARTER_PLUGINS[0].1,
            r#"
            winchr.http_post = function(url, body, headers)
                return { status = 200, body = '{"status":"ok","data":{"token":"tok123"}}', headers = {} }
            end
            winchr.http_get = function(url, headers)
                return {
                    status = 200,
                    body = '{"status":"ok","data":{"type":"folder","children":{"c1":{"type":"file","name":"pack.7z","link":"https://store1.gofile.io/dl/pack.7z"}}}}',
                    headers = {}
                }
            end
            "#,
            "https://gofile.io/d/AbCdEf",
        )
        .await;
        assert_eq!(gofile_links[0].url, "https://store1.gofile.io/dl/pack.7z");
        assert_eq!(gofile_links[0].filename.as_deref(), Some("pack.7z"));
        assert_eq!(
            gofile_links[0]
                .headers
                .as_ref()
                .and_then(|h| h.get("Cookie"))
                .map(String::as_str),
            Some("accountToken=tok123")
        );

        // 2. Pixeldrain
        let pd_links = run_plugin_with_mock_http(
            http.clone(),
            "pixeldrain.lua",
            BUILTIN_STARTER_PLUGINS[1].1,
            r#"
            winchr.http_get = function(url, headers)
                return { status = 200, body = '{"id":"XYZ","name":"demo.zip"}', headers = {} }
            end
            "#,
            "https://pixeldrain.com/u/XYZ",
        )
        .await;
        assert_eq!(
            pd_links[0].url,
            "https://pixeldrain.com/api/file/XYZ?download"
        );
        assert_eq!(pd_links[0].filename.as_deref(), Some("demo.zip"));

        // 3. Buzzheavier
        let bh_links = run_plugin_with_mock_http(
            http.clone(),
            "buzzheavier.lua",
            BUILTIN_STARTER_PLUGINS[2].1,
            r#"
            winchr.http_get = function(url, headers)
                if url:find("/download", 1, true) then
                    return { status = 200, body = "", headers = { ["hx-redirect"] = "https://dl.buzzheavier.com/fast/archive.rar" } }
                end
                return {
                    status = 200,
                    body = '<html><h1>archive.rar</h1><a hx-get="/f123/download">Download</a></html>',
                    headers = {}
                }
            end
            "#,
            "https://buzzheavier.com/f123",
        )
        .await;
        assert_eq!(
            bh_links[0].url,
            "https://dl.buzzheavier.com/fast/archive.rar"
        );
        assert_eq!(bh_links[0].filename.as_deref(), Some("archive.rar"));

        // 4. FuckingFast
        let ff_links = run_plugin_with_mock_http(
            http.clone(),
            "fuckingfast.lua",
            BUILTIN_STARTER_PLUGINS[3].1,
            r#"
            winchr.http_get = function(url, headers)
                return {
                    status = 200,
                    body = '<script>function download(){window.open("https://fuckingfast.co/dl/token123");}</script>',
                    headers = {}
                }
            end
            "#,
            "https://fuckingfast.co/abc99#Game_Part01.rar",
        )
        .await;
        assert_eq!(ff_links[0].url, "https://fuckingfast.co/dl/token123");
        assert_eq!(ff_links[0].filename.as_deref(), Some("Game_Part01.rar"));

        // 5. MediaFire
        let mf_links = run_plugin_with_mock_http(
            http,
            "mediafire.lua",
            BUILTIN_STARTER_PLUGINS[4].1,
            r#"
            winchr.http_get = function(url, headers)
                return {
                    status = 200,
                    body = '<html><div class="dl-btn-label" title="patch.zip">patch.zip</div><a id="downloadButton" href="https://download1234.mediafire.com/xyz/patch.zip">Download</a></html>',
                    headers = {}
                }
            end
            "#,
            "https://www.mediafire.com/file/key123/patch.zip/file",
        )
        .await;
        assert_eq!(
            mf_links[0].url,
            "https://download1234.mediafire.com/xyz/patch.zip"
        );
        assert_eq!(mf_links[0].filename.as_deref(), Some("patch.zip"));
    }

    #[tokio::test]
    async fn plugin_installer_rejects_traversal_non_https_oversize_and_invalid_lua() {
        use axum::routing::get as ax_get;
        use axum::Router;
        use tokio::net::TcpListener;

        let dir = TempPluginDir(
            std::env::temp_dir().join(format!("winchr-inst-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let jar = Arc::new(CookieJar::default());
        let http = HttpClient::with_standard(reqwest::Client::new(), jar).unwrap();
        let manager = PluginManager::load_from_dir(&dir.0, http).unwrap();

        // Reject path traversal & non-.lua names
        for bad_name in [
            "../evil.lua",
            "..\\evil.lua",
            "sub/evil.lua",
            ".hidden.lua",
            "plugin.txt",
        ] {
            assert!(
                manager.delete_plugin(bad_name).is_err(),
                "expected rejection for {bad_name}"
            );
        }

        // Strict public API rejects non-HTTPS URLs
        assert!(manager
            .install_from_url("http://example.com/hoster.lua")
            .await
            .is_err());
        assert!(manager
            .install_from_url("file:///tmp/hoster.lua")
            .await
            .is_err());

        let app = Router::new()
            .route(
                "/good.lua",
                ax_get(|| async {
                    r#"return { name = "Good Plugin", version = "1.2.0", domains = { "good.example" }, resolve = function(u) return u end }"#
                }),
            )
            .route("/bad_syntax.lua", ax_get(|| async { "return { broken =" }))
            .route(
                "/missing_resolve.lua",
                ax_get(|| async { r#"return { name = "NoResolve", domains = { "x.example" } }"# }),
            )
            .route(
                "/oversize.lua",
                ax_get(|| async { "a".repeat(MAX_PLUGIN_BYTES + 128) }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        assert!(manager
            .install_from_url_with_policy(&format!("http://{addr}/bad_syntax.lua"), true)
            .await
            .is_err());
        assert!(manager
            .install_from_url_with_policy(&format!("http://{addr}/missing_resolve.lua"), true)
            .await
            .is_err());
        assert!(manager
            .install_from_url_with_policy(&format!("http://{addr}/oversize.lua"), true)
            .await
            .is_err());

        let installed = manager
            .install_from_url_with_policy(&format!("http://{addr}/good.lua"), true)
            .await
            .unwrap();
        assert_eq!(installed.filename, "good.lua");
        assert_eq!(installed.version.as_deref(), Some("1.2.0"));
        assert_eq!(manager.list_plugins().len(), 1);

        assert!(manager.delete_plugin("good.lua").unwrap());
        assert!(!manager.delete_plugin("good.lua").unwrap());
        assert!(manager.list_plugins().is_empty());
    }
}
