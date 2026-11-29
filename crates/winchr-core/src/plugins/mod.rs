use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Duration;

use mlua::{Lua, LuaOptions, LuaSerdeExt, StdLib, Table, Value};
use reqwest::header::{HeaderName, HeaderValue};
use scraper::{Html, Selector};
use tracing::{info, warn};
use url::Url;

use crate::debrid::host_matches;
use crate::error::{CoreError, CoreResult};
use crate::http::{HttpClient, HttpResponse};
use crate::models::PluginInfo;

const LUA_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const BLOCKED_GLOBALS: [&str; 7] = [
    "os", "io", "package", "debug", "dofile", "loadfile", "require",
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
                domains: p.domains.clone(),
                filename: p.filename.clone(),
            })
            .collect()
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
    out.set("body", body)?;
    out.set("headers", resp_headers)?;
    Ok(out)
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
}
