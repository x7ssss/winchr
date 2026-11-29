use std::collections::HashMap;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, COOKIE};
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use crate::cookies::CookieJar;
use crate::error::{CoreError, CoreResult};
use crate::proxy::{redact_proxy_urls_in_text, ProxyPool};

const MAX_REDIRECT_HOPS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProfile {
    #[default]
    Standard,
    Chrome,
    Firefox,
    Safari,
}

impl TlsProfile {
    pub fn default_for_build() -> Self {
        if is_browser_tls_compiled() {
            Self::Chrome
        } else {
            Self::Standard
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
        }
    }
}

impl FromStr for TlsProfile {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "chrome" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
            "safari" => Ok(Self::Safari),
            other => Err(CoreError::InvalidInput(format!(
                "unknown tls_profile '{other}': expected standard, chrome, firefox, or safari"
            ))),
        }
    }
}

pub fn is_browser_tls_compiled() -> bool {
    cfg!(feature = "browser-tls")
}

pub fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut chain = err.to_string();
    let mut current = err.source();
    while let Some(source) = current {
        let part = source.to_string();
        if !part.is_empty() && chain != part && !chain.ends_with(&format!(": {part}")) {
            if !chain.is_empty() {
                chain.push_str(": ");
            }
            chain.push_str(&part);
        }
        current = source.source();
    }
    chain
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
}

#[derive(Clone)]
pub struct HttpClient {
    inner: Arc<HttpClientInner>,
}

struct HttpClientInner {
    standard: reqwest::Client,
    cookie_jar: Arc<CookieJar>,
    profile: RwLock<TlsProfile>,
    proxy_pool: Arc<ProxyPool>,
    proxy_reqwest_clients: RwLock<HashMap<String, reqwest::Client>>,
    #[cfg(feature = "browser-tls")]
    chrome: wreq::Client,
    #[cfg(feature = "browser-tls")]
    firefox: wreq::Client,
    #[cfg(feature = "browser-tls")]
    safari: wreq::Client,
    #[cfg(feature = "browser-tls")]
    proxy_wreq_clients: RwLock<HashMap<(TlsProfile, String), wreq::Client>>,
}

impl HttpClient {
    pub fn new(
        standard: reqwest::Client,
        cookie_jar: Arc<CookieJar>,
        initial_profile: TlsProfile,
    ) -> CoreResult<Self> {
        Self::new_with_proxy(
            standard,
            cookie_jar,
            initial_profile,
            Arc::new(ProxyPool::empty()),
        )
    }

    pub fn new_with_proxy(
        standard: reqwest::Client,
        cookie_jar: Arc<CookieJar>,
        initial_profile: TlsProfile,
        proxy_pool: Arc<ProxyPool>,
    ) -> CoreResult<Self> {
        #[cfg(feature = "browser-tls")]
        let (chrome, firefox, safari) = (
            build_wreq_client(TlsProfile::Chrome, None)?,
            build_wreq_client(TlsProfile::Firefox, None)?,
            build_wreq_client(TlsProfile::Safari, None)?,
        );

        Ok(Self {
            inner: Arc::new(HttpClientInner {
                standard,
                cookie_jar,
                profile: RwLock::new(initial_profile),
                proxy_pool,
                proxy_reqwest_clients: RwLock::new(HashMap::new()),
                #[cfg(feature = "browser-tls")]
                chrome,
                #[cfg(feature = "browser-tls")]
                firefox,
                #[cfg(feature = "browser-tls")]
                safari,
                #[cfg(feature = "browser-tls")]
                proxy_wreq_clients: RwLock::new(HashMap::new()),
            }),
        })
    }

    pub fn with_standard(
        standard: reqwest::Client,
        cookie_jar: Arc<CookieJar>,
    ) -> CoreResult<Self> {
        Self::new(standard, cookie_jar, TlsProfile::Standard)
    }

    pub fn standard_client(&self) -> &reqwest::Client {
        &self.inner.standard
    }

    pub fn proxy_pool(&self) -> &Arc<ProxyPool> {
        &self.inner.proxy_pool
    }

    pub fn set_proxy_list(&self, raw_list: &str) -> CoreResult<usize> {
        let count = self.inner.proxy_pool.update_from_list(raw_list)?;
        if let Ok(mut guard) = self.inner.proxy_reqwest_clients.write() {
            guard.clear();
        }
        #[cfg(feature = "browser-tls")]
        if let Ok(mut guard) = self.inner.proxy_wreq_clients.write() {
            guard.clear();
        }
        Ok(count)
    }

    fn reqwest_client_for_proxy(&self, proxy_url: &str) -> CoreResult<reqwest::Client> {
        if let Ok(guard) = self.inner.proxy_reqwest_clients.read() {
            if let Some(cached) = guard.get(proxy_url) {
                return Ok(cached.clone());
            }
        }
        let proxy = reqwest::Proxy::all(proxy_url).map_err(|e| {
            CoreError::InvalidInput(redact_proxy_urls_in_text(&format!(
                "invalid proxy: {}",
                format_error_chain(&e)
            )))
        })?;
        let built = reqwest::Client::builder()
            .user_agent("winchr/0.1")
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECT_HOPS))
            .connect_timeout(Duration::from_secs(15))
            .tcp_keepalive(Duration::from_secs(30))
            .proxy(proxy)
            .build()
            .map_err(|e| {
                CoreError::Protocol(redact_proxy_urls_in_text(&format!(
                    "failed building proxy client: {}",
                    format_error_chain(&e)
                )))
            })?;
        if let Ok(mut guard) = self.inner.proxy_reqwest_clients.write() {
            guard.insert(proxy_url.to_string(), built.clone());
        }
        Ok(built)
    }

    #[cfg(feature = "browser-tls")]
    fn wreq_client_for_proxy(
        &self,
        profile: TlsProfile,
        proxy_url: &str,
    ) -> CoreResult<wreq::Client> {
        let key = (profile, proxy_url.to_string());
        if let Ok(guard) = self.inner.proxy_wreq_clients.read() {
            if let Some(cached) = guard.get(&key) {
                return Ok(cached.clone());
            }
        }
        let proxy = wreq::Proxy::all(proxy_url).map_err(|e| {
            CoreError::InvalidInput(redact_proxy_urls_in_text(&format!(
                "invalid proxy: {}",
                format_error_chain(&e)
            )))
        })?;
        let built = build_wreq_client(profile, Some(proxy)).map_err(|e| {
            CoreError::Protocol(redact_proxy_urls_in_text(&format!(
                "failed building TLS proxy client: {e}"
            )))
        })?;
        if let Ok(mut guard) = self.inner.proxy_wreq_clients.write() {
            guard.insert(key, built.clone());
        }
        Ok(built)
    }

    pub fn profile(&self) -> TlsProfile {
        self.inner.profile.read().map(|g| *g).unwrap_or_default()
    }

    /// Returns the transport profile currently executed on the wire (falls back to
    /// `Standard` whenever the `browser-tls` Cargo feature is not compiled in).
    pub fn effective_profile(&self) -> TlsProfile {
        let configured = self.profile();
        if is_browser_tls_compiled() {
            configured
        } else {
            TlsProfile::Standard
        }
    }

    pub fn set_profile(&self, profile: TlsProfile) {
        if let Ok(mut guard) = self.inner.profile.write() {
            *guard = profile;
        }
    }

    pub fn get(&self, url: Url) -> HttpRequestBuilder<'_> {
        self.request(HttpMethod::Get, url)
    }

    pub fn head(&self, url: Url) -> HttpRequestBuilder<'_> {
        self.request(HttpMethod::Head, url)
    }

    pub fn post(&self, url: Url) -> HttpRequestBuilder<'_> {
        self.request(HttpMethod::Post, url)
    }

    pub fn put(&self, url: Url) -> HttpRequestBuilder<'_> {
        self.request(HttpMethod::Put, url)
    }

    pub fn request(&self, method: HttpMethod, url: Url) -> HttpRequestBuilder<'_> {
        HttpRequestBuilder {
            client: self,
            method,
            url,
            headers: Vec::new(),
            body: None,
            timeout: None,
            use_cookies: true,
            use_proxy: true,
        }
    }
}

pub struct HttpRequestBuilder<'a> {
    client: &'a HttpClient,
    method: HttpMethod,
    url: Url,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    timeout: Option<Duration>,
    use_cookies: bool,
    use_proxy: bool,
}

impl<'a> HttpRequestBuilder<'a> {
    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }

    pub fn headers(mut self, pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        self.headers.extend(pairs);
        self
    }

    pub fn custom_headers(
        mut self,
        headers: Option<&HashMap<String, String>>,
        skip_range: bool,
    ) -> Self {
        if let Some(map) = headers {
            for (k, v) in map {
                if skip_range && k.eq_ignore_ascii_case("range") {
                    continue;
                }
                self.headers.push((k.clone(), v.clone()));
            }
        }
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    pub fn bearer_auth(self, token: &str) -> Self {
        self.header("Authorization", format!("Bearer {token}"))
    }

    pub fn form_pairs(self, pairs: &[(&str, &str)]) -> Self {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            ser.append_pair(k, v);
        }
        let encoded = ser.finish();
        self.header(CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")
            .body(encoded.into_bytes())
    }

    pub fn multipart_form(
        self,
        fields: &[(&str, &str)],
        file: Option<(&str, &str, &[u8])>,
    ) -> Self {
        let (boundary, payload) = build_multipart_form(fields, file);
        self.header(
            CONTENT_TYPE.as_str(),
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(payload)
    }

    pub fn json_body<T: Serialize + ?Sized>(self, payload: &T) -> CoreResult<Self> {
        let bytes =
            serde_json::to_vec(payload).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        Ok(self
            .header(CONTENT_TYPE.as_str(), "application/json")
            .body(bytes))
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn without_cookies(mut self) -> Self {
        self.use_cookies = false;
        self
    }

    pub fn without_proxy(mut self) -> Self {
        self.use_proxy = false;
        self
    }

    pub async fn send(self) -> CoreResult<HttpResponse> {
        let mut header_map = HeaderMap::new();
        let mut has_cookie = false;

        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("cookie") {
                has_cookie = true;
            }
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                header_map.insert(name, val);
            }
        }

        if self.use_cookies && !has_cookie {
            if let Some(cookie_val) = self.client.inner.cookie_jar.cookies_for_url(&self.url) {
                if let Ok(val) = HeaderValue::from_str(&cookie_val) {
                    header_map.insert(COOKIE, val);
                }
            }
        }

        if self.use_proxy && !self.client.inner.proxy_pool.is_empty() {
            let max_attempts = self.client.inner.proxy_pool.len().clamp(1, 8);
            let mut last_resp: Option<HttpResponse> = None;
            let mut last_err: Option<CoreError> = None;

            for _ in 0..max_attempts {
                let Some(selected) = self.client.inner.proxy_pool.acquire_healthy() else {
                    break;
                };

                let res = self
                    .send_once(
                        Some(selected.as_url_str()),
                        self.url.clone(),
                        header_map.clone(),
                        self.body.clone(),
                    )
                    .await;

                match res {
                    Ok(resp) => {
                        if is_retryable_proxy_status(resp.status()) {
                            warn!(
                                "proxy {} returned HTTP {}; placing on cooldown and rotating",
                                selected.redacted_label,
                                resp.status()
                            );
                            self.client.inner.proxy_pool.mark_cooldown(selected.index);
                            last_resp = Some(resp);
                            continue;
                        }
                        return Ok(resp);
                    }
                    Err(err) => {
                        let scrubbed_msg = self
                            .client
                            .inner
                            .proxy_pool
                            .redact_credentials(&err.to_string());
                        if is_retryable_proxy_error(&err) {
                            warn!(
                                "proxy {} connection error ({}); placing on cooldown and rotating",
                                selected.redacted_label, scrubbed_msg
                            );
                            self.client.inner.proxy_pool.mark_cooldown(selected.index);
                            last_err = Some(CoreError::Protocol(scrubbed_msg));
                            continue;
                        }
                        return Err(CoreError::Protocol(scrubbed_msg));
                    }
                }
            }

            if let Some(resp) = last_resp {
                return Ok(resp);
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            return Err(CoreError::Protocol(
                "all configured proxies are currently on cooldown".to_string(),
            ));
        }

        self.send_once(None, self.url.clone(), header_map, self.body.clone())
            .await
    }

    async fn send_standard(
        &self,
        proxy_url: Option<&str>,
        url: Url,
        header_map: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> CoreResult<HttpResponse> {
        let client = match proxy_url {
            Some(p) => self.client.reqwest_client_for_proxy(p)?,
            None => self.client.inner.standard.clone(),
        };
        send_reqwest(&client, self.method, url, header_map, body, self.timeout).await
    }

    async fn send_once(
        &self,
        proxy_url: Option<&str>,
        url: Url,
        header_map: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> CoreResult<HttpResponse> {
        match self.client.effective_profile() {
            TlsProfile::Standard => self.send_standard(proxy_url, url, header_map, body).await,
            #[cfg(feature = "browser-tls")]
            profile => {
                let wreq_client = match proxy_url {
                    Some(p) => self.client.wreq_client_for_proxy(profile, p)?,
                    None => match profile {
                        TlsProfile::Chrome => self.client.inner.chrome.clone(),
                        TlsProfile::Firefox => self.client.inner.firefox.clone(),
                        TlsProfile::Safari => self.client.inner.safari.clone(),
                        TlsProfile::Standard => unreachable!(),
                    },
                };
                let has_body = body.is_some();
                let res = send_wreq(
                    &wreq_client,
                    self.method,
                    url.clone(),
                    header_map.clone(),
                    body.clone(),
                    self.timeout,
                )
                .await;

                match res {
                    Ok(resp) => Ok(resp),
                    Err(CoreError::Wreq(wreq_err))
                        if should_fallback_to_standard(&wreq_err, self.method, has_body) =>
                    {
                        tracing::debug!(
                            "wreq {} transport error ({}); retrying via standard TLS client",
                            profile.as_str(),
                            format_error_chain(&wreq_err)
                        );
                        match self.send_standard(proxy_url, url, header_map, body).await {
                            Ok(resp) => Ok(resp),
                            Err(_) => Err(CoreError::Wreq(wreq_err)),
                        }
                    }
                    Err(other) => Err(other),
                }
            }
            #[cfg(not(feature = "browser-tls"))]
            _ => unreachable!("effective_profile returns Standard when browser-tls is disabled"),
        }
    }
}

#[cfg(feature = "browser-tls")]
fn should_fallback_to_standard(err: &wreq::Error, method: HttpMethod, has_body: bool) -> bool {
    if err.is_timeout()
        || err.is_dns()
        || err.is_proxy_connect()
        || err.is_builder()
        || err.is_redirect()
    {
        return false;
    }
    if err.is_connect() || err.is_tls() {
        return true;
    }
    // Servers with anti-hotlink browser-UA blocks (e.g. nginx 444) close the connection
    // before replying; retry idempotent bodyless reads with the standard client.
    err.is_request() && !has_body && matches!(method, HttpMethod::Get | HttpMethod::Head)
}

fn is_retryable_proxy_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 403 | 429 | 509)
}

fn is_retryable_proxy_error(err: &CoreError) -> bool {
    match err {
        CoreError::Http(e) => e.is_connect() || e.is_timeout() || e.is_request(),
        #[cfg(feature = "browser-tls")]
        CoreError::Wreq(e) => {
            e.is_connect() || e.is_proxy_connect() || e.is_timeout() || e.is_request()
        }
        _ => false,
    }
}

async fn send_reqwest(
    client: &reqwest::Client,
    method: HttpMethod,
    url: Url,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    timeout: Option<Duration>,
) -> CoreResult<HttpResponse> {
    let mut req = match method {
        HttpMethod::Get => client.get(url),
        HttpMethod::Head => client.head(url),
        HttpMethod::Post => client.post(url),
        HttpMethod::Put => client.put(url),
    };
    if !headers.is_empty() {
        req = req.headers(headers);
    }
    if let Some(payload) = body {
        req = req.body(payload);
    }
    if let Some(t) = timeout {
        req = req.timeout(t);
    }
    let resp = req.send().await?;
    Ok(HttpResponse {
        status: resp.status(),
        final_url: resp.url().clone(),
        headers: resp.headers().clone(),
        inner: InnerResponse::Reqwest(resp),
    })
}

#[cfg(feature = "browser-tls")]
fn host_emulation_platform() -> wreq_util::Platform {
    if cfg!(target_os = "windows") {
        wreq_util::Platform::Windows
    } else if cfg!(target_os = "linux") {
        wreq_util::Platform::Linux
    } else {
        wreq_util::Platform::MacOS
    }
}

#[cfg(feature = "browser-tls")]
fn wreq_emulation_for_profile(profile: TlsProfile) -> wreq_util::Emulation {
    let platform = host_emulation_platform();
    let (p, plat) = match profile {
        TlsProfile::Chrome => (wreq_util::Profile::Chrome149, platform),
        TlsProfile::Firefox => (wreq_util::Profile::Firefox151, platform),
        TlsProfile::Safari => (wreq_util::Profile::Safari26_4, wreq_util::Platform::MacOS),
        TlsProfile::Standard => unreachable!("Standard profile uses reqwest, not wreq"),
    };
    wreq_util::Emulation::builder()
        .profile(p)
        .platform(plat)
        .build()
}

#[cfg(feature = "browser-tls")]
fn build_wreq_client(profile: TlsProfile, proxy: Option<wreq::Proxy>) -> CoreResult<wreq::Client> {
    let mut builder = wreq::Client::builder()
        .emulation(wreq_emulation_for_profile(profile))
        .redirect(wreq::redirect::Policy::limited(MAX_REDIRECT_HOPS))
        .connect_timeout(Duration::from_secs(15))
        .tcp_keepalive(Duration::from_secs(30));
    if let Some(p) = proxy {
        builder = builder.proxy(p);
    }
    builder.build().map_err(CoreError::from)
}

#[cfg(feature = "browser-tls")]
async fn send_wreq(
    client: &wreq::Client,
    method: HttpMethod,
    url: Url,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    timeout: Option<Duration>,
) -> CoreResult<HttpResponse> {
    let mut req = match method {
        HttpMethod::Get => client.get(url.as_str()),
        HttpMethod::Head => client.head(url.as_str()),
        HttpMethod::Post => client.post(url.as_str()),
        HttpMethod::Put => client.put(url.as_str()),
    };
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_bytes());
    }
    if let Some(payload) = body {
        req = req.body(payload);
    }
    if let Some(t) = timeout {
        req = req.timeout(t);
    }

    let resp = req.send().await?;
    let status =
        StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let final_url = Url::parse(&resp.uri().to_string()).unwrap_or(url);
    let mut converted_headers = HeaderMap::new();
    for (k, v) in resp.headers() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            converted_headers.append(name, val);
        }
    }

    Ok(HttpResponse {
        status,
        final_url,
        headers: converted_headers,
        inner: InnerResponse::Wreq(resp),
    })
}

pub struct HttpResponse {
    status: StatusCode,
    final_url: Url,
    headers: HeaderMap,
    inner: InnerResponse,
}

enum InnerResponse {
    Reqwest(reqwest::Response),
    #[cfg(feature = "browser-tls")]
    Wreq(wreq::Response),
}

impl HttpResponse {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn final_url(&self) -> &Url {
        &self.final_url
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn content_length(&self) -> Option<u64> {
        match &self.inner {
            InnerResponse::Reqwest(resp) => resp.content_length(),
            #[cfg(feature = "browser-tls")]
            InnerResponse::Wreq(resp) => resp.content_length(),
        }
    }

    pub async fn text(self) -> CoreResult<String> {
        match self.inner {
            InnerResponse::Reqwest(resp) => Ok(resp.text().await?),
            #[cfg(feature = "browser-tls")]
            InnerResponse::Wreq(resp) => Ok(resp.text().await?),
        }
    }

    pub async fn json<T: DeserializeOwned>(self) -> CoreResult<T> {
        let body = self.text().await?;
        serde_json::from_str(&body)
            .map_err(|e| CoreError::Protocol(format!("invalid JSON response: {e}")))
    }

    pub fn bytes_stream(self) -> Pin<Box<dyn Stream<Item = CoreResult<Bytes>> + Send>> {
        match self.inner {
            InnerResponse::Reqwest(resp) => {
                Box::pin(resp.bytes_stream().map(|res| res.map_err(CoreError::from)))
            }
            #[cfg(feature = "browser-tls")]
            InnerResponse::Wreq(resp) => {
                Box::pin(resp.bytes_stream().map(|res| res.map_err(CoreError::from)))
            }
        }
    }
}

static MULTIPART_COUNTER: AtomicU64 = AtomicU64::new(1);

fn sanitize_disposition_value(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '"' | '\r' | '\n' => '_',
            _ => c,
        })
        .collect()
}

pub fn build_multipart_form(
    fields: &[(&str, &str)],
    file: Option<(&str, &str, &[u8])>,
) -> (String, Vec<u8>) {
    let mut seq = MULTIPART_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut boundary = format!("----winchrBoundary{seq:016x}");
    while file.is_some_and(|(_, _, bytes)| {
        bytes
            .windows(boundary.len())
            .any(|win| win == boundary.as_bytes())
    }) || fields
        .iter()
        .any(|(k, v)| k.contains(&boundary) || v.contains(&boundary))
    {
        seq = MULTIPART_COUNTER.fetch_add(1, Ordering::Relaxed);
        boundary = format!("----winchrBoundary{seq:016x}");
    }

    let mut payload = Vec::new();
    for (name, value) in fields {
        let safe_name = sanitize_disposition_value(name);
        payload.extend_from_slice(b"--");
        payload.extend_from_slice(boundary.as_bytes());
        payload.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        payload.extend_from_slice(safe_name.as_bytes());
        payload.extend_from_slice(b"\"\r\n\r\n");
        payload.extend_from_slice(value.as_bytes());
        payload.extend_from_slice(b"\r\n");
    }

    if let Some((field_name, filename, bytes)) = file {
        let safe_field = sanitize_disposition_value(field_name);
        let safe_filename = sanitize_disposition_value(filename);
        payload.extend_from_slice(b"--");
        payload.extend_from_slice(boundary.as_bytes());
        payload.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        payload.extend_from_slice(safe_field.as_bytes());
        payload.extend_from_slice(b"\"; filename=\"");
        payload.extend_from_slice(safe_filename.as_bytes());
        payload.extend_from_slice(b"\"\r\nContent-Type: application/octet-stream\r\n\r\n");
        payload.extend_from_slice(bytes);
        payload.extend_from_slice(b"\r\n");
    }

    payload.extend_from_slice(b"--");
    payload.extend_from_slice(boundary.as_bytes());
    payload.extend_from_slice(b"--\r\n");

    (boundary, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::HeaderMap as AxumHeaderMap;
    use axum::routing::any;
    use axum::Router;
    use tokio::net::TcpListener;

    use crate::cookies::parse_netscape_cookies;

    #[test]
    fn tls_profile_parsing_and_build_defaults() {
        assert_eq!(
            TlsProfile::from_str("standard").unwrap(),
            TlsProfile::Standard
        );
        assert_eq!(TlsProfile::from_str("CHROME").unwrap(), TlsProfile::Chrome);
        assert_eq!(
            TlsProfile::from_str("Firefox").unwrap(),
            TlsProfile::Firefox
        );
        assert_eq!(TlsProfile::from_str("safari").unwrap(), TlsProfile::Safari);
        assert!(TlsProfile::from_str("unknown").is_err());

        assert_eq!(TlsProfile::Standard.as_str(), "standard");
        assert_eq!(TlsProfile::Chrome.as_str(), "chrome");
        assert_eq!(TlsProfile::Firefox.as_str(), "firefox");
        assert_eq!(TlsProfile::Safari.as_str(), "safari");

        if is_browser_tls_compiled() {
            assert_eq!(TlsProfile::default_for_build(), TlsProfile::Chrome);
        } else {
            assert_eq!(TlsProfile::default_for_build(), TlsProfile::Standard);
        }
    }

    #[tokio::test]
    async fn http_client_injects_cookies_custom_headers_and_falls_back_cleanly() {
        let app = Router::new().route(
            "/echo",
            any(|headers: AxumHeaderMap, body: String| async move {
                let cookie = headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let custom = headers
                    .get("x-winchr-test")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let range = headers
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                format!("cookie={cookie}|custom={custom}|range={range}|body={body}")
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cookies = parse_netscape_cookies("127.0.0.1\tFALSE\t/\tFALSE\t0\tsess\tabc123\n");
        let jar = Arc::new(CookieJar::new(cookies));
        // Even if profile is Chrome on a build without browser-tls, effective_profile
        // falls back cleanly to Standard (reqwest) and preserves cookies + custom headers.
        let client = HttpClient::new(reqwest::Client::new(), jar, TlsProfile::Chrome).unwrap();

        if !is_browser_tls_compiled() {
            assert_eq!(client.effective_profile(), TlsProfile::Standard);
        } else {
            assert_eq!(client.effective_profile(), TlsProfile::Chrome);
        }

        let mut custom = HashMap::new();
        custom.insert("X-Winchr-Test".to_string(), "ok".to_string());
        custom.insert("Range".to_string(), "bytes=0-1".to_string());

        let resp = client
            .post(Url::parse(&format!("http://{addr}/echo")).unwrap())
            .custom_headers(Some(&custom), true)
            .body("hello")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.unwrap();
        assert_eq!(text, "cookie=sess=abc123|custom=ok|range=|body=hello");

        client.set_profile(TlsProfile::Standard);
        assert_eq!(client.profile(), TlsProfile::Standard);
        assert_eq!(client.effective_profile(), TlsProfile::Standard);
    }

    #[tokio::test]
    async fn proxy_pool_rotates_past_429_and_509_and_redacts_credentials() {
        use axum::http::HeaderMap as AxHeaderMap;

        let p1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p1_hits_clone = Arc::clone(&p1_hits);
        let p2_hits_clone = Arc::clone(&p2_hits);

        // Mock HTTP proxy 1: verifies Proxy-Authorization and returns 429 first time, 509 second time
        let proxy1_app = Router::new().fallback(any(move |headers: AxHeaderMap| {
            let hits = Arc::clone(&p1_hits_clone);
            async move {
                let count = hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let has_proxy_auth = headers.contains_key("proxy-authorization");
                assert!(has_proxy_auth, "expected Proxy-Authorization header");
                if count == 0 {
                    (axum::http::StatusCode::TOO_MANY_REQUESTS, "rate limited")
                } else {
                    (
                        axum::http::StatusCode::from_u16(509).unwrap(),
                        "bandwidth exceeded",
                    )
                }
            }
        }));
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l1, proxy1_app).await.unwrap() });

        // Mock HTTP proxy 2: returns healthy response (509 on its second call to test all-cooldown error)
        let proxy2_app = Router::new().fallback(any(move || {
            let hits = Arc::clone(&p2_hits_clone);
            async move {
                let count = hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if count == 0 {
                    (axum::http::StatusCode::OK, "proxied-ok")
                } else {
                    (
                        axum::http::StatusCode::from_u16(509).unwrap(),
                        "second proxy busy",
                    )
                }
            }
        }));
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l2, proxy2_app).await.unwrap() });

        let proxy_list = format!(
            "http://secretUser:secretPass@{a1}\nhttp://127.0.0.1:{}\n",
            a2.port()
        );
        let pool =
            Arc::new(ProxyPool::with_cooldown(&proxy_list, Duration::from_secs(60)).unwrap());
        let client = HttpClient::new_with_proxy(
            reqwest::Client::new(),
            Arc::new(CookieJar::default()),
            TlsProfile::Standard,
            Arc::clone(&pool),
        )
        .unwrap();

        let resp = client
            .get(Url::parse("http://remote-host.invalid/file.bin").unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "proxied-ok");
        assert_eq!(p1_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(p2_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        // Proxy 1 was placed on cooldown, Proxy 2 stayed healthy
        assert_eq!(pool.healthy_count(), 1);

        // Next call hits Proxy 2 which returns 509 -> places Proxy 2 on cooldown -> 0 healthy proxies left
        let exhausted = client
            .get(Url::parse("http://remote-host.invalid/file.bin").unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(exhausted.status().as_u16(), 509);
        assert_eq!(pool.healthy_count(), 0);

        let err = client
            .get(Url::parse("http://remote-host.invalid/file.bin").unwrap())
            .send()
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("cooldown"));
        assert!(!err.contains("secretUser"));
        assert!(!err.contains("secretPass"));
    }

    #[test]
    fn format_error_chain_walks_full_source_chain_without_duplication() {
        #[derive(Debug)]
        struct ChainErr {
            msg: String,
            inner: Option<Box<dyn std::error::Error + Send + Sync>>,
        }

        impl std::fmt::Display for ChainErr {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.msg)
            }
        }

        impl std::error::Error for ChainErr {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.inner
                    .as_deref()
                    .map(|e| e as &(dyn std::error::Error + 'static))
            }
        }

        let leaf = ChainErr {
            msg: "connection closed before message completed".to_string(),
            inner: None,
        };
        let middle = ChainErr {
            msg: "client error (SendRequest)".to_string(),
            inner: Some(Box::new(leaf)),
        };
        // Mimics wreq::Error Display embedding its immediate source ("client error (SendRequest)")
        let outer = ChainErr {
            msg: "error sending request for uri (https://example.invalid/100MB.bin): client error (SendRequest)"
                .to_string(),
            inner: Some(Box::new(middle)),
        };

        let formatted = format_error_chain(&outer);
        assert_eq!(
            formatted,
            "error sending request for uri (https://example.invalid/100MB.bin): client error (SendRequest): connection closed before message completed"
        );
    }

    #[cfg(feature = "browser-tls")]
    #[tokio::test]
    async fn browser_tls_falls_back_to_standard_when_server_drops_browser_ua() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    if req.contains("user-agent: mozilla/") {
                        // Simulate anti-hotlink server abruptly dropping browser UAs (nginx 444)
                        drop(sock);
                        return;
                    }
                    let resp = "HTTP/1.1 206 Partial Content\r\nContent-Length: 1\r\nContent-Range: bytes 0-0/104857600\r\nConnection: close\r\n\r\nX";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let standard = reqwest::Client::builder()
            .user_agent("winchr/0.1")
            .build()
            .unwrap();
        let client =
            HttpClient::new(standard, Arc::new(CookieJar::default()), TlsProfile::Chrome).unwrap();

        let resp = client
            .get(Url::parse(&format!("http://{addr}/100MB.bin")).unwrap())
            .header("Range", "bytes=0-0")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok()),
            Some("bytes 0-0/104857600")
        );
    }

    #[cfg(feature = "browser-tls")]
    #[tokio::test]
    async fn browser_tls_follows_redirect_statuses_and_updates_final_url() {
        let app = Router::new()
            .route(
                "/hop-301",
                any(|| async {
                    (
                        axum::http::StatusCode::MOVED_PERMANENTLY,
                        [(axum::http::header::LOCATION, "/hop-302")],
                    )
                }),
            )
            .route(
                "/hop-302",
                any(|| async {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/hop-303")],
                    )
                }),
            )
            .route(
                "/hop-303",
                any(|| async {
                    (
                        axum::http::StatusCode::SEE_OTHER,
                        [(axum::http::header::LOCATION, "/hop-307")],
                    )
                }),
            )
            .route(
                "/hop-307",
                any(|| async {
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [(axum::http::header::LOCATION, "/hop-308")],
                    )
                }),
            )
            .route(
                "/hop-308",
                any(|| async {
                    (
                        axum::http::StatusCode::PERMANENT_REDIRECT,
                        [(axum::http::header::LOCATION, "/cdn/final_release.exe")],
                    )
                }),
            )
            .route(
                "/cdn/final_release.exe",
                any(|headers: AxumHeaderMap| async move {
                    if headers.contains_key("range") {
                        (
                            axum::http::StatusCode::PARTIAL_CONTENT,
                            [("content-range", "bytes 0-0/4096")],
                            "X",
                        )
                    } else {
                        (
                            axum::http::StatusCode::OK,
                            [("content-length", "4096")],
                            "X",
                        )
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = HttpClient::new(
            reqwest::Client::new(),
            Arc::new(CookieJar::default()),
            TlsProfile::Chrome,
        )
        .unwrap();

        let resp = client
            .get(Url::parse(&format!("http://{addr}/hop-301")).unwrap())
            .header("Range", "bytes=0-0")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.final_url().path(), "/cdn/final_release.exe");
        assert_eq!(
            resp.headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok()),
            Some("bytes 0-0/4096")
        );
    }
}
