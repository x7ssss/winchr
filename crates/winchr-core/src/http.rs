use std::collections::HashMap;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, COOKIE};
use reqwest::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cookies::CookieJar;
use crate::error::{CoreError, CoreResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
}

#[derive(Clone)]
pub struct HttpClient {
    inner: Arc<HttpClientInner>,
}

struct HttpClientInner {
    standard: reqwest::Client,
    cookie_jar: Arc<CookieJar>,
    profile: RwLock<TlsProfile>,
    #[cfg(feature = "browser-tls")]
    chrome: wreq::Client,
    #[cfg(feature = "browser-tls")]
    firefox: wreq::Client,
    #[cfg(feature = "browser-tls")]
    safari: wreq::Client,
}

impl HttpClient {
    pub fn new(
        standard: reqwest::Client,
        cookie_jar: Arc<CookieJar>,
        initial_profile: TlsProfile,
    ) -> CoreResult<Self> {
        #[cfg(feature = "browser-tls")]
        let (chrome, firefox, safari) = (
            build_wreq_client(wreq_util::Emulation::Chrome149)?,
            build_wreq_client(wreq_util::Emulation::Firefox151)?,
            build_wreq_client(wreq_util::Emulation::Safari26_4)?,
        );

        Ok(Self {
            inner: Arc::new(HttpClientInner {
                standard,
                cookie_jar,
                profile: RwLock::new(initial_profile),
                #[cfg(feature = "browser-tls")]
                chrome,
                #[cfg(feature = "browser-tls")]
                firefox,
                #[cfg(feature = "browser-tls")]
                safari,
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

    pub fn request(&self, method: HttpMethod, url: Url) -> HttpRequestBuilder<'_> {
        HttpRequestBuilder {
            client: self,
            method,
            url,
            headers: Vec::new(),
            body: None,
            timeout: None,
            use_cookies: true,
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

        match self.client.effective_profile() {
            TlsProfile::Standard => {
                send_reqwest(
                    &self.client.inner.standard,
                    self.method,
                    self.url,
                    header_map,
                    self.body,
                    self.timeout,
                )
                .await
            }
            #[cfg(feature = "browser-tls")]
            profile => {
                let wreq_client = match profile {
                    TlsProfile::Chrome => &self.client.inner.chrome,
                    TlsProfile::Firefox => &self.client.inner.firefox,
                    TlsProfile::Safari => &self.client.inner.safari,
                    TlsProfile::Standard => unreachable!(),
                };
                send_wreq(
                    wreq_client,
                    self.method,
                    self.url,
                    header_map,
                    self.body,
                    self.timeout,
                )
                .await
            }
            #[cfg(not(feature = "browser-tls"))]
            _ => unreachable!("effective_profile returns Standard when browser-tls is disabled"),
        }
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
fn build_wreq_client(emulation: wreq_util::Profile) -> CoreResult<wreq::Client> {
    wreq::Client::builder()
        .emulation(emulation)
        .connect_timeout(Duration::from_secs(15))
        .tcp_keepalive(Duration::from_secs(30))
        .build()
        .map_err(CoreError::from)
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
}
