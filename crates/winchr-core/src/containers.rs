use std::collections::HashSet;
use std::time::Duration;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use scraper::{Html, Selector};
use serde::Deserialize;
use tracing::warn;
use url::Url;

use crate::error::{CoreError, CoreResult};

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

const DEFAULT_DLC_SERVICE_URL: &str = "https://service.jdownloader.org/dlcrypt/service.php";
const DEFAULT_DCRYPT_URL: &str = "https://dcrypt.it/decrypt/paste";
const DLC_PYLO_KEY: [u8; 16] = *b"cb99b5cbc24db398";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerContents {
    pub package_name: Option<String>,
    pub urls: Vec<String>,
    pub passwords: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DlcResolverConfig {
    pub dlc_service_url: String,
    pub dcrypt_url: Option<String>,
}

impl Default for DlcResolverConfig {
    fn default() -> Self {
        Self {
            dlc_service_url: DEFAULT_DLC_SERVICE_URL.to_string(),
            dcrypt_url: Some(DEFAULT_DCRYPT_URL.to_string()),
        }
    }
}

pub fn is_torrent_payload(bytes: &[u8], filename_hint: Option<&str>) -> bool {
    let ext_hint = filename_hint
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext_hint.ends_with(".torrent") {
        return true;
    }

    if bytes.starts_with(b"d") {
        let prefix = &bytes[..bytes.len().min(256)];
        return prefix.windows(10).any(|w| w == b"8:announce")
            || prefix.windows(15).any(|w| w == b"13:announce-list")
            || prefix.windows(6).any(|w| w == b"4:info");
    }

    false
}

pub async fn parse_container_bytes(
    client: &reqwest::Client,
    bytes: &[u8],
    filename_hint: Option<&str>,
) -> CoreResult<ContainerContents> {
    parse_container_bytes_with_config(client, bytes, filename_hint, &DlcResolverConfig::default())
        .await
}

pub async fn parse_container_bytes_with_config(
    client: &reqwest::Client,
    bytes: &[u8],
    filename_hint: Option<&str>,
    dlc_config: &DlcResolverConfig,
) -> CoreResult<ContainerContents> {
    if bytes.is_empty() {
        return Err(CoreError::InvalidInput(
            "container file is empty".to_string(),
        ));
    }

    let text = std::str::from_utf8(bytes).map_err(|_| {
        CoreError::InvalidInput("container file must be valid UTF-8/ASCII text".to_string())
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput(
            "container file is empty".to_string(),
        ));
    }

    let ext_hint = filename_hint
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let is_xml = ext_hint.ends_with(".metalink")
        || ext_hint.ends_with(".meta4")
        || trimmed.starts_with("<?xml")
        || trimmed.contains("<metalink");

    if is_xml {
        return parse_metalink_container(trimmed, filename_hint);
    }

    if trimmed.starts_with("<dlc") || trimmed.contains("<dlc>") {
        return parse_dlc_xml(trimmed, filename_hint);
    }

    parse_dlc_container(client, trimmed, filename_hint, dlc_config).await
}

pub fn parse_metalink_container(
    xml_text: &str,
    filename_hint: Option<&str>,
) -> CoreResult<ContainerContents> {
    let doc = Html::parse_document(xml_text);
    let url_sel = Selector::parse("url, metaurl").expect("valid selector");
    let identity_sel = Selector::parse("identity").expect("valid selector");
    let file_sel = Selector::parse("file").expect("valid selector");

    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    for el in doc.select(&url_sel) {
        let candidate = el.text().collect::<String>();
        let candidate = candidate.trim();
        if let Ok(parsed) = Url::parse(candidate) {
            if parsed.scheme() == "http" || parsed.scheme() == "https" {
                let s = parsed.to_string();
                if seen.insert(s.clone()) {
                    urls.push(s);
                }
            }
        }
    }

    if urls.is_empty() {
        return Err(CoreError::Protocol(
            "metalink container contains no valid HTTP/HTTPS URLs".to_string(),
        ));
    }

    let identity = doc
        .select(&identity_sel)
        .next()
        .map(|el| el.text().collect::<String>().trim().to_string())
        .filter(|s| !s.is_empty());

    let first_file_name = doc
        .select(&file_sel)
        .next()
        .and_then(|el| el.value().attr("name"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let package_name = identity.or(first_file_name).or_else(|| {
        filename_hint
            .and_then(|n| n.rsplit_once('.').map(|(stem, _)| stem.to_string()))
            .filter(|s| !s.trim().is_empty())
    });

    Ok(ContainerContents {
        package_name,
        urls,
        passwords: Vec::new(),
    })
}

pub fn split_dlc_payload(raw_dlc: &str) -> Result<(Vec<u8>, &str), CoreError> {
    let compact: String = raw_dlc
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.len() <= 88 {
        return Err(CoreError::InvalidInput(
            "malformed .dlc container: payload shorter than 88-byte key block".to_string(),
        ));
    }
    if !compact.is_ascii() {
        return Err(CoreError::InvalidInput(
            "malformed .dlc container: non-ASCII characters in payload".to_string(),
        ));
    }
    let split_idx = compact.len() - 88;
    let key_len_offset = raw_dlc.trim().len().saturating_sub(88);
    let _ = key_len_offset;

    let cipher_b64 = &compact[..split_idx];
    let key_block = &compact[split_idx..];

    if key_block.len() != 88
        || !key_block
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err(CoreError::InvalidInput(
            "malformed .dlc container: invalid 88-byte key block".to_string(),
        ));
    }

    let cipher_bytes = decode_base64_padded(cipher_b64)
        .map_err(|e| CoreError::InvalidInput(format!("malformed .dlc base64 payload: {e}")))?;

    if cipher_bytes.is_empty() || cipher_bytes.len() % 16 != 0 {
        return Err(CoreError::InvalidInput(
            "malformed .dlc container: ciphertext length must be a non-zero multiple of 16 bytes"
                .to_string(),
        ));
    }

    // Preserve borrowed key slice from raw_dlc if no whitespace split it; otherwise error cleanly if malformed.
    let trimmed = raw_dlc.trim();
    let borrowed_key = if trimmed.len() >= 88 && trimmed.len() == compact.len() {
        &trimmed[trimmed.len() - 88..]
    } else {
        return Err(CoreError::InvalidInput(
            "malformed .dlc container: unexpected whitespace inside key block".to_string(),
        ));
    };

    Ok((cipher_bytes, borrowed_key))
}

async fn parse_dlc_container(
    client: &reqwest::Client,
    trimmed_dlc: &str,
    filename_hint: Option<&str>,
    config: &DlcResolverConfig,
) -> CoreResult<ContainerContents> {
    let (cipher_bytes, key_block) = split_dlc_payload(trimmed_dlc)?;

    let mut errors: Vec<String> = Vec::new();

    match exchange_dlc_key(client, &config.dlc_service_url, key_block).await {
        Ok(rc_bytes) => {
            if let Ok(contents) = decrypt_dlc_bytes(&cipher_bytes, &rc_bytes, filename_hint) {
                return Ok(contents);
            }
            errors.push("key exchange returned incompatible AES key".to_string());
        }
        Err(err) => {
            warn!("DLC service key exchange failed: {err}");
            errors.push(err);
        }
    }

    if let Some(ref dcrypt_url) = config.dcrypt_url {
        match fallback_dcrypt(client, dcrypt_url, trimmed_dlc, filename_hint).await {
            Ok(contents) => return Ok(contents),
            Err(err) => {
                warn!("dcrypt fallback failed: {err}");
                errors.push(err);
            }
        }
    }

    Err(CoreError::Protocol(format!(
        "failed to decrypt .dlc container ({})",
        errors.join("; ")
    )))
}

async fn exchange_dlc_key(
    client: &reqwest::Client,
    service_url: &str,
    key_block: &str,
) -> Result<Vec<u8>, String> {
    let resp = client
        .post(service_url)
        .form(&[
            ("srcType", "dlc"),
            ("destType", "pylo"),
            ("data", key_block),
            ("v", "1"),
        ])
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("DLC key exchange network error: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("DLC key service returned HTTP {status}"));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed reading DLC service response: {e}"))?;

    let rc_b64 = extract_xml_tag_value(&body, "rc")
        .ok_or_else(|| "DLC service response missing <rc> key block".to_string())?;
    let rc_bytes = decode_base64_padded(rc_b64.trim())
        .map_err(|e| format!("invalid base64 in <rc> response: {e}"))?;

    if rc_bytes.len() < 16 {
        return Err("DLC <rc> key shorter than 16 bytes".to_string());
    }
    Ok(rc_bytes)
}

#[derive(Debug, Deserialize)]
struct DcryptResponse {
    #[serde(default)]
    success: Option<DcryptSuccess>,
    #[serde(default)]
    form_errors: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct DcryptSuccess {
    #[serde(default)]
    links: Vec<String>,
    #[serde(default)]
    name: Option<String>,
}

async fn fallback_dcrypt(
    client: &reqwest::Client,
    dcrypt_url: &str,
    raw_dlc: &str,
    filename_hint: Option<&str>,
) -> Result<ContainerContents, String> {
    let resp = client
        .post(dcrypt_url)
        .form(&[("content", raw_dlc)])
        .timeout(Duration::from_secs(12))
        .send()
        .await
        .map_err(|e| format!("dcrypt fallback request failed: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("dcrypt returned HTTP {status}"));
    }

    let parsed: DcryptResponse = resp
        .json()
        .await
        .map_err(|e| format!("invalid dcrypt JSON response: {e}"))?;

    let Some(success) = parsed.success else {
        return Err(format!(
            "dcrypt could not decrypt container ({})",
            parsed
                .form_errors
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ));
    };

    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    for raw in success.links {
        if let Ok(u) = Url::parse(raw.trim()) {
            if u.scheme() == "http" || u.scheme() == "https" {
                let s = u.to_string();
                if seen.insert(s.clone()) {
                    urls.push(s);
                }
            }
        }
    }

    if urls.is_empty() {
        return Err("dcrypt returned no valid HTTP/HTTPS URLs".to_string());
    }

    let pkg_name = success
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            filename_hint
                .and_then(|n| n.rsplit_once('.').map(|(stem, _)| stem.to_string()))
                .filter(|s| !s.trim().is_empty())
        });

    Ok(ContainerContents {
        package_name: pkg_name,
        urls,
        passwords: Vec::new(),
    })
}

pub fn decrypt_dlc_bytes(
    cipher_bytes: &[u8],
    rc_bytes: &[u8],
    filename_hint: Option<&str>,
) -> CoreResult<ContainerContents> {
    if rc_bytes.len() < 16 {
        return Err(CoreError::Protocol(
            "DLC AES key must be at least 16 bytes".to_string(),
        ));
    }

    let mut direct_key = [0u8; 16];
    direct_key.copy_from_slice(&rc_bytes[..16]);
    if let Ok(contents) = decrypt_dlc_with_aes_key(cipher_bytes, &direct_key, filename_hint) {
        return Ok(contents);
    }

    // Legacy pyLoad / JDownloader service wraps the 16-byte RC key with AES-128-CBC/ECB using DLC_PYLO_KEY.
    if rc_bytes.len() >= 16 {
        let mut rc_buf = rc_bytes[..16].to_vec();
        if let Ok(unwrapped) = Aes128CbcDec::new(&DLC_PYLO_KEY.into(), &DLC_PYLO_KEY.into())
            .decrypt_padded_mut::<NoPadding>(&mut rc_buf)
        {
            if unwrapped.len() == 16 {
                let mut unwrapped_key = [0u8; 16];
                unwrapped_key.copy_from_slice(unwrapped);
                if let Ok(contents) =
                    decrypt_dlc_with_aes_key(cipher_bytes, &unwrapped_key, filename_hint)
                {
                    return Ok(contents);
                }
            }
        }
    }

    Err(CoreError::Protocol(
        "could not decrypt .dlc XML content with obtained key".to_string(),
    ))
}

pub fn decrypt_dlc_with_aes_key(
    cipher_bytes: &[u8],
    key: &[u8; 16],
    filename_hint: Option<&str>,
) -> CoreResult<ContainerContents> {
    if cipher_bytes.is_empty() || !cipher_bytes.len().is_multiple_of(16) {
        return Err(CoreError::InvalidInput(
            "DLC ciphertext must be a non-zero multiple of 16 bytes".to_string(),
        ));
    }

    let mut buf = cipher_bytes.to_vec();
    let plaintext = Aes128CbcDec::new(key.into(), key.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|e| CoreError::Protocol(format!("DLC AES decryption failed: {e}")))?;

    let mut trimmed = plaintext.to_vec();
    if let Some(&last) = trimmed.last() {
        let pad = last as usize;
        if (1..=16).contains(&pad)
            && trimmed.len() >= pad
            && trimmed[trimmed.len() - pad..].iter().all(|&b| b == last)
        {
            trimmed.truncate(trimmed.len() - pad);
        }
    }
    while trimmed.last() == Some(&0) {
        trimmed.pop();
    }

    let raw_text = String::from_utf8(trimmed)
        .map_err(|_| CoreError::Protocol("decrypted DLC payload is not UTF-8".to_string()))?;

    let xml_str = if raw_text.trim_start().starts_with('<') {
        raw_text
    } else if let Ok(decoded_xml) = decode_base64_padded(raw_text.trim()) {
        String::from_utf8(decoded_xml)
            .map_err(|_| CoreError::Protocol("decoded DLC inner XML is not UTF-8".to_string()))?
    } else {
        return Err(CoreError::Protocol(
            "decrypted DLC payload did not produce XML".to_string(),
        ));
    };

    parse_dlc_xml(&xml_str, filename_hint)
}

pub fn parse_dlc_xml(xml_str: &str, filename_hint: Option<&str>) -> CoreResult<ContainerContents> {
    if !xml_str.contains("<dlc") && !xml_str.contains("<package") {
        return Err(CoreError::Protocol(
            "decrypted payload is not valid DLC XML".to_string(),
        ));
    }

    let doc = Html::parse_document(xml_str);
    let pkg_sel = Selector::parse("package").expect("valid selector");
    let url_sel = Selector::parse("file url, url").expect("valid selector");
    let pw_sel = Selector::parse("password").expect("valid selector");

    let mut urls = Vec::new();
    let mut seen_urls = HashSet::new();
    for el in doc.select(&url_sel) {
        let raw = el.text().collect::<String>();
        let decoded = decode_maybe_base64(raw.trim());
        if let Ok(u) = Url::parse(decoded.trim()) {
            if u.scheme() == "http" || u.scheme() == "https" {
                let s = u.to_string();
                if seen_urls.insert(s.clone()) {
                    urls.push(s);
                }
            }
        }
    }

    if urls.is_empty() {
        return Err(CoreError::Protocol(
            ".dlc container decoded cleanly but contained no HTTP/HTTPS URLs".to_string(),
        ));
    }

    let mut package_name: Option<String> = None;
    let mut passwords = Vec::new();
    let mut seen_pw = HashSet::new();

    if let Some(pkg) = doc.select(&pkg_sel).next() {
        if let Some(raw_name) = pkg.value().attr("name") {
            let decoded = decode_maybe_base64(raw_name.trim());
            let clean = decoded.trim().to_string();
            if !clean.is_empty() {
                package_name = Some(clean);
            }
        }
        if let Some(raw_pws) = pkg.value().attr("passwords") {
            let decoded = decode_maybe_base64(raw_pws.trim());
            collect_password_tokens(&decoded, &mut passwords, &mut seen_pw);
        }
    }

    for el in doc.select(&pw_sel) {
        let raw = el.text().collect::<String>();
        let decoded = decode_maybe_base64(raw.trim());
        collect_password_tokens(&decoded, &mut passwords, &mut seen_pw);
    }

    if package_name.is_none() {
        package_name = filename_hint
            .and_then(|n| n.rsplit_once('.').map(|(stem, _)| stem.to_string()))
            .filter(|s| !s.trim().is_empty());
    }

    Ok(ContainerContents {
        package_name,
        urls,
        passwords,
    })
}

fn collect_password_tokens(raw: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(json_list) = serde_json::from_str::<Vec<String>>(trimmed) {
        for item in json_list {
            let p = item.trim();
            if !p.is_empty() && seen.insert(p.to_string()) {
                out.push(p.to_string());
            }
        }
        return;
    }
    for line in trimmed.split(['\n', '\r', ',']) {
        let p = line.trim().trim_matches('"');
        if !p.is_empty() && seen.insert(p.to_string()) {
            out.push(p.to_string());
        }
    }
}

fn decode_maybe_base64(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return raw.to_string();
    }
    if raw.len() >= 4
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        if let Ok(bytes) = decode_base64_padded(raw) {
            if let Ok(txt) = String::from_utf8(bytes) {
                if !txt
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\r')
                {
                    return txt;
                }
            }
        }
    }
    raw.to_string()
}

fn decode_base64_padded(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let mut clean: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    while !clean.len().is_multiple_of(4) {
        clean.push('=');
    }
    STANDARD.decode(&clean)
}

fn extract_xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(&xml[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut};
    use axum::routing::post;
    use axum::Router;
    use tokio::net::TcpListener;

    fn encrypt_dlc_xml(key: [u8; 16], xml: &str, key_block_88: &str) -> Vec<u8> {
        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        let xml_b64 = STANDARD.encode(xml.as_bytes());
        let plain = xml_b64.as_bytes();
        let mut buf = vec![0u8; plain.len() + 16];
        buf[..plain.len()].copy_from_slice(plain);
        let ct = Aes128CbcEnc::new(&key.into(), &key.into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plain.len())
            .unwrap();
        let payload_b64 = STANDARD.encode(ct);
        format!("{payload_b64}{key_block_88}").into_bytes()
    }

    #[tokio::test]
    async fn malformed_dlc_inputs_fail_gracefully_without_panicking() {
        let client = reqwest::Client::new();
        let cfg = DlcResolverConfig {
            dlc_service_url: "http://127.0.0.1:9/unreachable".to_string(),
            dcrypt_url: None,
        };

        for bad_bytes in [
            b"".as_slice(),
            b"   ".as_slice(),
            b"too-short-dlc".as_slice(),
            b"\xff\xfe\xfd\x00".as_slice(),
            &[b'!'; 120],
            &[b'A'; 95], // invalid ciphertext length after 88-byte key split
        ] {
            let res =
                parse_container_bytes_with_config(&client, bad_bytes, Some("bad.dlc"), &cfg).await;
            assert!(res.is_err(), "expected clean error for malformed .dlc");
        }
    }

    #[tokio::test]
    async fn decrypts_dlc_via_key_exchange_and_extracts_package_urls_and_passwords() {
        let key: [u8; 16] = *b"0123456789abcdef";
        let rc_b64 = STANDARD.encode(key);
        let expected_key_block = "A".repeat(88);

        let xml = format!(
            r#"<dlc><content><package name="{pkg}" passwords="{pws}"><file><url>{u1}</url></file><file><url>{u2}</url></file></package></content></dlc>"#,
            pkg = STANDARD.encode("Season Pack"),
            pws = STANDARD.encode("[\"dlc-pass-1\", \"dlc-pass-2\"]"),
            u1 = STANDARD.encode("https://files.example.org/part1.rar"),
            u2 = STANDARD.encode("https://files.example.org/part2.rar"),
        );
        let dlc_bytes = encrypt_dlc_xml(key, &xml, &expected_key_block);

        let app = Router::new().route(
            "/service.php",
            post(move || {
                let rc = rc_b64.clone();
                async move { format!("<rc>{rc}</rc>") }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = DlcResolverConfig {
            dlc_service_url: format!("http://{addr}/service.php"),
            dcrypt_url: None,
        };

        let contents = parse_container_bytes_with_config(
            &reqwest::Client::new(),
            &dlc_bytes,
            Some("test.dlc"),
            &cfg,
        )
        .await
        .unwrap();

        assert_eq!(contents.package_name.as_deref(), Some("Season Pack"));
        assert_eq!(
            contents.urls,
            vec![
                "https://files.example.org/part1.rar".to_string(),
                "https://files.example.org/part2.rar".to_string()
            ]
        );
        assert_eq!(
            contents.passwords,
            vec!["dlc-pass-1".to_string(), "dlc-pass-2".to_string()]
        );
    }

    #[tokio::test]
    async fn parses_metalink_and_meta4_containers() {
        let metalink = r#"<?xml version="1.0" encoding="UTF-8"?>
        <metalink xmlns="urn:ietf:params:xml:ns:metalink">
          <identity>Ubuntu Live</identity>
          <file name="ubuntu.iso">
            <url priority="1">https://mirror.example.org/ubuntu.iso</url>
            <url priority="2">ftp://ignored.example.org/ubuntu.iso</url>
          </file>
        </metalink>"#;

        let parsed = parse_container_bytes(
            &reqwest::Client::new(),
            metalink.as_bytes(),
            Some("ubuntu.meta4"),
        )
        .await
        .unwrap();

        assert_eq!(parsed.package_name.as_deref(), Some("Ubuntu Live"));
        assert_eq!(
            parsed.urls,
            vec!["https://mirror.example.org/ubuntu.iso".to_string()]
        );
    }
}
