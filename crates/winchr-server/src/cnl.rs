use std::sync::Arc;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, options, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tracing::{info, warn};
use url::Url;

use crate::AppState;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/jdcheck.js", get(jdcheck))
        .route("/flash/addcrypted2", post(addcrypted2))
        .route("/flash/addcrypted2", options(cors_preflight))
        .route("/jdcheck.js", options(cors_preflight))
        .with_state(state)
}

async fn jdcheck() -> Response {
    let mut resp = (StatusCode::OK, "jdownloader=true;").into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    resp
}

async fn cors_preflight() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    resp
}

async fn addcrypted2(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.len() > 1024 * 1024 {
        warn!("Click'n'Load addcrypted2 payload exceeded 1 MiB limit");
        return cors_response(StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
    }

    let mut crypted: Option<String> = None;
    let mut jk: Option<String> = None;
    let mut source: Option<String> = None;
    let mut passwords: Vec<String> = Vec::new();

    for (k, v) in url::form_urlencoded::parse(&body) {
        match k.as_ref() {
            "crypted" => crypted = Some(v.into_owned()),
            "jk" => jk = Some(v.into_owned()),
            "source" => source = Some(v.into_owned()),
            "passwords" | "password" => {
                for line in v.lines() {
                    let pw = line.trim();
                    if !pw.is_empty() {
                        passwords.push(pw.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    let (Some(crypted_val), Some(jk_val)) = (crypted, jk) else {
        warn!("Click'n'Load addcrypted2 missing crypted or jk field");
        return cors_response(StatusCode::BAD_REQUEST, "missing crypted or jk");
    };

    match decrypt_and_grab_cnl(
        &state.engine,
        &crypted_val,
        &jk_val,
        source.as_deref(),
        passwords,
    )
    .await
    {
        Ok(pkg) => {
            info!(
                package_id = %pkg.package.id,
                url_count = pkg.downloads.len(),
                "Click'n'Load decrypted and staged URLs into LinkGrabber"
            );
            cors_response(StatusCode::OK, "success\r\n")
        }
        Err(winchr_core::CoreError::InvalidInput(msg)) => {
            warn!("Click'n'Load payload rejected: {msg}");
            cors_response(StatusCode::BAD_REQUEST, &msg)
        }
        Err(err) => {
            warn!("Click'n'Load failed to probe decrypted URLs: {err}");
            cors_response(StatusCode::INTERNAL_SERVER_ERROR, "failed to grab URLs")
        }
    }
}

pub async fn decrypt_and_grab_cnl(
    engine: &winchr_core::CoreEngine,
    crypted: &str,
    jk: &str,
    source_or_package: Option<&str>,
    passwords: Vec<String>,
) -> winchr_core::CoreResult<winchr_core::PackageWithDownloads> {
    let urls = decrypt_cnl_payload(crypted, jk).map_err(winchr_core::CoreError::InvalidInput)?;
    if urls.is_empty() {
        return Err(winchr_core::CoreError::InvalidInput(
            "no valid URLs found".to_string(),
        ));
    }

    let pkg_name = source_or_package.and_then(sanitize_cnl_package_name);
    // Click'n'Load strictly stages candidates into LinkGrabber: never auto-start, never override save_dir.
    engine
        .grab_urls_with_full_options(urls, pkg_name, None, false, false, passwords)
        .await
}

fn sanitize_cnl_package_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .replace("..", "_")
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .take(120)
        .collect();
    let final_name = cleaned.trim().to_string();
    if final_name.is_empty() {
        None
    } else {
        Some(final_name)
    }
}

fn cors_response(status: StatusCode, body: &str) -> Response {
    let mut resp = (status, body.to_string()).into_response();
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    resp
}

pub fn decrypt_cnl_payload(crypted_b64: &str, jk: &str) -> Result<Vec<String>, String> {
    let key = extract_hex_key_from_jk(jk)?;

    let mut clean_b64: String = crypted_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if clean_b64.is_empty() {
        return Err("empty crypted payload".to_string());
    }
    while !clean_b64.len().is_multiple_of(4) {
        clean_b64.push('=');
    }

    let mut ciphertext = STANDARD
        .decode(&clean_b64)
        .map_err(|e| format!("invalid base64 payload: {e}"))?;

    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err("ciphertext length must be a non-zero multiple of 16 bytes".to_string());
    }

    let plaintext = Aes128CbcDec::new(&key.into(), &key.into())
        .decrypt_padded_mut::<NoPadding>(&mut ciphertext)
        .map_err(|e| format!("AES-128-CBC decryption failed: {e}"))?;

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

    let decoded = String::from_utf8_lossy(&trimmed);
    let mut urls = Vec::new();
    for line in decoded.lines() {
        let candidate = line.trim();
        if candidate.is_empty() {
            continue;
        }
        if let Ok(parsed) = Url::parse(candidate) {
            if parsed.scheme() == "http" || parsed.scheme() == "https" {
                urls.push(parsed.to_string());
            }
        }
    }

    Ok(urls)
}

pub fn extract_hex_key_from_jk(jk: &str) -> Result<[u8; 16], String> {
    // Prefer a 32-char hex literal enclosed in single or double quotes.
    for quote in ['\'', '"'] {
        let mut rest = jk;
        while let Some(start) = rest.find(quote) {
            let after = &rest[start + 1..];
            if let Some(end) = after.find(quote) {
                let candidate = after[..end].trim();
                if candidate.len() == 32 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return decode_hex_16(candidate);
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }

    // Fallback: scan for any standalone 32-char hex token bounded by non-hex characters.
    let bytes = jk.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start == 32 {
                return decode_hex_16(&jk[start..i]);
            }
        } else {
            i += 1;
        }
    }

    Err("could not extract 32-char hex key from jk".to_string())
}

fn decode_hex_16(hex: &str) -> Result<[u8; 16], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return Err("expected 32 hex chars".to_string());
    }
    let mut out = [0u8; 16];
    for (idx, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex digit".to_string())?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut};

    fn encrypt_zero_padded(key: [u8; 16], plaintext: &[u8]) -> String {
        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        let padded_len = ((plaintext.len() / 16) + 1) * 16;
        let mut buf = vec![0u8; padded_len];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let ct = Aes128CbcEnc::new(&key.into(), &key.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, padded_len)
            .unwrap();
        STANDARD.encode(ct)
    }

    fn encrypt_pkcs7(key: [u8; 16], plaintext: &[u8]) -> String {
        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        let mut buf = vec![0u8; plaintext.len() + 16];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let ct = Aes128CbcEnc::new(&key.into(), &key.into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .unwrap();
        STANDARD.encode(ct)
    }

    #[test]
    fn extracts_key_safely_from_jk_variants() {
        let k1 =
            extract_hex_key_from_jk("function f(){ return '0123456789abcdef0123456789abcdef';}")
                .unwrap();
        let k2 =
            extract_hex_key_from_jk("function f(){return \"0123456789ABCDEF0123456789ABCDEF\";}")
                .unwrap();
        assert_eq!(k1, k2);
        assert!(extract_hex_key_from_jk("function f(){ return 'short'; }").is_err());
    }

    #[test]
    fn decrypts_zero_padded_and_pkcs7_cnl_payloads() {
        let hex_key = "00112233445566778899aabbccddeeff";
        let key = decode_hex_16(hex_key).unwrap();
        let jk = format!("function f(){{ return '{hex_key}';}}");
        let payload = b"https://example.com/a.zip\r\nhttps://example.com/b.iso\nnot-a-url\nftp://ignored.org/c";

        let crypted_zero = encrypt_zero_padded(key, payload);
        let urls_zero = decrypt_cnl_payload(&crypted_zero, &jk).unwrap();
        assert_eq!(
            urls_zero,
            vec![
                "https://example.com/a.zip".to_string(),
                "https://example.com/b.iso".to_string()
            ]
        );

        let crypted_pkcs7 = encrypt_pkcs7(key, payload);
        let urls_pkcs7 = decrypt_cnl_payload(&crypted_pkcs7, &jk).unwrap();
        assert_eq!(urls_pkcs7, urls_zero);
    }
}
