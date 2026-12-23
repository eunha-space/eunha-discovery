//! HTTP Message Signatures (RFC 9421) as FASP uses them. ojak signs and
//! verifies; what is here is the protocol's policy: what a signature has to
//! cover, and how old it may be.

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ojak::sig::rfc9421::{self, VerifyingKey};

/// How old a request's signature may be, in seconds.
pub const MAX_AGE: i64 = 5 * 60;
/// How far ahead of ours a signer's clock may run, in seconds.
pub const MAX_DRIFT: i64 = 60;

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// A new Ed25519 private key, as PKCS#8 PEM.
pub fn generate_ed25519() -> anyhow::Result<String> {
    ojak::sig::integrity::generate_ed25519_key(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// The seed and the public key of a PEM private key.
pub fn parse_ed25519(pem: &str) -> anyhow::Result<([u8; 32], [u8; 32])> {
    ojak::sig::integrity::parse_ed25519_key(pem).map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn encode_key(raw: &[u8; 32]) -> String {
    BASE64.encode(raw)
}

pub fn decode_key(value: &str) -> Option<[u8; 32]> {
    BASE64.decode(value).ok()?.try_into().ok()
}

/// The `keyid` a request's signature names.
pub fn key_id(headers: &HeaderMap) -> Option<String> {
    rfc9421::key_id(&joined(headers, "signature-input")?)
}

/// Checks a request: signed over `@method`, `@target-uri` and
/// `content-digest`, by `key`, within the last five minutes, with a SHA-256
/// digest that is its body's.
pub fn verify_request(
    method: &str,
    target_uri: &str,
    headers: &HeaderMap,
    body: &[u8],
    key: &VerifyingKey<'_>,
    now: i64,
) -> Result<(), String> {
    let input = joined(headers, "signature-input").ok_or("no signature-input")?;
    let signature = joined(headers, "signature").ok_or("no signature")?;
    covers(&input, &["@method", "@target-uri", "content-digest"])?;
    let created = rfc9421::created_at(&input).ok_or("no created parameter")?;
    if created < now - MAX_AGE {
        return Err("the signature is too old".into());
    }
    if created > now + MAX_DRIFT {
        return Err("the signature is from the future".into());
    }
    if rfc9421::expires_at(&input).is_some_and(|expires| expires < now) {
        return Err("the signature has expired".into());
    }
    let digest = check_digest(headers, body)?;
    let fields = fields(headers);
    rfc9421::verify_request(
        method,
        target_uri,
        &input,
        &signature,
        Some(&digest),
        body,
        &borrowed(&fields),
        key,
    )
    .map_err(|e| e.to_string())
}

/// Checks a server's answer: signed over `@status` and `content-digest`.
pub fn verify_response(
    status: u16,
    headers: &HeaderMap,
    body: &[u8],
    key: &[u8; 32],
) -> Result<(), String> {
    let input = joined(headers, "signature-input").ok_or("no signature-input")?;
    let signature = joined(headers, "signature").ok_or("no signature")?;
    covers(&input, &["@status", "content-digest"])?;
    check_digest(headers, body)?;
    let fields = fields(headers);
    rfc9421::verify_response(
        status,
        &input,
        &signature,
        &borrowed(&fields),
        &VerifyingKey::Ed25519(key),
    )
    .map_err(|e| e.to_string())
}

fn covers(input: &str, wanted: &[&str]) -> Result<(), String> {
    let covered = rfc9421::covered_components(input).ok_or("unreadable signature-input")?;
    match wanted.iter().find(|w| !covered.iter().any(|c| c == *w)) {
        Some(missing) => Err(format!("the signature does not cover {missing}")),
        None => Ok(()),
    }
}

/// The `Content-Digest`, once its SHA-256 member is known to be the body's.
fn check_digest(headers: &HeaderMap, body: &[u8]) -> Result<String, String> {
    let sent = joined(headers, "content-digest").ok_or("no content-digest")?;
    let expected = rfc9421::content_digest(body);
    if sent.split(',').any(|member| member.trim() == expected) {
        Ok(sent)
    } else {
        Err("the content-digest is not the body's".into())
    }
}

fn joined(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

fn fields(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
        .collect()
}

fn borrowed(fields: &[(String, String)]) -> Vec<(&str, &str)> {
    fields
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect()
}
