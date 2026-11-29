//! Auth helpers for Cloudflare Workers: salted SHA-256 password hashing (tuned for Workers Free
//! 10ms CPU budget), constant-time comparisons, session cookies, and OAuth public client IDs.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use worker::{Env, Headers};

pub const SESSION_COOKIE_NAME: &str = "route_session";
pub const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let _ = getrandom::getrandom(&mut buf);
    buf
}

pub fn random_hex(num_bytes: usize) -> String {
    hex_encode(&random_bytes(num_bytes))
}

pub fn random_url_token(num_bytes: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(num_bytes))
}

pub fn pkce_s256(verifier: &str) -> String {
    let hash = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash)
}

pub fn generate_gateway_key_value() -> String {
    format!("rr-sk-{}", random_hex(20))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hash_password(plaintext: &str) -> String {
    let salt = random_bytes(16);
    let digest = stretch_sha256(&salt, plaintext.as_bytes(), 2_048);
    format!("v2${}${}", hex_encode(&salt), hex_encode(&digest))
}

pub fn verify_password_hash(candidate: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let rounds = match parts.next() {
        Some("v2") => 2_048,
        Some("v1") => 50_000,
        _ => return false,
    };
    let (Some(salt_hex), Some(hash_hex)) = (parts.next(), parts.next()) else {
        return false;
    };
    let (Some(salt), Some(expected)) = (hex_decode(salt_hex), hex_decode(hash_hex)) else {
        return false;
    };
    let actual = stretch_sha256(&salt, candidate.as_bytes(), rounds);
    constant_time_eq(&actual, &expected)
}

fn stretch_sha256(salt: &[u8], password: &[u8], rounds: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(password);
    let mut out: [u8; 32] = h.finalize().into();
    for _ in 0..rounds {
        let mut round = Sha256::new();
        round.update(out);
        round.update(salt);
        out = round.finalize().into();
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

pub fn extract_cookie(headers: &Headers, name: &str) -> Option<String> {
    let raw = headers.get("Cookie").ok().flatten()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, max_age: i64, is_https: bool) -> String {
    if is_https {
        format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={max_age}"
        )
    } else {
        format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
        )
    }
}

pub fn env_opt(env: &Env, name: &str) -> Option<String> {
    env.secret(name)
        .or_else(|_| env.var(name))
        .ok()
        .map(|v| v.to_string())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

const MASK: &[u8] = b"omniroute-public-v1";

fn unmask(bytes: &[u8]) -> String {
    bytes
        .iter()
        .enumerate()
        .map(|(i, b)| (b ^ MASK[i % MASK.len()]) as char)
        .collect()
}

pub fn claude_oauth_client_id(env: &Env) -> String {
    env_opt(env, "CLAUDE_OAUTH_CLIENT_ID").unwrap_or_else(|| {
        unmask(&[
            86, 9, 95, 10, 64, 90, 69, 21, 72, 72, 70, 68, 0, 65, 93, 87, 73, 79, 28, 87, 85, 11,
            13, 95, 90, 76, 64, 81, 73, 65, 76, 84, 94, 15, 86, 72,
        ])
    })
}

pub fn codex_oauth_client_id(env: &Env) -> String {
    env_opt(env, "CODEX_OAUTH_CLIENT_ID").unwrap_or_else(|| {
        unmask(&[
            14, 29, 30, 54, 55, 34, 26, 21, 8, 104, 53, 47, 85, 95, 15, 83, 110, 29, 105, 14, 53,
            30, 94, 26, 29, 20, 26, 11,
        ])
    })
}

pub fn antigravity_oauth_client_id(env: &Env) -> String {
    env_opt(env, "ANTIGRAVITY_OAUTH_CLIENT_ID").unwrap_or_else(|| {
        unmask(&[
            94, 93, 89, 88, 66, 95, 67, 68, 83, 29, 69, 76, 83, 65, 29, 14, 69, 5, 66, 6, 3, 92, 1,
            64, 94, 25, 23, 23, 72, 66, 70, 87, 26, 29, 12, 65, 25, 91, 7, 89, 9, 93, 66, 92, 16,
            4, 75, 76, 0, 5, 17, 66, 14, 12, 66, 17, 93, 10, 24, 29, 12, 0, 12, 26, 26, 17, 72, 30,
            1, 76, 15, 6, 14,
        ])
    })
}

pub fn antigravity_oauth_client_secret(env: &Env) -> String {
    env_opt(env, "ANTIGRAVITY_OAUTH_CLIENT_SECRET").unwrap_or_else(|| {
        unmask(&[
            40, 34, 45, 58, 34, 55, 88, 63, 80, 21, 54, 34, 48, 88, 81, 85, 97, 18, 125, 37, 92, 3,
            37, 48, 87, 6, 44, 38, 25, 10, 67, 19, 40, 40, 5,
        ])
    })
}
