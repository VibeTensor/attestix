//! Privacy primitives for the action log: redaction, salted commitments and
//! sealed (encrypted) payloads.
//!
//! - `redact` removes secrets and personal data from free text before it is
//!   written anywhere.
//! - `commit` binds a payload under a 32-byte random salt, so a guessable payload
//!   ("approved", a phone number) cannot be confirmed from the hash alone.
//! - `seal` / `open` encrypt a payload with XChaCha20-Poly1305 under a per-subject
//!   key. Deleting the key (crypto-shredding) makes the payload unreadable; the
//!   chain and checkpoints still verify because they cover only the commitment.

use std::sync::LazyLock;

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::merkle::Hash;

const COMMIT_DOMAIN: &[u8] = b"attestix.commitment.v1\x00";
const NONCE_LEN: usize = 24;

/// (kind, pattern, replacement). Order matters: longer, more specific shapes first.
const RULES: &[(&str, &str, &str)] = &[
    (
        "private_key",
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        "[REDACTED:private_key]",
    ),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}",
        "[REDACTED:jwt]",
    ),
    (
        "bearer",
        r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}",
        "[REDACTED:bearer]",
    ),
    (
        "api_key",
        r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}",
        "[REDACTED:api_key]",
    ),
    (
        "secret",
        r#"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)"#,
        "${1}${2}[REDACTED:secret]",
    ),
    (
        "email",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "[REDACTED:email]",
    ),
    ("card", r"\b(?:\d[ -]?){12,18}\d\b", "[REDACTED:number]"),
    (
        "aadhaar",
        r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b",
        "[REDACTED:number]",
    ),
    (
        "phone",
        r"(?:\+\d{1,3}[ -]?)?\b(?:\d{5}[ -]?\d{5}|\d{3}[ -]?\d{3}[ -]?\d{4})\b",
        "[REDACTED:phone]",
    ),
    ("pan", r"\b[A-Z]{5}\d{4}[A-Z]\b", "[REDACTED:pan]"),
    ("ipv4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED:ip]"),
];

static COMPILED: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|(_, p, r)| (Regex::new(p).expect("built-in pattern"), *r))
        .collect()
});

/// Redact built-in secret/PII shapes plus `extra` regexes. Returns (text, matches).
pub fn redact(text: &str, extra: &[String]) -> Result<(String, usize), String> {
    let mut out = text.to_string();
    let mut count = 0;
    let custom: Vec<(Regex, &str)> = extra
        .iter()
        .map(|p| {
            Regex::new(p)
                .map(|r| (r, "[REDACTED:custom]"))
                .map_err(|e| format!("bad pattern {p:?}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    for (re, rep) in COMPILED
        .iter()
        .map(|(r, s)| (r, *s))
        .chain(custom.iter().map(|(r, s)| (r, *s)))
    {
        let n = re.find_iter(&out).count();
        if n > 0 {
            count += n;
            out = re.replace_all(&out, rep).into_owned();
        }
    }
    Ok((out, count))
}

pub fn commit(salt: &[u8], payload: &[u8]) -> Result<Hash, String> {
    if salt.len() != 32 {
        return Err("salt must be 32 bytes".into());
    }
    let mut h = Sha256::new();
    h.update(COMMIT_DOMAIN);
    h.update(salt);
    h.update(payload);
    Ok(h.finalize().into())
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, String> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| "key must be 32 bytes".to_string())
}

/// nonce || ciphertext, with `aad` authenticated but not encrypted.
pub fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let c = cipher(key)?;
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ct = c
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = nonce.to_vec();
    out.extend(ct);
    Ok(out)
}

pub fn open(key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let c = cipher(key)?;
    if sealed.len() < NONCE_LEN + 16 {
        return Err("sealed payload too short".into());
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    c.decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| "payload failed authentication (wrong key, wrong entry or tampered)".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> String {
        redact(s, &[]).unwrap().0
    }

    #[test]
    fn redacts_secrets_and_personal_data() {
        let cases = [
            ("mail ravi.k@example.co.in now", "mail [REDACTED:email] now"),
            (
                "Authorization: Bearer abcdefghijklmnop",
                "Authorization: [REDACTED:bearer]",
            ),
            ("key sk-proj-abcdefghijklmnopqrst", "key [REDACTED:api_key]"),
            ("aws AKIAABCDEFGHIJKLMNOP", "aws [REDACTED:api_key]"),
            ("password=hunter2&x=1", "password=[REDACTED:secret]&x=1"),
            ("api_key: \"abc def\"", "api_key: [REDACTED:secret]"),
            ("aadhaar 2345 6789 0123", "aadhaar [REDACTED:number]"),
            ("card 4111 1111 1111 1111", "card [REDACTED:number]"),
            ("call +91 98765 43210", "call [REDACTED:phone]"),
            ("call 9876543210", "call [REDACTED:phone]"),
            ("PAN ABCDE1234F", "PAN [REDACTED:pan]"),
            ("from 10.0.0.12", "from [REDACTED:ip]"),
            (
                "tok eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl",
                "tok [REDACTED:jwt]",
            ),
            (
                "-----BEGIN PRIVATE KEY-----\nMC4C\n-----END PRIVATE KEY-----",
                "[REDACTED:private_key]",
            ),
            ("Tool: search | 3 results", "Tool: search | 3 results"),
        ];
        for (input, want) in cases {
            assert_eq!(r(input), want, "{input}");
        }
        assert_eq!(redact("a@b.io x@y.io", &[]).unwrap().1, 2);
    }

    #[test]
    fn custom_patterns() {
        let (out, n) = redact("ticket INC-1234 for unit Alpha-7", &[r"Alpha-\d+".into()]).unwrap();
        assert_eq!(
            (out.as_str(), n),
            ("ticket INC-1234 for unit [REDACTED:custom]", 1)
        );
        assert!(redact("x", &["(".into()]).is_err());
    }

    #[test]
    fn commitments_are_salted() {
        let (s1, s2) = ([1u8; 32], [2u8; 32]);
        assert_eq!(commit(&s1, b"yes").unwrap(), commit(&s1, b"yes").unwrap());
        assert_ne!(commit(&s1, b"yes").unwrap(), commit(&s2, b"yes").unwrap());
        assert_ne!(commit(&s1, b"yes").unwrap(), commit(&s1, b"no").unwrap());
        assert!(commit(&[0u8; 31], b"").is_err());
    }

    #[test]
    fn seal_open() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"payload", b"entry-1").unwrap();
        assert_eq!(open(&key, &sealed, b"entry-1").unwrap(), b"payload");
        assert_ne!(
            seal(&key, b"payload", b"entry-1").unwrap(),
            sealed,
            "fresh nonce each time"
        );
        assert!(open(&[8u8; 32], &sealed, b"entry-1").is_err());
        assert!(open(&key, &sealed, b"entry-2").is_err());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&key, &bad, b"entry-1").is_err());
        assert!(open(&key, &sealed[..20], b"entry-1").is_err());
        assert!(seal(&key[..5], b"", b"").is_err());
        assert!(open(&key[..5], &sealed, b"").is_err());
    }
}
