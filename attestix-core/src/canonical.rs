//! Attestix canonical JSON, the bytes every Attestix Ed25519 JSON signature
//! covers (`attestix/auth/crypto.py` `canonicalize_json`). Not RFC 8785:
//! strings are NFC, keys sort by code point, whole floats print as integers,
//! other floats as Python `repr`, and non-ASCII stays raw UTF-8.
//!
//! The walk over Python objects is in `lib.rs` (`python::canonical_json`); this
//! module holds the pieces that need no Python, so `cargo test` covers them.

/// Appends `s` as a JSON string exactly as Python's
/// `json.dumps(..., ensure_ascii=False)` writes it: `"` and `\` escaped, the
/// five short escapes, every other control character below 0x20 as a
/// lowercase `\u00XX`, and everything else (DEL, U+2028, non-ASCII) raw.
pub fn push_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for &b in s.as_bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x00..=0x1f => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            // UTF-8 continuation and lead bytes are all >= 0x80: copied as is.
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// True when the Ed25519 signature over `message` verifies under the raw
/// 32-byte `public_key` (strict RFC 8032 checks). False for any malformed input.
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    crate::verify::verify_sig(public_key, message, signature).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn s(text: &str) -> String {
        let mut out = Vec::new();
        push_str(&mut out, text);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn escapes_match_python_json_dumps() {
        // Expected values are Python 3.12 json.dumps(x, ensure_ascii=False).
        assert_eq!(s(""), r#""""#);
        assert_eq!(s(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(s("\n\r\t\u{8}\u{c}"), r#""\n\r\t\b\f""#);
        assert_eq!(s("\u{0}\u{1}\u{1f}"), r#""\u0000\u0001\u001f""#);
        assert_eq!(s("\u{7f}\u{2028}/"), "\"\u{7f}\u{2028}/\"");
        assert_eq!(s("caf\u{e9} \u{1f600}"), "\"caf\u{e9} \u{1f600}\"");
    }

    #[test]
    fn signature_check() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let sig = sk.sign(b"{\"a\":1}").to_bytes();
        assert!(ed25519_verify(&pk, b"{\"a\":1}", &sig));
        assert!(!ed25519_verify(&pk, b"{\"a\":2}", &sig));
        assert!(!ed25519_verify(&pk, b"{\"a\":1}", &sig[..63]));
        assert!(!ed25519_verify(&pk[..31], b"{\"a\":1}", &sig));
    }
}
