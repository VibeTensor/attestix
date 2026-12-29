//! Strict readers shared by the delegation chain, approval and decision record
//! checks. Every SDK must read the same claims from the same bytes, so this
//! refuses what parsers disagree on: repeated keys, integers outside I-JSON
//! (+/- 2^53 - 1, the NB-1 lesson), deep nesting, padded or non-canonical
//! base64url, and header fields other than the two we write.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

pub const MAX_SAFE: i64 = (1 << 53) - 1;

#[derive(Clone, Copy)]
struct Strict {
    depth: usize,
    floats: bool,
}

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

fn int<E: de::Error>(v: i128) -> Result<Value, E> {
    if v.unsigned_abs() > MAX_SAFE as u128 {
        return Err(E::custom("integer outside the I-JSON range"));
    }
    Ok(Value::from(v as i64))
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        int(v as i128)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        int(v as i128)
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        if !self.floats {
            return Err(E::custom("only integers are allowed here"));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let inner = self.nested()?;
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(inner)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let inner = self.nested()?;
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let v = map.next_value_seed(inner)?;
            if out.insert(k, v).is_some() {
                return Err(de::Error::custom("repeated key"));
            }
        }
        Ok(Value::Object(out))
    }
}

impl Strict {
    fn nested<E: de::Error>(self) -> Result<Strict, E> {
        if self.depth == 0 {
            return Err(E::custom("nested too deeply"));
        }
        Ok(Strict {
            depth: self.depth - 1,
            floats: self.floats,
        })
    }
}

/// True when every integer literal outside strings fits I-JSON. serde_json
/// reads integers above u64 as floats, so the visitor alone cannot see them.
fn integer_literals_in_range(text: &[u8]) -> bool {
    let (mut i, mut in_str) = (0, false);
    while i < text.len() {
        let b = text[i];
        if in_str {
            match b {
                b'\\' => i += 1,
                b'"' => in_str = false,
                _ => {}
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'-' || b.is_ascii_digit() {
            let start = i;
            while i < text.len()
                && matches!(text[i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                i += 1;
            }
            let tok = &text[start..i];
            if !tok.iter().any(|c| matches!(c, b'.' | b'e' | b'E')) {
                let digits = tok.iter().filter(|c| c.is_ascii_digit()).count();
                if digits > 16 {
                    return false;
                }
            }
            continue;
        }
        i += 1;
    }
    true
}

/// Parse JSON text strictly. `floats` allows non-integer numbers (call
/// arguments may hold them; signed claims and records may not).
pub fn parse(text: &[u8], max_len: usize, depth: usize, floats: bool) -> Result<Value, String> {
    if text.len() > max_len {
        return Err(format!("larger than {max_len} bytes"));
    }
    if !integer_literals_in_range(text) {
        return Err("integer outside the I-JSON range".into());
    }
    let mut de = serde_json::Deserializer::from_slice(text);
    let v = Strict { depth, floats }
        .deserialize(&mut de)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v)
}

/// RFC 8785 bytes of an already strict value.
pub fn jcs(v: &Value) -> Result<Vec<u8>, String> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| e.to_string())
}

pub fn sha256_hex(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(b)))
}

pub fn b64(text: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "not canonical unpadded base64url".to_string())
}

/// A did:key public key: Ed25519 (JOSE `EdDSA`) or P-256 (JOSE `ES256`, for
/// HSM and Azure Key Vault keys, which have no Ed25519).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PubKey {
    Ed25519([u8; 32]),
    P256([u8; 33]),
}

impl PubKey {
    pub fn alg(&self) -> &'static str {
        match self {
            PubKey::Ed25519(_) => "EdDSA",
            PubKey::P256(_) => "ES256",
        }
    }

    /// Raw 64-byte signature check. ES256 is r||s over SHA-256 and must be
    /// low-S, so a third party cannot re-encode a signature (record hashes
    /// include it). Small-order Ed25519 keys fail `verify_strict`.
    pub fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
        match self {
            PubKey::Ed25519(pk) => crate::canonical::ed25519_verify(pk, message, sig),
            PubKey::P256(pk) => {
                use p256::ecdsa::signature::Verifier;
                use p256::elliptic_curve::scalar::IsHigh;
                let (Ok(vk), Ok(sig)) = (
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(pk),
                    p256::ecdsa::Signature::from_slice(sig),
                ) else {
                    return false;
                };
                !bool::from(sig.s().is_high()) && vk.verify(message, &sig).is_ok()
            }
        }
    }
}

/// Parsed did:keys by their exact text. Parsing is a pure function of the text
/// (base58 decode plus the canonical re-encode, about 8% of a chain verify);
/// only DIDs that parsed are kept. Cleared when full.
static DID_KEYS: Mutex<Option<HashMap<String, PubKey>>> = Mutex::new(None);
const DID_CACHE_MAX: usize = 1024;

/// Public key of an Ed25519 or P-256 did:key, refusing any other encoding.
pub fn did_key(did: &str) -> Result<PubKey, String> {
    if let Some(pk) = DID_KEYS
        .lock()
        .ok()
        .and_then(|m| m.as_ref().and_then(|m| m.get(did).copied()))
    {
        return Ok(pk);
    }
    let pk = parse_did_key(did)?;
    if let Ok(mut guard) = DID_KEYS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() >= DID_CACHE_MAX {
            map.clear();
        }
        map.insert(did.to_owned(), pk);
    }
    Ok(pk)
}

fn parse_did_key(did: &str) -> Result<PubKey, String> {
    let digits = did.strip_prefix("did:key:z").ok_or("not a did:key")?;
    let raw = bs58::decode(digits)
        .into_vec()
        .map_err(|_| "did:key is not base58btc")?;
    if bs58::encode(&raw).into_string() != digits {
        return Err("did:key is not canonical base58btc".into());
    }
    match raw.as_slice() {
        [0xed, 0x01, rest @ ..] if rest.len() == 32 => {
            Ok(PubKey::Ed25519(rest.try_into().unwrap()))
        }
        [0x80, 0x24, rest @ ..] if rest.len() == 33 && matches!(rest[0], 2 | 3) => {
            p256::PublicKey::from_sec1_bytes(rest).map_err(|_| "not a P-256 point")?;
            Ok(PubKey::P256(rest.try_into().unwrap()))
        }
        _ => Err("not an Ed25519 or P-256 did:key".into()),
    }
}

pub struct Jws {
    pub alg: String,
    pub claims: Map<String, Value>,
    pub signing_input: String,
    pub signature: Vec<u8>,
}

/// A compact JWS whose header is exactly `{"alg":"EdDSA"|"ES256","typ":<typ>}`.
/// The signature is not checked here (the key comes from the claims).
pub fn jws(token: &str, typ: &str, max_len: usize) -> Result<Jws, String> {
    if token.len() > max_len {
        return Err(format!("token larger than {max_len} bytes"));
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("not a compact JWS".into());
    }
    let header = parse(&b64(parts[0])?, 1024, 2, false)?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if !matches!(alg.as_str(), "EdDSA" | "ES256")
        || header != serde_json::json!({"alg": alg, "typ": typ})
    {
        return Err(format!(
            "header must be exactly {{\"alg\":\"EdDSA\" or \"ES256\",\"typ\":\"{typ}\"}}"
        ));
    }
    let claims = match parse(&b64(parts[1])?, max_len, 24, false)? {
        Value::Object(m) => m,
        _ => return Err("claims are not an object".into()),
    };
    let signature = b64(parts[2])?;
    if signature.len() != 64 {
        return Err("signature is not 64 bytes".into());
    }
    Ok(Jws {
        alg,
        claims,
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature,
    })
}

impl Jws {
    /// True when `did` signed this JWS with the algorithm its key type has.
    pub fn verify(&self, did: &str) -> Result<bool, String> {
        let pk = did_key(did)?;
        Ok(pk.alg() == self.alg && pk.verify(self.signing_input.as_bytes(), &self.signature))
    }
}

pub fn only_keys(m: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    match m.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown member {k}")),
        None => Ok(()),
    }
}

pub fn get_str<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a str, String> {
    m.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{k} must be a string"))
}

pub fn get_int(m: &Map<String, Value>, k: &str) -> Result<i64, String> {
    match m.get(k).and_then(Value::as_i64) {
        Some(n) if n >= 0 => Ok(n),
        _ => Err(format!("{k} must be a non-negative integer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_did_key_parse_matches_and_refusals_are_not_cached() {
        let mut raw = vec![0xed, 0x01];
        raw.extend_from_slice(&[9u8; 32]);
        let did = format!("did:key:z{}", bs58::encode(&raw).into_string());
        for _ in 0..3 {
            assert_eq!(did_key(&did).unwrap(), PubKey::Ed25519([9u8; 32]));
            assert!(did_key(&format!("{did}1")).is_err());
            assert!(did_key("did:key:z1111").is_err());
        }
        let cache = DID_KEYS.lock().unwrap();
        assert!(!cache.as_ref().unwrap().contains_key("did:key:z1111"));
    }

    #[test]
    fn refuses_what_parsers_disagree_on() {
        assert!(parse(br#"{"a":1,"a":2}"#, 100, 4, false).is_err());
        assert!(parse(b"9007199254740992", 100, 4, false).is_err());
        assert!(parse(b"-9007199254740992", 100, 4, false).is_err());
        assert!(parse(b"9007199254740991", 100, 4, false).is_ok());
        assert!(parse(b"100000000000000000000000000000", 100, 4, true).is_err());
        assert!(parse(br#"{"x":"100000000000000000000000000000"}"#, 100, 4, false).is_ok());
        assert!(parse(br#"{"x":"\"1000000000000000000000"}"#, 100, 4, false).is_ok());
        assert!(parse(b"1.5", 100, 4, false).is_err());
        assert!(parse(b"1.5", 100, 4, true).is_ok());
        assert!(parse(b"[[[[1]]]]", 100, 3, false).is_err());
        assert!(parse(b"{} x", 100, 3, false).is_err());
        assert!(parse(&[b' '; 200], 100, 3, false).is_err());
    }

    #[test]
    fn did_key_is_canonical() {
        let mut raw = vec![0xed, 0x01];
        raw.extend_from_slice(&[9u8; 32]);
        let did = format!("did:key:z{}", bs58::encode(&raw).into_string());
        assert_eq!(did_key(&did).unwrap(), PubKey::Ed25519([9u8; 32]));
        assert!(did_key(&did.replace("did:key:z", "did:key:f")).is_err());
        assert!(did_key("did:key:z1111").is_err());
        assert!(did_key(&format!("{did}1")).is_err());
        // P-256: multicodec 0x1200, compressed point; the off-curve x is refused.
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = sk.verifying_key().to_encoded_point(true);
        let mut raw = vec![0x80, 0x24];
        raw.extend_from_slice(point.as_bytes());
        let did = format!("did:key:z{}", bs58::encode(&raw).into_string());
        assert!(did.starts_with("did:key:zDn"));
        assert_eq!(did_key(&did).unwrap().alg(), "ES256");
        raw[3..].fill(0xff);
        assert!(did_key(&format!("did:key:z{}", bs58::encode(&raw).into_string())).is_err());
    }

    #[test]
    fn es256_must_be_low_s() {
        use p256::ecdsa::signature::Signer;
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let pk = PubKey::P256(
            sk.verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .try_into()
                .unwrap(),
        );
        let sig: p256::ecdsa::Signature = sk.sign(b"m");
        let low = sig.normalize_s().unwrap_or(sig);
        assert!(pk.verify(b"m", &low.to_bytes()));
        assert!(!pk.verify(b"n", &low.to_bytes()));
        // The same signature with s replaced by n - s is valid ECDSA but refused.
        let (r, s) = low.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r, -*s).unwrap();
        assert!(!pk.verify(b"m", &high.to_bytes()));
    }

    #[test]
    fn base64url_must_be_canonical() {
        assert!(b64("AQ").is_ok());
        assert!(b64("AR").is_err()); // unused bits set
        assert!(b64("AQ==").is_err());
        assert!(b64("A+").is_err());
    }
}
