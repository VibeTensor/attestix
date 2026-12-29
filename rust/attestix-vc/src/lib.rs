//! Rust core for Attestix credentials a third party can check.
//!
//! - RFC 8785 JSON Canonicalization Scheme (JCS).
//! - Proofs over a whole credential minus `proof`, so `credentialStatus` is signed:
//!   `DataIntegrityProof` with `eddsa-jcs-2022` or, for P-256 keys, `ecdsa-jcs-2019`
//!   (W3C vc-di-eddsa, vc-di-ecdsa), and `Ed25519Signature2020`
//!   in the JCS form Attestix and KYA-OS use (signature over JCS of the document
//!   minus `proof`, base64url `proofValue`; not the URDNA2015 form of the CCG suite).
//! - W3C Bitstring Status List v1.0 (and StatusList2021) encode, decode and check.
//!
//! Signing stays in Python behind the Attestix `Signer` seam: this crate builds the
//! bytes to sign and verifies, it never holds a private key.

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, FixedOffset, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Mutex;

pub const ED25519_SIGNATURE_2020: &str = "Ed25519Signature2020";
pub const DATA_INTEGRITY_PROOF: &str = "DataIntegrityProof";
pub const EDDSA_JCS_2022: &str = "eddsa-jcs-2022";
pub const ECDSA_JCS_2019: &str = "ecdsa-jcs-2019";
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];
const P256_MULTICODEC: [u8; 2] = [0x80, 0x24];
/// W3C Bitstring Status List minimum: 131,072 entries (16 KiB).
pub const MIN_LIST_BITS: u64 = 131_072;
/// Largest list read once inflated, so a gzip bomb cannot allocate more.
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Suite {
    Ed25519Signature2020,
    EddsaJcs2022,
    /// vc-di-ecdsa with P-256: same hash data as eddsa-jcs-2022, ES256 over it.
    EcdsaJcs2019,
}

// ---------------------------------------------------------------- JCS

pub fn canonicalize(value: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| format!("cannot canonicalize: {e}"))
}

/// JCS of an object without first copying it into a `Value`.
fn canonicalize_map(map: &Map<String, Value>) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(map).map_err(|e| format!("cannot canonicalize: {e}"))
}

pub fn parse(text: &str) -> Result<Value> {
    serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))
}

// ---------------------------------------------------------------- proofs

pub fn suite(proof: &Map<String, Value>) -> Result<Suite> {
    match (
        proof.get("type").and_then(Value::as_str),
        proof.get("cryptosuite").and_then(Value::as_str),
    ) {
        (Some(ED25519_SIGNATURE_2020), _) => Ok(Suite::Ed25519Signature2020),
        (Some(DATA_INTEGRITY_PROOF), Some(EDDSA_JCS_2022)) => Ok(Suite::EddsaJcs2022),
        (Some(DATA_INTEGRITY_PROOF), Some(ECDSA_JCS_2019)) => Ok(Suite::EcdsaJcs2019),
        _ => Err("unsupported proof type or cryptosuite".into()),
    }
}

fn as_list(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(items) => items.clone(),
        other => vec![other.clone()],
    }
}

/// I-JSON (RFC 7493): JCS writes numbers as ES6 doubles, so an integer beyond
/// 2^53 - 1 would sign the same bytes as its neighbours.
fn exact_integers(value: &Value) -> bool {
    match value {
        Value::Number(n) => {
            n.is_f64()
                || n.as_i64()
                    .is_some_and(|i| i.unsigned_abs() <= MAX_SAFE_INTEGER)
        }
        Value::Array(items) => items.iter().all(exact_integers),
        Value::Object(map) => map.values().all(exact_integers),
        _ => true,
    }
}

/// The bytes the key signs: `document` has no `proof`, `proof` no `proofValue`.
/// For the Data Integrity suites: SHA-256(JCS(proof config)) || SHA-256(JCS(document)).
pub fn signing_input(document: &Map<String, Value>, proof: &Map<String, Value>) -> Result<Vec<u8>> {
    if !document.values().chain(proof.values()).all(exact_integers) {
        return Err("integer outside the I-JSON range +/-(2^53-1)".into());
    }
    let doc = canonicalize_map(document)?;
    match suite(proof)? {
        Suite::Ed25519Signature2020 => Ok(doc),
        Suite::EddsaJcs2022 | Suite::EcdsaJcs2019 => {
            // vc-di-eddsa 3.3.2 (vc-di-ecdsa the same): the proof's @context must lead the document's.
            if let Some(ctx) = proof.get("@context") {
                let ours = as_list(ctx);
                let theirs = document.get("@context").map(as_list).unwrap_or_default();
                if theirs.len() < ours.len() || theirs[..ours.len()] != ours[..] {
                    return Err("proof @context does not lead the document @context".into());
                }
            }
            let mut out = Sha256::digest(canonicalize_map(proof)?).to_vec();
            out.extend_from_slice(&Sha256::digest(&doc));
            Ok(out)
        }
    }
}

pub fn encode_proof_value(suite: Suite, signature: &[u8]) -> String {
    match suite {
        Suite::Ed25519Signature2020 => URL_SAFE_NO_PAD.encode(signature),
        Suite::EddsaJcs2022 | Suite::EcdsaJcs2019 => {
            format!("z{}", bs58::encode(signature).into_string())
        }
    }
}

fn decode_proof_value(suite: Suite, value: &str) -> Result<[u8; 64]> {
    let raw = match suite {
        // Attestix has always written padded base64url; KYA-OS writes it unpadded.
        Suite::Ed25519Signature2020 => URL_SAFE_NO_PAD
            .decode(value.strip_suffix("==").unwrap_or(value))
            .map_err(|_| "proofValue is not base64url".to_string())?,
        Suite::EddsaJcs2022 | Suite::EcdsaJcs2019 => {
            let digits = value
                .strip_prefix('z')
                .ok_or("proofValue is not multibase base58btc")?;
            bs58::decode(digits)
                .into_vec()
                .map_err(|_| "proofValue is not base58btc".to_string())?
        }
    };
    raw.try_into()
        .map_err(|_| "signature is not 64 bytes".to_string())
}

/// Split a secured document into (document minus proof, proof minus proofValue, proofValue).
pub fn unsecure(document: &Value) -> Result<(Map<String, Value>, Map<String, Value>, String)> {
    let mut doc = document
        .as_object()
        .ok_or("document is not an object")?
        .clone();
    let proof = doc.remove("proof").ok_or("document has no proof")?;
    let Value::Object(mut proof) = proof else {
        return Err("proof is not a single object".into());
    };
    let value = proof
        .remove("proofValue")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("proof has no proofValue")?;
    Ok((doc, proof, value))
}

/// Decompressed keys by their encoded bytes: decompression is a pure function of
/// them, only keys that decompressed are kept, and `verify_strict` still checks
/// weak keys and the signature on every call. Cleared when full.
static KEYS: Mutex<Option<HashMap<[u8; 32], VerifyingKey>>> = Mutex::new(None);
const KEY_CACHE_MAX: usize = 1024;

fn verifying_key(public_key: &[u8; 32]) -> Result<VerifyingKey> {
    if let Some(vk) = KEYS
        .lock()
        .ok()
        .and_then(|m| m.as_ref().and_then(|m| m.get(public_key).copied()))
    {
        return Ok(vk);
    }
    let vk = VerifyingKey::from_bytes(public_key)
        .map_err(|_| "not an Ed25519 public key".to_string())?;
    if let Ok(mut guard) = KEYS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() >= KEY_CACHE_MAX {
            map.clear();
        }
        map.insert(*public_key, vk);
    }
    Ok(vk)
}

/// Verify the one `assertionMethod` proof on `document` with `public_key`:
/// 32 bytes (Ed25519) for the EdDSA suites, SEC1 P-256 for ecdsa-jcs-2019. A
/// suite never verifies under the other algorithm's key.
pub fn verify_proof(document: &Value, public_key: &[u8]) -> Result<()> {
    let (doc, proof, value) = unsecure(document)?;
    if proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod") {
        return Err("proofPurpose is not assertionMethod".into());
    }
    let suite = suite(&proof)?;
    let raw = decode_proof_value(suite, &value)?;
    let data = signing_input(&doc, &proof)?;
    if suite == Suite::EcdsaJcs2019 {
        use p256::ecdsa::signature::Verifier;
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
            .map_err(|_| "ecdsa-jcs-2019 needs a P-256 public key".to_string())?;
        let sig = p256::ecdsa::Signature::from_slice(&raw)
            .map_err(|_| "bad ECDSA signature".to_string())?;
        // vc-di-ecdsa does not require low-S, so both encodings of a signature verify here.
        return key
            .verify(&data, &sig)
            .map_err(|_| "signature does not verify".to_string());
    }
    let public_key: &[u8; 32] = public_key
        .try_into()
        .map_err(|_| "not an Ed25519 public key".to_string())?;
    let signature = Signature::from_bytes(&raw);
    let key = verifying_key(public_key)?;
    key.verify_strict(&data, &signature)
        .map_err(|_| "signature does not verify".to_string())
}

// ---------------------------------------------------------------- keys

fn multibase_ed25519(value: &str) -> Result<[u8; 32]> {
    let digits = value
        .strip_prefix('z')
        .ok_or("key is not multibase base58btc")?;
    let raw = bs58::decode(digits)
        .into_vec()
        .map_err(|_| "key is not base58btc".to_string())?;
    match raw.strip_prefix(&ED25519_MULTICODEC) {
        Some(key) => ed25519_public_key(
            key.try_into()
                .map_err(|_| "Ed25519 key is not 32 bytes".to_string())?,
        ),
        None => Err("key is not an Ed25519 multikey".into()),
    }
}

/// `raw` if it is a canonically encoded Ed25519 point that is not small-order
/// (spec/verify/ed25519-policy rule 1), so no weak key gets past decoding.
fn ed25519_public_key(raw: [u8; 32]) -> Result<[u8; 32]> {
    let key =
        VerifyingKey::from_bytes(&raw).map_err(|_| "not an Ed25519 public key".to_string())?;
    if key.is_weak() {
        return Err("Ed25519 public key is small-order".into());
    }
    if key.to_edwards().compress().to_bytes() != raw {
        return Err("Ed25519 public key is not canonically encoded".into());
    }
    Ok(raw)
}

pub fn did_key_public_key(did: &str) -> Result<[u8; 32]> {
    multibase_ed25519(did.strip_prefix("did:key:").ok_or("not a did:key")?)
}

/// An Ed25519 (32 bytes) or P-256 (33 bytes, compressed) multikey.
fn multibase_key(value: &str) -> Result<Vec<u8>> {
    if let Ok(k) = multibase_ed25519(value) {
        return Ok(k.to_vec());
    }
    let raw = bs58::decode(
        value
            .strip_prefix('z')
            .ok_or("key is not multibase base58btc")?,
    )
    .into_vec()
    .map_err(|_| "key is not base58btc".to_string())?;
    let key = raw
        .strip_prefix(&P256_MULTICODEC)
        .ok_or("key is neither an Ed25519 nor a P-256 multikey")?;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| "not a P-256 key".to_string())?;
    Ok(key.to_vec())
}

fn did_key_any(did: &str) -> Result<Vec<u8>> {
    multibase_key(did.strip_prefix("did:key:").ok_or("not a did:key")?)
}

/// [`assertion_key_any`] for Ed25519 only (the 0.6 API).
pub fn assertion_key(did: &str, method: &str, did_document: Option<&Value>) -> Result<[u8; 32]> {
    assertion_key_any(did, method, did_document)?
        .try_into()
        .map_err(|_| "key is not an Ed25519 key".to_string())
}

fn issuer_id(value: Option<&Value>) -> Option<&str> {
    match value? {
        Value::String(s) => Some(s),
        Value::Object(o) => o.get("id")?.as_str(),
        _ => None,
    }
}

/// The key `did` uses for `method` under `assertionMethod`.
///
/// With no DID document only a did:key resolves, and `method` must be its own key id.
/// With one, the document must be `did`'s, define `method` exactly once under
/// `did`'s control, and list it under `assertionMethod`.
pub fn assertion_key_any(did: &str, method: &str, did_document: Option<&Value>) -> Result<Vec<u8>> {
    if method.split('#').next() != Some(did) {
        return Err("verificationMethod is not the issuer's".into());
    }
    let Some(document) = did_document else {
        let key = did_key_any(did)?;
        let fragment = did.strip_prefix("did:key:").unwrap_or_default();
        if method != format!("{did}#{fragment}") {
            return Err("verificationMethod is not the did:key's own key".into());
        }
        return Ok(key);
    };
    if document.get("id").and_then(Value::as_str) != Some(did) {
        return Err("DID document is not the issuer's".into());
    }
    let methods: Vec<&Value> = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map(|vms| {
            vms.iter()
                .filter(|vm| vm.get("id").and_then(Value::as_str) == Some(method))
                .collect()
        })
        .unwrap_or_default();
    let [vm] = methods.as_slice() else {
        return Err("verificationMethod is not defined exactly once".into());
    };
    if vm.get("controller").and_then(Value::as_str) != Some(did) {
        return Err("verificationMethod has another controller".into());
    }
    let listed = document
        .get("assertionMethod")
        .and_then(Value::as_array)
        .is_some_and(|refs| refs.iter().any(|r| r.as_str() == Some(method)));
    if !listed {
        return Err("verificationMethod is not an assertionMethod".into());
    }
    let key = if let Some(jwk) = vm.get("publicKeyJwk") {
        let b64 = |name: &str| -> Result<Vec<u8>> {
            URL_SAFE_NO_PAD
                .decode(
                    jwk.get(name)
                        .and_then(Value::as_str)
                        .ok_or(format!("publicKeyJwk has no {name}"))?,
                )
                .map_err(|_| format!("publicKeyJwk {name} is not base64url"))
        };
        if jwk.get("kty").and_then(Value::as_str) == Some("EC")
            && jwk.get("crv").and_then(Value::as_str) == Some("P-256")
        {
            let point = [vec![4u8], b64("x")?, b64("y")?].concat();
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .map_err(|_| "publicKeyJwk is not a P-256 point".to_string())?;
            vk.to_encoded_point(true).as_bytes().to_vec()
        } else {
            if jwk.get("kty").and_then(Value::as_str) != Some("OKP")
                || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
            {
                return Err("publicKeyJwk is neither Ed25519 nor P-256".into());
            }
            let x = jwk
                .get("x")
                .and_then(Value::as_str)
                .ok_or("publicKeyJwk has no x")?;
            let raw = URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|_| "publicKeyJwk x is not base64url".to_string())?;
            let raw: [u8; 32] = raw
                .try_into()
                .map_err(|_| "publicKeyJwk x is not 32 bytes".to_string())?;
            ed25519_public_key(raw)?.to_vec()
        }
    } else {
        multibase_key(
            vm.get("publicKeyMultibase")
                .and_then(Value::as_str)
                .ok_or("no public key")?,
        )?
    };
    // A document cannot give a did:key another key than the one its name encodes.
    if did.starts_with("did:key:") && did_key_any(did)? != key {
        return Err("DID document key differs from the did:key".into());
    }
    Ok(key)
}

// ---------------------------------------------------------------- status lists

/// Multibase base64url (`u`) of the gzip of a list with `revoked` set, at least the W3C minimum.
pub fn encode_status_list(revoked: &[u64], length_bits: u64) -> Result<String> {
    let bits = length_bits.max(MIN_LIST_BITS).div_ceil(8) * 8;
    let mut list = vec![0u8; (bits / 8) as usize];
    for &index in revoked {
        if index >= bits {
            return Err(format!("index {index} is past the end of the list"));
        }
        list[(index / 8) as usize] |= 0x80 >> (index % 8);
    }
    let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&list).map_err(|e| e.to_string())?;
    Ok(format!(
        "u{}",
        URL_SAFE_NO_PAD.encode(gz.finish().map_err(|e| e.to_string())?)
    ))
}

/// Inflate an `encodedList`: Bitstring v1.0 multibase `u`, or StatusList2021 bare base64(url).
pub fn decode_status_list(encoded: &str) -> Result<Vec<u8>> {
    let text = encoded
        .strip_prefix('u')
        .unwrap_or(encoded)
        .trim_end_matches('=');
    let compressed = URL_SAFE_NO_PAD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text))
        .map_err(|_| "encodedList is not base64".to_string())?;
    let mut bits = Vec::new();
    GzDecoder::new(compressed.as_slice())
        .take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut bits)
        .map_err(|_| "encodedList is not gzip".to_string())?;
    if bits.len() as u64 > MAX_LIST_BYTES {
        return Err("status list is too large".into());
    }
    Ok(bits)
}

fn parse_index(entry: &Map<String, Value>) -> Result<u64> {
    let raw = entry
        .get("statusListIndex")
        .and_then(Value::as_str)
        .ok_or("statusListIndex is not a string")?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("statusListIndex is not a decimal integer".into());
    }
    let digits = raw.trim_start_matches('0');
    if digits.len() > 16 {
        return Err("statusListIndex is too large".into());
    }
    let index: u64 = if digits.is_empty() {
        0
    } else {
        digits
            .parse()
            .map_err(|_| "bad statusListIndex".to_string())?
    };
    if index > MAX_SAFE_INTEGER {
        return Err("statusListIndex is too large".into());
    }
    Ok(index)
}

/// RFC 3339 date-time with a zone, strictly: no date alone, no zoneless time, no HTTP date.
pub fn parse_datetime(text: &str) -> Result<DateTime<FixedOffset>> {
    let b = text.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    let shaped = b.len() >= 20
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && matches!(b[10], b'T' | b't')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    let mut rest = &b[19.min(b.len())..];
    if rest.first() == Some(&b'.') {
        let n = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return Err(format!("{text} is not a date-time"));
        }
        rest = &rest[1 + n..];
    }
    let zoned = matches!(rest, [b'Z' | b'z'])
        || (rest.len() == 6
            && matches!(rest[0], b'+' | b'-')
            && rest[3] == b':'
            && rest[1..3].iter().chain(&rest[4..6]).all(u8::is_ascii_digit));
    if !shaped || !zoned {
        return Err(format!("{text} is not an RFC 3339 date-time with a zone"));
    }
    DateTime::parse_from_rfc3339(&text.to_ascii_uppercase())
        .map_err(|_| format!("{text} is not a date-time"))
}

fn window_bound(
    doc: &Map<String, Value>,
    current: &str,
    legacy: &str,
) -> Result<Option<DateTime<FixedOffset>>> {
    // The VC 2.0 member decides when present; the VC 1.1 one only when it is absent.
    let Some(value) = doc.get(current).or_else(|| doc.get(legacy)) else {
        return Ok(None);
    };
    parse_datetime(value.as_str().ok_or("a validity bound is not a string")?).map(Some)
}

pub fn within_window(doc: &Map<String, Value>, now: DateTime<Utc>) -> Result<()> {
    let until = window_bound(doc, "validUntil", "expirationDate")?;
    let from = window_bound(doc, "validFrom", "issuanceDate")?;
    if until.is_some_and(|u| now > u) {
        return Err("status list has expired".into());
    }
    if from.is_some_and(|f| now < f) {
        return Err("status list is not yet valid".into());
    }
    Ok(())
}

fn https_origin(binding: &str) -> bool {
    let Some(rest) = binding.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = rest.split_once(':').unwrap_or((rest, ""));
    !host.is_empty()
        && host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
        && (port.is_empty() || (port.len() <= 5 && port.bytes().all(|c| c.is_ascii_digit())))
        && (!rest.contains(':') || !port.is_empty())
}

/// Who may sign the list at `url`, and whether no configured binding named it.
///
/// First match: a DID bound to the exact URL; a DID bound to its https origin; a pinned
/// root whose own credential names this URL; else the credential's own issuer.
fn keeper<'a>(
    url: &str,
    owner: &'a str,
    bindings: &'a Map<String, Value>,
    root: Option<(&'a str, &str)>,
) -> (&'a str, bool) {
    let bound = |pred: &dyn Fn(&str) -> bool| {
        bindings.iter().find(|(_, urls)| {
            urls.as_array()
                .is_some_and(|u| u.iter().filter_map(Value::as_str).any(pred))
        })
    };
    if let Some((did, _)) = bound(&|b| b == url) {
        return (did, false);
    }
    let under_origin = |b: &str| {
        https_origin(b)
            && ["/", "?", "#"]
                .iter()
                .any(|m| url.starts_with(&format!("{b}{m}")))
    };
    if let Some((did, _)) = bound(&under_origin) {
        return (did, false);
    }
    match root {
        Some((did, list)) if list == url => (did, true),
        _ => (owner, true),
    }
}

/// Check `input.credential`'s status against the list `input.statusLists[url]`.
///
/// `input` holds `credential`, `statusLists` (URL -> list credential), optional
/// `didDocuments` (DID -> document) and optional `statusListIssuers` (DID -> list
/// URLs or https origins that DID keeps), and optional `trustedRootIssuer` and
/// `trustedRootStatusList`: the root a delegation verifier already pinned, and the
/// list its own credential names (KYA-OS SPEC 6.6). Returns whether the bit is set; any list
/// that cannot be trusted is an error, never "not revoked". The credential's own
/// proof is the caller's to verify.
pub fn check_status(input: &Value, now: DateTime<Utc>) -> Result<bool> {
    let empty = Map::new();
    let credential = input.get("credential").ok_or("no credential")?;
    let entry = credential
        .get("credentialStatus")
        .and_then(Value::as_object)
        .ok_or("credentialStatus is not one entry")?;
    match entry.get("type").and_then(Value::as_str) {
        Some("BitstringStatusListEntry" | "StatusList2021Entry") => {}
        _ => return Err("credentialStatus is not a status list entry".into()),
    }
    let url = entry
        .get("statusListCredential")
        .and_then(Value::as_str)
        .ok_or("no statusListCredential")?;
    let purpose = entry
        .get("statusPurpose")
        .and_then(Value::as_str)
        .ok_or("statusPurpose is not a string")?;
    if let Some(size) = entry.get("statusSize") {
        if size.as_u64() != Some(1) {
            return Err("only one-bit statuses are read".into());
        }
    }
    let index = parse_index(entry)?;
    let owner = issuer_id(credential.get("issuer")).ok_or("credential has no issuer")?;
    let list_value = input
        .get("statusLists")
        .and_then(|l| l.get(url))
        .ok_or("status list not supplied")?;
    let list = list_value
        .as_object()
        .ok_or("status list is not an object")?;
    let bindings = input
        .get("statusListIssuers")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let documents = input
        .get("didDocuments")
        .and_then(Value::as_object)
        .unwrap_or(&empty);

    let signer = issuer_id(list.get("issuer")).ok_or("status list has no issuer")?;
    let root = input.get("trustedRootIssuer").and_then(Value::as_str);
    let root_list = input.get("trustedRootStatusList").and_then(Value::as_str);
    let (kept_by, unbound) = keeper(url, owner, bindings, root.zip(root_list));
    if signer != kept_by {
        return Err("status list is not signed by the issuer that keeps its URL".into());
    }
    // Only the id binds a list to its URL; without one, it may only be the owner's own.
    match list.get("id") {
        Some(id) if id.as_str() != Some(url) => return Err("status list id is not its URL".into()),
        None if !unbound
            || root.is_some_and(|r| r != owner)
            || bindings.keys().any(|did| did != owner) =>
        {
            return Err("status list without an id where another issuer keeps lists".into())
        }
        _ => {}
    }
    let types = list.get("type").map(as_list).unwrap_or_default();
    let bitstring = types.iter().any(|t| t == "BitstringStatusListCredential");
    if !bitstring && !types.iter().any(|t| t == "StatusList2021Credential") {
        return Err("not a status list credential".into());
    }
    let subject = list
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or("status list has no subject")?;
    let purpose_ok = match subject.get("statusPurpose") {
        Some(Value::String(p)) => p == purpose,
        Some(Value::Array(ps)) => {
            bitstring
                && subject.get("type").and_then(Value::as_str) == Some("BitstringStatusList")
                && !ps.is_empty()
                && ps.iter().all(Value::is_string)
                && ps.iter().any(|p| p == purpose)
        }
        _ => false,
    };
    if !purpose_ok {
        return Err("status list is for another purpose".into());
    }
    let method = list
        .get("proof")
        .and_then(|p| p.get("verificationMethod"))
        .and_then(Value::as_str)
        .ok_or("status list has no verificationMethod")?;
    verify_proof(
        list_value,
        &assertion_key_any(signer, method, documents.get(signer))?,
    )
    .map_err(|e| format!("status list proof: {e}"))?;
    within_window(list, now)?;
    let bits = decode_status_list(
        subject
            .get("encodedList")
            .and_then(Value::as_str)
            .ok_or("no encodedList")?,
    )?;
    if index >= bits.len() as u64 * 8 {
        return Err("statusListIndex is past the end of the list".into());
    }
    Ok(bits[(index / 8) as usize] & (0x80 >> (index % 8)) != 0)
}

// ---------------------------------------------------------------- Python

#[cfg(feature = "python")]
pub mod python {
    use super::{
        parse, DateTime, Suite, ECDSA_JCS_2019, ED25519_SIGNATURE_2020, EDDSA_JCS_2022,
        MIN_LIST_BITS,
    };
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    fn err(e: String) -> PyErr {
        PyValueError::new_err(e)
    }

    fn suite_named(name: &str) -> PyResult<Suite> {
        match name {
            ED25519_SIGNATURE_2020 => Ok(Suite::Ed25519Signature2020),
            EDDSA_JCS_2022 => Ok(Suite::EddsaJcs2022),
            ECDSA_JCS_2019 => Ok(Suite::EcdsaJcs2019),
            _ => Err(err(format!("unknown proof suite {name}"))),
        }
    }

    /// RFC 8785 canonical bytes of a JSON text.
    #[pyfunction]
    fn canonicalize<'py>(py: Python<'py>, json_text: &str) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(
            py,
            &super::canonicalize(&parse(json_text).map_err(err)?).map_err(err)?,
        ))
    }

    /// Bytes to sign for `document_json` (no proof) under `proof_json` (no proofValue).
    #[pyfunction]
    fn signing_input<'py>(
        py: Python<'py>,
        document_json: &str,
        proof_json: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let doc = parse(document_json).map_err(err)?;
        let proof = parse(proof_json).map_err(err)?;
        let (Some(doc), Some(proof)) = (doc.as_object(), proof.as_object()) else {
            return Err(err("document and proof must be objects".into()));
        };
        Ok(PyBytes::new(
            py,
            &super::signing_input(doc, proof).map_err(err)?,
        ))
    }

    /// `proofValue` text for a 64-byte signature under `suite` ("eddsa-jcs-2022" or "Ed25519Signature2020").
    #[pyfunction]
    fn encode_proof_value(suite: &str, signature: &[u8]) -> PyResult<String> {
        Ok(super::encode_proof_value(suite_named(suite)?, signature))
    }

    /// True when the document's proof verifies with `public_key`; never raises on a bad proof.
    #[pyfunction]
    fn verify_proof(document_json: &str, public_key: &[u8]) -> PyResult<bool> {
        if public_key.len() != 32 && p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).is_err()
        {
            return Err(err(
                "public key is neither 32 bytes (Ed25519) nor P-256".into()
            ));
        }
        Ok(parse(document_json)
            .and_then(|d| super::verify_proof(&d, public_key))
            .is_ok())
    }

    /// The key `did` uses for `method` under assertionMethod (32-byte Ed25519 or
    /// 33-byte P-256); ValueError if none.
    #[pyfunction]
    #[pyo3(signature = (did, method, did_document_json=None))]
    fn assertion_key<'py>(
        py: Python<'py>,
        did: &str,
        method: &str,
        did_document_json: Option<&str>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let doc = did_document_json.map(parse).transpose().map_err(err)?;
        Ok(PyBytes::new(
            py,
            &super::assertion_key_any(did, method, doc.as_ref()).map_err(err)?,
        ))
    }

    /// `encodedList` with the given indexes set.
    #[pyfunction]
    #[pyo3(signature = (revoked, length_bits=MIN_LIST_BITS))]
    fn encode_status_list(revoked: Vec<u64>, length_bits: u64) -> PyResult<String> {
        super::encode_status_list(&revoked, length_bits).map_err(err)
    }

    /// Whether the credential's status bit is set; ValueError when the list cannot be trusted.
    #[pyfunction]
    fn check_status(input_json: &str, now_unix: i64) -> PyResult<bool> {
        let now = DateTime::from_timestamp(now_unix, 0).ok_or_else(|| err("bad time".into()))?;
        super::check_status(&parse(input_json).map_err(err)?, now).map_err(err)
    }

    /// Adds this crate's functions to `m` (the `attestix_core` wheel calls it).
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(canonicalize, m)?)?;
        m.add_function(wrap_pyfunction!(signing_input, m)?)?;
        m.add_function(wrap_pyfunction!(encode_proof_value, m)?)?;
        m.add_function(wrap_pyfunction!(verify_proof, m)?)?;
        m.add_function(wrap_pyfunction!(assertion_key, m)?)?;
        m.add_function(wrap_pyfunction!(encode_status_list, m)?)?;
        m.add_function(wrap_pyfunction!(check_status, m)?)?;
        m.add("MIN_LIST_BITS", MIN_LIST_BITS)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
