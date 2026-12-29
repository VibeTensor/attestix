//! Signed log checkpoints and DSSE envelopes, verified with Ed25519 or ECDSA P-256
//! (the key's length names the algorithm, see `sig`).
//!
//! A checkpoint is the signed tree head of one log: its id, entry count, RFC 9162
//! root and time. It is signed by the Attestix Signer over the Attestix canonical
//! JSON of its fields (sorted keys, no whitespace), the same wire format as every
//! other Attestix signature, so `auth.crypto.verify_json_signature` also accepts it.

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Mutex;

use crate::merkle::{leaf_hashes, root_of};

pub const CHECKPOINT_TYPE: &str = "attestix.checkpoint/v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    #[serde(rename = "type")]
    pub kind: String,
    pub log_id: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp: String,
    pub signer: String,
    pub signature: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    /// Signature good and the first `tree_size` entries hash to the signed root.
    Verified,
    /// The log has fewer entries than the checkpoint signed for.
    Truncated,
    /// Same or more entries, but the covered prefix does not hash to the root:
    /// an entry was deleted, reordered, inserted or edited.
    Mismatch,
    /// Signature does not verify under the expected key (forged or wrong key).
    BadSignature,
    /// A valid checkpoint, but for a different log.
    WrongLog,
    Malformed,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Verified => "verified",
            Status::Truncated => "truncated",
            Status::Mismatch => "mismatch",
            Status::BadSignature => "bad_signature",
            Status::WrongLog => "wrong_log",
            Status::Malformed => "malformed",
        }
    }
}

/// Policy-checked Ed25519 keys by their 32 encoded bytes. Decompression and
/// the policy checks are pure functions of those bytes (about 9 us of a 51 us
/// check); only keys that passed them are kept, and `verify_strict` still runs
/// its signature checks on every call. Cleared when full, so it never grows
/// past `KEY_CACHE_MAX`.
static KEYS: Mutex<Option<HashMap<[u8; 32], VerifyingKey>>> = Mutex::new(None);
const KEY_CACHE_MAX: usize = 1024;

/// An Ed25519 public key from untrusted bytes: 32 bytes, a canonical point
/// encoding and not small-order (spec/verify/ed25519-policy rule 1).
pub fn ed25519_public_key(public_key: &[u8]) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    if let Some(vk) = KEYS
        .lock()
        .ok()
        .and_then(|m| m.as_ref().and_then(|m| m.get(&bytes).copied()))
    {
        return Ok(vk);
    }
    let key = VerifyingKey::from_bytes(&bytes).map_err(|e| format!("bad public key: {e}"))?;
    if key.is_weak() {
        return Err("bad public key: small-order".into());
    }
    if key.to_edwards().compress().to_bytes() != bytes {
        return Err("bad public key: not canonically encoded".into());
    }
    if let Ok(mut guard) = KEYS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() >= KEY_CACHE_MAX {
            map.clear();
        }
        map.insert(bytes, key);
    }
    Ok(key)
}

pub(crate) fn verify_sig(public_key: &[u8], message: &[u8], sig: &[u8]) -> Result<bool, String> {
    match crate::sig::alg_of_key(public_key) {
        Some(crate::sig::EDDSA) | None => {}
        Some(alg) => return Ok(crate::sig::verify(alg, public_key, message, sig)),
    }
    let vk = ed25519_public_key(public_key)?;
    let Ok(sig) = Signature::from_slice(sig) else {
        return Ok(false);
    };
    Ok(vk.verify_strict(message, &sig).is_ok())
}

fn printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Bytes the checkpoint signature covers. Rejects anything whose Attestix
/// canonical form could differ from serde_json's (non-ASCII needs NFC, control
/// characters have escape choices).
pub fn signed_body(cp: &Checkpoint) -> Result<Vec<u8>, String> {
    for s in [
        &cp.kind,
        &cp.log_id,
        &cp.root_hash,
        &cp.timestamp,
        &cp.signer,
    ] {
        if !printable_ascii(s) {
            return Err("checkpoint fields must be printable ASCII".into());
        }
    }
    // serde_json's default map is a BTreeMap, so keys come out sorted.
    let body = serde_json::json!({
        "type": cp.kind,
        "log_id": cp.log_id,
        "tree_size": cp.tree_size,
        "root_hash": cp.root_hash,
        "timestamp": cp.timestamp,
        "signer": cp.signer,
    });
    serde_json::to_vec(&body).map_err(|e| e.to_string())
}

pub fn parse_checkpoint(json: &str) -> Result<Checkpoint, String> {
    let cp: Checkpoint =
        serde_json::from_str(json).map_err(|e| format!("bad checkpoint JSON: {e}"))?;
    if cp.kind != CHECKPOINT_TYPE {
        return Err(format!("unknown checkpoint type {:?}", cp.kind));
    }
    if cp.root_hash.len() != 64
        || !cp
            .root_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("root_hash must be 64 lowercase hex characters".into());
    }
    Ok(cp)
}

/// Check one log against one checkpoint. `leaves` are the raw chain_hash bytes
/// of the log entries, oldest first.
pub fn check_log(
    checkpoint_json: &str,
    public_key: &[u8],
    log_id: &str,
    leaves: &[Vec<u8>],
) -> (Status, u64, String) {
    let cp = match parse_checkpoint(checkpoint_json) {
        Ok(cp) => cp,
        Err(e) => return (Status::Malformed, 0, e),
    };
    let size = cp.tree_size;
    let body = match signed_body(&cp) {
        Ok(b) => b,
        Err(e) => return (Status::Malformed, size, e),
    };
    let Ok(sig) = URL_SAFE.decode(&cp.signature) else {
        return (
            Status::BadSignature,
            size,
            "signature is not base64url".into(),
        );
    };
    match verify_sig(public_key, &body, &sig) {
        Err(e) => return (Status::Malformed, size, e),
        Ok(false) => {
            return (
                Status::BadSignature,
                size,
                "checkpoint signature does not verify".into(),
            )
        }
        Ok(true) => {}
    }
    if cp.log_id != log_id {
        return (
            Status::WrongLog,
            size,
            format!("checkpoint is for {:?}", cp.log_id),
        );
    }
    let n = leaves.len() as u64;
    if n < size {
        return (
            Status::Truncated,
            size,
            format!("log has {n} entries, checkpoint signed for {size}"),
        );
    }
    let root = hex::encode(root_of(&leaf_hashes(&leaves[..size as usize])));
    if root != cp.root_hash {
        return (
            Status::Mismatch,
            size,
            format!(
                "first {size} entries hash to {root}, checkpoint has {}",
                cp.root_hash
            ),
        );
    }
    (
        Status::Verified,
        size,
        format!("{} of {n} entries covered", size),
    )
}

/// Signature-checked (tree_size, root_hash, log_id) of one checkpoint, for a
/// verifier that holds a single disclosed entry rather than the whole log.
pub fn checkpoint_head(
    checkpoint_json: &str,
    public_key: &[u8],
) -> Result<(u64, String, String), String> {
    let cp = parse_checkpoint(checkpoint_json)?;
    let body = signed_body(&cp)?;
    let sig = URL_SAFE
        .decode(&cp.signature)
        .map_err(|_| "signature is not base64url".to_string())?;
    if !verify_sig(public_key, &body, &sig)? {
        return Err("checkpoint signature does not verify".into());
    }
    Ok((cp.tree_size, cp.root_hash, cp.log_id))
}

/// DSSE v1 pre-authentication encoding.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

#[derive(Deserialize)]
struct DsseSig {
    sig: String,
    #[allow(dead_code)]
    #[serde(default)]
    keyid: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload_type: String,
    payload: String,
    signatures: Vec<DsseSig>,
}

/// Returns (payloadType, payload) when at least one signature verifies under `public_key`.
pub fn dsse_verify(envelope_json: &str, public_key: &[u8]) -> Result<(String, Vec<u8>), String> {
    let env: Envelope =
        serde_json::from_str(envelope_json).map_err(|e| format!("bad DSSE envelope: {e}"))?;
    let payload = STANDARD
        .decode(&env.payload)
        .map_err(|_| "payload is not base64".to_string())?;
    let msg = pae(&env.payload_type, &payload);
    for s in &env.signatures {
        if let Ok(sig) = STANDARD.decode(&s.sig) {
            if verify_sig(public_key, &msg, &sig)? {
                return Ok((env.payload_type, payload));
            }
        }
    }
    Err("no DSSE signature verifies under the given key".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    fn checkpoint(sk: &SigningKey, log_id: &str, leaves: &[Vec<u8>]) -> String {
        let mut cp = Checkpoint {
            kind: CHECKPOINT_TYPE.into(),
            log_id: log_id.into(),
            tree_size: leaves.len() as u64,
            root_hash: hex::encode(root_of(&leaf_hashes(leaves))),
            timestamp: "2026-12-28T00:00:00+00:00".into(),
            signer: "did:key:z6Mktest".into(),
            signature: String::new(),
        };
        cp.signature = URL_SAFE.encode(sk.sign(&signed_body(&cp).unwrap()).to_bytes());
        serde_json::json!({
            "type": cp.kind, "log_id": cp.log_id, "tree_size": cp.tree_size, "root_hash": cp.root_hash,
            "timestamp": cp.timestamp, "signer": cp.signer, "signature": cp.signature,
        })
        .to_string()
    }

    fn log(n: u8) -> Vec<Vec<u8>> {
        (0..n).map(|i| vec![i; 32]).collect()
    }

    #[test]
    fn p256_checkpoint_and_dsse_verify() {
        use p256::ecdsa::signature::Signer as _;
        let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pk = sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let sign = |m: &[u8]| {
            let s: p256::ecdsa::Signature = sk.sign(m);
            s.normalize_s().unwrap_or(s).to_bytes().to_vec()
        };
        let leaves = log(3);
        let mut cp = parse_checkpoint(&checkpoint(&signing_key(), "l", &leaves)).unwrap();
        cp.signature = URL_SAFE.encode(sign(&signed_body(&cp).unwrap()));
        let text = serde_json::json!({
            "type": cp.kind, "log_id": cp.log_id, "tree_size": cp.tree_size, "root_hash": cp.root_hash,
            "timestamp": cp.timestamp, "signer": cp.signer, "signature": cp.signature,
        })
        .to_string();
        assert_eq!(check_log(&text, &pk, "l", &leaves).0, Status::Verified);
        assert!(checkpoint_head(&text, &pk).is_ok());
        let payload = b"{}";
        let env = serde_json::json!({"payloadType": "t", "payload": STANDARD.encode(payload),
            "signatures": [{"sig": STANDARD.encode(sign(&pae("t", payload)))}]})
        .to_string();
        assert!(dsse_verify(&env, &pk).is_ok());
        assert!(dsse_verify(&env, &signing_key().verifying_key().to_bytes()).is_err());
    }

    #[test]
    fn cached_key_still_checks_every_signature() {
        let sk = signing_key();
        let pk = sk.verifying_key().to_bytes();
        let good = sk.sign(b"m").to_bytes();
        for _ in 0..3 {
            assert!(verify_sig(&pk, b"m", &good).unwrap());
            assert!(!verify_sig(&pk, b"n", &good).unwrap());
        }
        let mut other = pk;
        other[0] ^= 1;
        assert!(!verify_sig(&other, b"m", &good).unwrap_or(false));
        // Small-order key (the identity point): refused by verify_strict, cached or not.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        for _ in 0..2 {
            assert!(!verify_sig(&weak, b"m", &good).unwrap_or(false));
        }
        // Never grows past its bound.
        for i in 0..(KEY_CACHE_MAX + 5) {
            let mut seed = [7u8; 32];
            seed[0] = (i % 256) as u8;
            seed[1] = (i / 256) as u8;
            let k = SigningKey::from_bytes(&seed);
            let _ = verify_sig(&k.verifying_key().to_bytes(), b"m", &good);
        }
        assert!(KEYS.lock().unwrap().as_ref().unwrap().len() <= KEY_CACHE_MAX);
    }

    #[test]
    fn signed_body_is_sorted_compact_json() {
        let cp = parse_checkpoint(&checkpoint(&signing_key(), "a", &log(1))).unwrap();
        let body = String::from_utf8(signed_body(&cp).unwrap()).unwrap();
        assert!(body.starts_with(r#"{"log_id":"a","root_hash":""#), "{body}");
        assert!(
            body.ends_with(r#"","tree_size":1,"type":"attestix.checkpoint/v1"}"#),
            "{body}"
        );
    }

    #[test]
    fn statuses() {
        let sk = signing_key();
        let pk = sk.verifying_key().to_bytes();
        let full = log(5);
        let cp = checkpoint(&sk, "log", &full);
        let st = |leaves: &[Vec<u8>]| check_log(&cp, &pk, "log", leaves).0;

        assert_eq!(st(&full), Status::Verified);
        let mut longer = full.clone();
        longer.push(vec![9; 32]);
        assert_eq!(st(&longer), Status::Verified);
        assert_eq!(st(&full[..4]), Status::Truncated);
        let mut deleted = full.clone();
        deleted.remove(2);
        deleted.push(vec![9; 32]);
        assert_eq!(st(&deleted), Status::Mismatch);
        let mut reordered = full.clone();
        reordered.swap(1, 2);
        assert_eq!(st(&reordered), Status::Mismatch);

        assert_eq!(
            check_log(&cp, &signing_key().verifying_key().to_bytes(), "log", &full).0,
            Status::BadSignature
        );
        assert_eq!(check_log(&cp, &pk, "other", &full).0, Status::WrongLog);
        assert_eq!(check_log(&cp, &pk[..31], "log", &full).0, Status::Malformed);

        let forged = cp.replace("\"tree_size\":5", "\"tree_size\":4");
        assert_eq!(
            check_log(&forged, &pk, "log", &full[..4]).0,
            Status::BadSignature
        );
        let bad_b64 = cp.replace("\"signature\":\"", "\"signature\":\"!");
        assert_eq!(
            check_log(&bad_b64, &pk, "log", &full).0,
            Status::BadSignature
        );
    }

    #[test]
    fn checkpoint_head_checks_signature() {
        let sk = signing_key();
        let pk = sk.verifying_key().to_bytes();
        let cp = checkpoint(&sk, "log", &log(3));
        let (size, root, id) = checkpoint_head(&cp, &pk).unwrap();
        assert_eq!((size, id.as_str()), (3, "log"));
        assert_eq!(root, hex::encode(root_of(&leaf_hashes(&log(3)))));
        assert!(checkpoint_head(&cp, &signing_key().verifying_key().to_bytes()).is_err());
        assert!(
            checkpoint_head(&cp.replace("\"signature\":\"", "\"signature\":\"!"), &pk).is_err()
        );
        assert!(checkpoint_head("{}", &pk).is_err());
        let nonascii = cp.replace("\"log_id\":\"log\"", "\"log_id\":\"l\\u00e9g\"");
        assert!(checkpoint_head(&nonascii, &pk).is_err());
    }

    #[test]
    fn malformed_checkpoints() {
        let sk = signing_key();
        let pk = sk.verifying_key().to_bytes();
        let cp = checkpoint(&sk, "log", &log(2));
        for bad in [
            "not json".to_string(),
            cp.replace("attestix.checkpoint/v1", "other/v1"),
            cp.replace("\"root_hash\":\"", "\"root_hash\":\"A"),
            cp.replace("\"log_id\":\"log\"", "\"log_id\":\"l\\u00e9g\""),
            cp.replace('}', ",\"extra\":1}"),
            cp.replace(
                "\"log_id\":\"log\"",
                "\"log_id\":\"log\",\"log_id\":\"log\"",
            ),
        ] {
            assert_eq!(
                check_log(&bad, &pk, "log", &log(2)).0,
                Status::Malformed,
                "{bad}"
            );
        }
        for s in [
            Status::Verified,
            Status::Truncated,
            Status::Mismatch,
            Status::BadSignature,
            Status::WrongLog,
            Status::Malformed,
        ] {
            assert!(!s.as_str().is_empty());
        }
    }

    #[test]
    fn dsse_round_trip_and_rejections() {
        let sk = signing_key();
        let pk = sk.verifying_key().to_bytes();
        let t = "application/vnd.in-toto+json";
        let payload = br#"{"_type":"https://in-toto.io/Statement/v1"}"#;
        assert_eq!(pae("x", b"ab"), b"DSSEv1 1 x 2 ab");
        let sig = STANDARD.encode(sk.sign(&pae(t, payload)).to_bytes());
        let env = |p: &[u8], s: &str| {
            serde_json::json!({"payloadType": t, "payload": STANDARD.encode(p), "signatures": [{"keyid": "k", "sig": s}]}).to_string()
        };
        assert_eq!(
            dsse_verify(&env(payload, &sig), &pk).unwrap(),
            (t.to_string(), payload.to_vec())
        );
        assert!(dsse_verify(&env(b"{}", &sig), &pk).is_err());
        assert!(dsse_verify(
            &env(payload, &sig),
            &signing_key().verifying_key().to_bytes()
        )
        .is_err());
        assert!(dsse_verify(&env(payload, "!!"), &pk).is_err());
        assert!(dsse_verify(&env(payload, &STANDARD.encode([0u8; 3])), &pk).is_err());
        assert!(dsse_verify("{}", &pk).is_err());
        assert!(dsse_verify(
            &env(payload, &sig).replace(&STANDARD.encode(payload), "!"),
            &pk
        )
        .is_err());
        assert!(dsse_verify(&env(payload, &sig), &[0u8; 5]).is_err());
    }

    // Shared Ed25519 policy set (spec/verify/ed25519-policy, README rule 1).
    fn policy_keys() -> (Vec<(String, Vec<u8>)>, Vec<Vec<u8>>) {
        let set: serde_json::Value = serde_json::from_str(include_str!(
            "../../spec/verify/ed25519-policy/vectors.json"
        ))
        .unwrap();
        let (mut bad, mut good) = (Vec::new(), Vec::new());
        for v in set["vectors"].as_array().unwrap() {
            let Some(pk) = v["input"]["pubkey_hex"].as_str() else {
                continue;
            };
            let pk = hex::decode(pk).unwrap();
            match v["category"].as_str().unwrap() {
                "small_order_A" | "small_order_A_and_R" | "non_canonical_A" => {
                    bad.push((v["id"].as_str().unwrap().to_owned(), pk))
                }
                "honest" => good.push(pk),
                _ => {}
            }
        }
        // y = p + 3: on the curve, not small-order, not the canonical encoding.
        let mut y = vec![0xff; 32];
        (y[0], y[31]) = (0xf0, 0x7f);
        bad.push(("non-canonical y = p + 3".into(), y));
        (bad, good)
    }

    #[test]
    fn signer_key_policy_vectors() {
        let (bad, good) = policy_keys();
        assert!(bad.len() > 10 && !good.is_empty());
        let accepted: Vec<&str> = bad
            .iter()
            .filter(|(_, pk)| verify_sig(pk, b"m", &[0u8; 64]).is_ok())
            .map(|(id, _)| id.as_str())
            .collect();
        assert!(accepted.is_empty(), "weak signer keys parsed: {accepted:?}");
        for pk in good {
            assert_eq!(verify_sig(&pk, b"m", &[0u8; 64]), Ok(false));
        }
    }
}
