//! C2SP formats for the deployment log, on Cloudflare's azul crates:
//! signed-note and tlog-checkpoint (the public record), tlog-cosignature
//! (`cosignature/v1`, which azul 0.2 does not ship, added here on its
//! `Verifier` trait) and RFC 6962 inclusion and consistency proofs.
//!
//! The deployment log's leaves are the salted tick roots, one per tick. Its
//! size counts ticks on a fixed schedule, not log activity; per-agent
//! checkpoints stay private inside each tick.

use attestix_core::merkle;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use signed_note::{key_id, Note, NoteError, Signature, Verifier, VerifierList};
use tlog_tiles::{check_record, check_tree, record_hash, Checkpoint, Hash};

use crate::provider::Status;

pub const ALG_ED25519: u8 = 0x01;
pub const ALG_COSIGNATURE_V1: u8 = 0x04;

pub type Fail = (Status, String);

fn bad(m: impl Into<String>) -> Fail {
    (Status::Invalid, m.into())
}

pub fn vkey(name: &str, alg: u8, pk: &[u8; 32]) -> String {
    let key = [&[alg][..], pk].concat();
    format!(
        "{name}+{:08x}+{}",
        key_id(name, &key),
        STANDARD.encode(&key)
    )
}

/// `(name, key id, algorithm, public key)` from `name+hexid+base64(alg||key)`.
pub fn parse_vkey(v: &str) -> Result<(String, u32, u8, [u8; 32]), String> {
    let parts: Vec<&str> = v.splitn(3, '+').collect();
    let e = || "malformed verifier key".to_string();
    if parts.len() != 3 || parts[1].len() != 8 || !signed_note::is_key_name_valid(parts[0]) {
        return Err(e());
    }
    let id = u32::from_str_radix(parts[1], 16).map_err(|_| e())?;
    let key = STANDARD.decode(parts[2]).map_err(|_| e())?;
    if key.len() != 33 || key_id(parts[0], &key) != id {
        return Err(e());
    }
    Ok((
        parts[0].to_string(),
        id,
        key[0],
        key[1..].try_into().unwrap(),
    ))
}

pub fn cosigned_message(text: &[u8], ts: u64) -> Vec<u8> {
    [format!("cosignature/v1\ntime {ts}\n").as_bytes(), text].concat()
}

/// Ed25519 `cosignature/v1` verifier: signature bytes are timestamp (8, big
/// endian) || Ed25519 signature over the cosigned message.
pub struct CosignatureVerifier {
    name: String,
    id: u32,
    vk: VerifyingKey,
}

impl Verifier for CosignatureVerifier {
    fn name(&self) -> &str {
        &self.name
    }
    fn key_id(&self) -> u32 {
        self.id
    }
    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != 72 {
            return false;
        }
        let ts = u64::from_be_bytes(sig[..8].try_into().unwrap());
        EdSig::from_slice(&sig[8..]).is_ok_and(|s| {
            self.vk
                .verify_strict(&cosigned_message(msg, ts), &s)
                .is_ok()
        })
    }
}

/// Ed25519 log key verifier. signed_note's StandardVerifier checks with
/// dalek's cofactorless `verify` and takes small-order keys; this one uses
/// the attestix-core key policy and `verify_strict`.
pub struct LogVerifier {
    name: String,
    id: u32,
    vk: VerifyingKey,
}

impl Verifier for LogVerifier {
    fn name(&self) -> &str {
        &self.name
    }
    fn key_id(&self) -> u32 {
        self.id
    }
    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        EdSig::from_slice(sig).is_ok_and(|s| self.vk.verify_strict(msg, &s).is_ok())
    }
}

pub fn log_verifier(v: &str) -> Result<LogVerifier, String> {
    let (name, id, alg, pk) = parse_vkey(v)?;
    if alg != ALG_ED25519 {
        return Err("log key is not an Ed25519 key".into());
    }
    Ok(LogVerifier {
        name,
        id,
        vk: attestix_core::verify::ed25519_public_key(&pk).map_err(|e| format!("log key: {e}"))?,
    })
}

pub fn cosignature_verifier(v: &str) -> Result<CosignatureVerifier, String> {
    let (name, id, alg, pk) = parse_vkey(v)?;
    if alg != ALG_COSIGNATURE_V1 {
        return Err("witness key is not a cosignature/v1 key".into());
    }
    Ok(CosignatureVerifier {
        name,
        id,
        vk: attestix_core::verify::ed25519_public_key(&pk)
            .map_err(|e| format!("witness key: {e}"))?,
    })
}

/// One cosignature line (`\u{2014} name base64`, with newline) over a checkpoint body.
pub fn cosign(key: &SigningKey, name: &str, text: &[u8], ts: u64) -> Result<String, String> {
    let sig = key.sign(&cosigned_message(text, ts));
    let id = key_id(
        name,
        &[&[ALG_COSIGNATURE_V1][..], &key.verifying_key().to_bytes()].concat(),
    );
    let s = Signature::new(
        name.into(),
        id,
        [ts.to_be_bytes().to_vec(), sig.to_bytes().to_vec()].concat(),
    )
    .map_err(|_| "bad cosigner name")?;
    String::from_utf8(s.to_bytes()).map_err(|_| "cosignature encoding".into())
}

/// Unsigned tlog-checkpoint body (origin, size, base64 root; no extensions).
pub fn body(origin: &str, size: u64, root: [u8; 32]) -> Result<Vec<u8>, String> {
    Ok(Checkpoint::new(origin, size, Hash(root), "")
        .map_err(|_| "bad checkpoint origin")?
        .to_bytes())
}

/// The signed note from a body and the log key's Ed25519 signature over it.
pub fn signed(body: &[u8], pk: &[u8; 32], sig: &[u8]) -> Result<String, String> {
    let cp = Checkpoint::from_bytes(body).map_err(|_| "malformed checkpoint body")?;
    let id = key_id(cp.origin(), &[&[ALG_ED25519][..], pk].concat());
    let s = Signature::new(cp.origin().into(), id, sig.to_vec()).map_err(|_| "bad origin")?;
    let n = Note::new(body, &[s]).map_err(|_| "malformed note")?;
    String::from_utf8(n.to_bytes()).map_err(|_| "note encoding".into())
}

#[derive(Debug)]
pub struct Parsed {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
    /// The checkpoint body; SHA-256 of it is what providers anchor.
    pub text: Vec<u8>,
}

impl Parsed {
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.text).into()
    }
}

/// Strict parse of a signed checkpoint note. No signature is checked here.
pub fn parse(note: &str) -> Result<(Note, Parsed), Fail> {
    let n = Note::from_bytes(note.as_bytes()).map_err(|_| bad("checkpoint note is malformed"))?;
    let cp = Checkpoint::from_bytes(n.text()).map_err(|_| bad("checkpoint body is malformed"))?;
    let p = Parsed {
        origin: cp.origin().to_string(),
        size: cp.size(),
        root: cp.hash().0,
        text: n.text().to_vec(),
    };
    Ok((n, p))
}

/// Parse and verify the log signature with the verifier's trusted log keys.
/// A known key that fails is Invalid; no known key is Untrusted.
pub fn check(note: &str, log_vkeys: &[String]) -> Result<Parsed, Fail> {
    let (n, p) = parse(note)?;
    let vs: Vec<Box<dyn Verifier>> = log_vkeys
        .iter()
        .filter_map(|v| log_verifier(v).ok())
        .filter(|v| v.name() == p.origin)
        .map(|v| Box::new(v) as Box<dyn Verifier>)
        .collect();
    match n.verify(&VerifierList::new(vs)) {
        Ok(_) => Ok(p),
        Err(NoteError::UnverifiedNote) => Err((
            Status::Untrusted,
            "log key for this origin is not in the trust file".into(),
        )),
        Err(e) => Err(bad(format!("checkpoint signature: {e}"))),
    }
}

/// Verified cosignatures `(name, timestamp)` by the given witness keys.
pub fn cosigned_by(note: &str, witness_vkeys: &[String]) -> Result<Vec<(String, u64)>, Fail> {
    let n = Note::from_bytes(note.as_bytes()).map_err(|_| bad("cosigned note is malformed"))?;
    let vs: Vec<Box<dyn Verifier>> = witness_vkeys
        .iter()
        .filter_map(|v| cosignature_verifier(v).ok())
        .map(|v| Box::new(v) as Box<dyn Verifier>)
        .collect();
    match n.verify(&VerifierList::new(vs)) {
        Ok((ok, _)) => Ok(ok
            .iter()
            .map(|s| {
                (
                    s.name().to_string(),
                    u64::from_be_bytes(s.signature()[..8].try_into().unwrap()),
                )
            })
            .collect()),
        Err(NoteError::UnverifiedNote) => Err((
            Status::Untrusted,
            "no cosignature by a witness in the trust file".into(),
        )),
        Err(e) => Err(bad(format!("cosignature: {e}"))),
    }
}

pub fn included(
    leaf: &[u8; 32],
    index: u64,
    size: u64,
    root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    let p: Vec<Hash> = proof.iter().map(|h| Hash(*h)).collect();
    check_record(&p, size, Hash(*root), index, record_hash(leaf)).is_ok()
}

pub fn consistent(
    old_size: u64,
    old_root: &[u8; 32],
    new_size: u64,
    new_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if old_size == 0 {
        return proof.is_empty();
    }
    let p: Vec<Hash> = proof.iter().map(|h| Hash(*h)).collect();
    check_tree(&p, new_size, Hash(*new_root), old_size, Hash(*old_root)).is_ok()
}

/// RFC 6962 root, inclusion and consistency proofs over the tick roots.
pub fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest(b"").into();
    }
    merkle::root_of(&merkle::leaf_hashes(
        &leaves.iter().map(|l| l.to_vec()).collect::<Vec<_>>(),
    ))
}

pub fn inclusion_proof(leaves: &[[u8; 32]], index: usize) -> Option<Vec<[u8; 32]>> {
    merkle::inclusion_proof(
        &merkle::leaf_hashes(&leaves.iter().map(|l| l.to_vec()).collect::<Vec<_>>()),
        index,
    )
}

pub fn consistency_proof(leaves: &[[u8; 32]], old: usize) -> Option<Vec<[u8; 32]>> {
    if old == 0 {
        return Some(vec![]);
    }
    if old == leaves.len() {
        return Some(vec![]);
    }
    merkle::consistency_proof(
        &merkle::leaf_hashes(&leaves.iter().map(|l| l.to_vec()).collect::<Vec<_>>()),
        old,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_cosignature_and_proofs_interoperate() {
        let log = SigningKey::from_bytes(&[1u8; 32]);
        let pk = log.verifying_key().to_bytes();
        let leaves: Vec<[u8; 32]> = (0..7u8).map(|i| [i; 32]).collect();
        let root = root_of(&leaves);
        let b = body("example.com/log", 7, root).unwrap();
        let note = signed(&b, &pk, &log.sign(&b).to_bytes()).unwrap();
        let lv = vkey("example.com/log", ALG_ED25519, &pk);
        assert_eq!(
            lv,
            signed_note::new_ed25519_verifier_key("example.com/log", &log.verifying_key()),
            "matches azul"
        );
        let p = check(&note, &[lv.clone()]).unwrap();
        assert_eq!((p.size, p.root), (7, root));
        assert_eq!(check(&note, &[]).unwrap_err().0, Status::Untrusted);
        let other = vkey(
            "example.com/log",
            ALG_ED25519,
            &SigningKey::from_bytes(&[2u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert_eq!(
            check(&note, &[other]).unwrap_err().0,
            Status::Untrusted,
            "unknown key id is ignored"
        );
        assert_eq!(
            check(
                &note.replace("example.com/log\n7", "example.com/log\n8"),
                &[lv.clone()]
            )
            .unwrap_err()
            .0,
            Status::Invalid
        );
        // cosignature/v1
        let w = SigningKey::from_bytes(&[3u8; 32]);
        let wv = vkey(
            "witness.example",
            ALG_COSIGNATURE_V1,
            &w.verifying_key().to_bytes(),
        );
        let line = cosign(&w, "witness.example", &b, 1_798_416_000).unwrap();
        assert!(line.starts_with("\u{2014} witness.example "));
        let both = format!("{note}{line}");
        assert_eq!(
            cosigned_by(&both, &[wv.clone()]).unwrap(),
            vec![("witness.example".to_string(), 1_798_416_000)]
        );
        assert!(
            check(&both, &[lv]).is_ok(),
            "the cosignature line does not disturb the log signature"
        );
        assert_eq!(
            cosigned_by(&note, &[wv.clone()]).unwrap_err().0,
            Status::Untrusted
        );
        let forged = cosign(&w, "witness.example", b"other\n1\nAAAA\n", 1).unwrap();
        assert_eq!(
            cosigned_by(&format!("{note}{forged}"), &[wv.clone()])
                .unwrap_err()
                .0,
            Status::Invalid
        );
        // attestix-core proofs check with azul's RFC 6962 verifier.
        for i in 0..7 {
            let pr = inclusion_proof(&leaves, i).unwrap();
            assert!(included(&leaves[i], i as u64, 7, &root, &pr));
            assert!(!included(&leaves[i], ((i + 1) % 7) as u64, 7, &root, &pr));
        }
        for old in 1..7 {
            let pr = consistency_proof(&leaves, old).unwrap();
            assert!(
                consistent(old as u64, &root_of(&leaves[..old]), 7, &root, &pr),
                "{old}"
            );
            assert!(!consistent(old as u64, &[9; 32], 7, &root, &pr));
        }
        assert!(parse_vkey("a+00000000+AQ==").is_err());
        assert!(parse_vkey(&format!("{wv}x")).is_err());
    }

    #[test]
    fn weak_witness_keys_are_refused() {
        let set: serde_json::Value = serde_json::from_str(include_str!(
            "../../spec/verify/ed25519-policy/vectors.json"
        ))
        .unwrap();
        let mut bad: Vec<[u8; 32]> = set["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| {
                matches!(
                    v["category"].as_str(),
                    Some("small_order_A" | "small_order_A_and_R" | "non_canonical_A")
                )
            })
            .map(|v| {
                hex::decode(v["input"]["pubkey_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect();
        // y = p + 3: on the curve, not small-order, not the canonical encoding.
        let mut y = [0xff; 32];
        (y[0], y[31]) = (0xf0, 0x7f);
        bad.push(y);
        let accepted: Vec<String> = bad
            .iter()
            .filter(|pk| cosignature_verifier(&vkey("w.example", ALG_COSIGNATURE_V1, pk)).is_ok())
            .map(hex::encode)
            .collect();
        assert!(
            accepted.is_empty(),
            "weak witness keys accepted: {accepted:?}"
        );
        let honest = SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(cosignature_verifier(&vkey("w.example", ALG_COSIGNATURE_V1, &honest)).is_ok());
    }

    /// The small_order_R case of spec/verify/ed25519-policy (speccheck 2)
    /// under an honest key: R = identity, s = k * a, so [s]B - [k]A = R.
    /// Cofactorless verify accepts it; verify_strict refuses the small-order R.
    fn small_order_r_sig(key: &SigningKey, msg: &[u8]) -> EdSig {
        use ed25519_dalek::Verifier as _;
        use sha2::Sha512;
        let vk = key.verifying_key();
        let mut r = [0u8; 32];
        r[0] = 1;
        let h: [u8; 64] = Sha512::new()
            .chain_update(r)
            .chain_update(vk.to_bytes())
            .chain_update(msg)
            .finalize()
            .into();
        let s = curve25519_dalek::Scalar::from_bytes_mod_order_wide(&h) * key.to_scalar();
        let sig = EdSig::from_bytes(&[r, s.to_bytes()].concat().try_into().unwrap());
        assert!(vk.verify(msg, &sig).is_ok(), "dalek verify accepts it");
        assert!(vk.verify_strict(msg, &sig).is_err());
        sig
    }

    #[test]
    fn small_order_r_cosignature_is_refused() {
        let w = SigningKey::from_bytes(&[3u8; 32]);
        let (text, ts) = (b"example.com/log\n7\nAAAA\n".as_slice(), 1_798_416_000u64);
        let sig = small_order_r_sig(&w, &cosigned_message(text, ts));
        let cosig = [ts.to_be_bytes().to_vec(), sig.to_bytes().to_vec()].concat();
        let wv = vkey(
            "witness.example",
            ALG_COSIGNATURE_V1,
            &w.verifying_key().to_bytes(),
        );
        assert!(
            !cosignature_verifier(&wv).unwrap().verify(text, &cosig),
            "small-order R cosignature accepted"
        );
    }

    #[test]
    fn small_order_r_log_signature_is_refused() {
        let log = SigningKey::from_bytes(&[1u8; 32]);
        let pk = log.verifying_key().to_bytes();
        let b = body("example.com/log", 7, [7; 32]).unwrap();
        let note = signed(&b, &pk, &small_order_r_sig(&log, &b).to_bytes()).unwrap();
        let lv = vkey("example.com/log", ALG_ED25519, &pk);
        assert_eq!(
            check(&note, &[lv]).map(|p| p.size).map_err(|e| e.0),
            Err(Status::Invalid),
            "small-order R log signature accepted"
        );
    }
}
