//! ML-DSA-65 and hybrid verification against two outside sources:
//! the Attestix v1.1 PQ conformance vectors (spec/verify/v1.1/vectors.json, made
//! with dilithium-py) and a vendored Wycheproof subset (testdata/wycheproof,
//! C2SP/wycheproof at the commit recorded in each file).

use attestix_core::sig::{alg_of_key, mldsa65_verify, verify, EDDSA, EDDSA_MLDSA65, MLDSA65};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;

fn load(rel: &str) -> Value {
    let p = format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn attestix_v1_1_pq_vectors() {
    let doc = load("../spec/verify/v1.1/vectors.json");
    let (mut pass, mut total) = (0, 0);
    for v in doc["vectors"].as_array().unwrap() {
        let kind = v["kind"].as_str().unwrap();
        if kind == "did_key_decode_mldsa65" {
            continue; // did:key decoding is covered in attestix-keys
        }
        total += 1;
        let msg = hx(&v["canonical_bytes_hex"]);
        let want = v["expected"]["signature_valid"].as_bool().unwrap();
        let got = match kind {
            "verify_credential_mldsa65" => {
                let pk = hx(&v["pubkey_raw_hex"]);
                assert_eq!(alg_of_key(&pk), Some(MLDSA65));
                let sig = URL_SAFE_NO_PAD
                    .decode(v["signature_b64url"].as_str().unwrap())
                    .unwrap();
                mldsa65_verify(&pk, &msg, &sig)
            }
            "verify_credential_hybrid" => {
                // The VC suite writes `<ed25519 b64url padded>~<ml-dsa b64url>`; Attestix
                // raw hybrids are the two signatures back to back.
                let pv = v["proof_value"].as_str().unwrap();
                let parts: Vec<&str> = pv.split('~').collect();
                let mut key = hx(&v["ed25519_pubkey_raw_hex"]);
                key.extend(hx(&v["mldsa65_pubkey_raw_hex"]));
                assert_eq!(alg_of_key(&key), Some(EDDSA_MLDSA65));
                parts.len() == 2
                    && match (URL_SAFE.decode(parts[0]), URL_SAFE_NO_PAD.decode(parts[1])) {
                        (Ok(ed), Ok(ml)) if ed.len() == 64 => {
                            verify(EDDSA_MLDSA65, &key, &msg, &[ed, ml].concat())
                        }
                        _ => false,
                    }
            }
            other => panic!("unknown kind {other}"),
        };
        assert_eq!(got, want, "{}", v["id"]);
        pass += 1;
    }
    eprintln!("attestix v1.1 PQ vectors: {pass}/{total} pass");
    assert_eq!(total, 7);
}

#[test]
fn keygen_from_seed_and_deterministic_sign_reproduce_the_vectors() {
    use ml_dsa::MlDsa65;
    let doc = load("../spec/verify/v1.1/vectors.json");
    let seed: [u8; 32] = hx(&doc["mldsa65_seed_hex"]).try_into().unwrap();
    let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed.into());
    let vk = signature_keypair(&sk);
    assert_eq!(
        hex::encode(&vk),
        doc["mldsa65_pubkey_raw_hex"].as_str().unwrap()
    );
    let v = &doc["vectors"][1];
    let sig = sk
        .expanded_key()
        .sign_deterministic(&hx(&v["canonical_bytes_hex"]), &[])
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(sig.encode()),
        v["signature_b64url"].as_str().unwrap()
    );
}

fn signature_keypair(sk: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> Vec<u8> {
    use ml_dsa::Keypair;
    sk.verifying_key().encode().to_vec()
}

#[test]
fn wycheproof_mldsa65_verify_subset() {
    let doc = load("testdata/wycheproof/mldsa_65_verify_test.subset.json");
    let (mut pass, mut total) = (0, 0);
    for g in doc["testGroups"].as_array().unwrap() {
        let pk = hx(&g["publicKey"]);
        for t in g["tests"].as_array().unwrap() {
            total += 1;
            let ctx = t.get("ctx").map(hx).unwrap_or_default();
            let got = if ctx.is_empty() {
                mldsa65_verify(&pk, &hx(&t["msg"]), &hx(&t["sig"]))
            } else {
                // Attestix signs with an empty context only; a non-empty ctx must not
                // verify under the empty-context API, so check it with the context.
                ctx_verify(&pk, &hx(&t["msg"]), &ctx, &hx(&t["sig"]))
            };
            let want = t["result"].as_str().unwrap() == "valid";
            assert_eq!(got, want, "tcId {} {}", t["tcId"], t["comment"]);
            pass += 1;
        }
    }
    eprintln!("wycheproof ML-DSA-65 verify: {pass}/{total} pass");
    assert!(total >= 50);
}

fn ctx_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(pk),
        Signature::<MlDsa65>::try_from(sig),
    ) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(msg, ctx, &sig)
}

#[test]
fn wycheproof_mldsa65_sign_from_seed_subset() {
    let doc = load("testdata/wycheproof/mldsa_65_sign_seed_test.subset.json");
    let (mut pass, mut total) = (0, 0);
    for g in doc["testGroups"].as_array().unwrap() {
        let seed: [u8; 32] = match hx(&g["privateSeed"]).try_into() {
            Ok(s) => s,
            Err(_) => continue,
        };
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
        assert_eq!(
            hex::encode(signature_keypair(&sk)),
            g["publicKey"].as_str().unwrap()
        );
        for t in g["tests"].as_array().unwrap() {
            if t.get("rnd").is_some() || t.get("mu").is_some() && t.get("msg").is_none() {
                continue; // hedged or external-mu cases: not the API Attestix uses
            }
            total += 1;
            let ctx = t.get("ctx").map(hx).unwrap_or_default();
            let res = sk.expanded_key().sign_deterministic(&hx(&t["msg"]), &ctx);
            match t["result"].as_str().unwrap() {
                "valid" => assert_eq!(
                    hex::encode(res.unwrap().encode()),
                    t["sig"].as_str().unwrap(),
                    "tcId {}",
                    t["tcId"]
                ),
                _ => assert!(res.is_err(), "tcId {} should fail", t["tcId"]),
            }
            pass += 1;
        }
    }
    eprintln!("wycheproof ML-DSA-65 sign (seed, deterministic): {pass}/{total} pass");
    assert!(total >= 10);
}

#[test]
fn hybrid_needs_both_halves() {
    use ed25519_dalek::{Signer, SigningKey};
    let ed = SigningKey::generate(&mut rand::rngs::OsRng);
    let ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[7u8; 32].into());
    let mut key = ed.verifying_key().to_bytes().to_vec();
    key.extend(signature_keypair(&ml));
    let m = b"checkpoint";
    let es = ed.sign(m).to_bytes().to_vec();
    let ms = ml
        .expanded_key()
        .sign_deterministic(m, &[])
        .unwrap()
        .encode()
        .to_vec();
    assert!(verify(
        EDDSA_MLDSA65,
        &key,
        m,
        &[es.clone(), ms.clone()].concat()
    ));
    assert!(!verify(EDDSA_MLDSA65, &key, m, &es), "classical half alone");
    assert!(!verify(
        EDDSA_MLDSA65,
        &key,
        m,
        &[vec![0; 64], ms.clone()].concat()
    ));
    assert!(!verify(
        EDDSA_MLDSA65,
        &key,
        m,
        &[es.clone(), vec![0; 3309]].concat()
    ));
    assert!(!verify(EDDSA, &key[..32], m, &[es, ms].concat()));
}
