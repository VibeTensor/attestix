use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;

// W3C vc-di-eddsa TestVectors/eddsa-jcs-2022 (signedJCS.json, keyPair.json).
const W3C_SIGNED: &str = include_str!("../testdata/w3c-eddsa-jcs-2022-signed.json");
const W3C_KEYS: &str = include_str!("../testdata/w3c-keypair.json");
const W3C_COMBINED_HASH: &str = "66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19";
const URL: &str = "https://status.example/lists/1";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn w3c_key() -> (SigningKey, [u8; 32]) {
    let keys = parse(W3C_KEYS).unwrap();
    let secret = bs58::decode(&keys["privateKeyMultibase"].as_str().unwrap()[1..])
        .into_vec()
        .unwrap();
    let signing = SigningKey::from_bytes(&secret[2..].try_into().unwrap());
    let public = multibase_ed25519(keys["publicKeyMultibase"].as_str().unwrap()).unwrap();
    assert_eq!(signing.verifying_key().to_bytes(), public);
    (signing, public)
}

struct Issuer {
    key: SigningKey,
    did: String,
}

impl Issuer {
    fn new(seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let mut raw = ED25519_MULTICODEC.to_vec();
        raw.extend_from_slice(&key.verifying_key().to_bytes());
        let did = format!("did:key:z{}", bs58::encode(raw).into_string());
        Issuer { key, did }
    }
    fn method(&self) -> String {
        format!("{}#{}", self.did, &self.did[8..])
    }
    fn sign(&self, mut doc: Value, suite: Suite) -> Value {
        let mut proof = match suite {
            Suite::Ed25519Signature2020 => json!({"type": ED25519_SIGNATURE_2020}),
            Suite::EddsaJcs2022 => {
                json!({"type": DATA_INTEGRITY_PROOF, "cryptosuite": EDDSA_JCS_2022})
            }
            Suite::EcdsaJcs2019 => panic!("Issuer holds an Ed25519 key"),
        };
        proof["verificationMethod"] = json!(self.method());
        proof["proofPurpose"] = json!("assertionMethod");
        let input = signing_input(doc.as_object().unwrap(), proof.as_object().unwrap()).unwrap();
        proof["proofValue"] = json!(encode_proof_value(suite, &self.key.sign(&input).to_bytes()));
        doc["proof"] = proof;
        doc
    }
    fn list(&self, revoked: &[u64], extra: Value) -> Value {
        let mut list = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": URL,
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": self.did,
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2027-01-01T00:00:00Z",
            "credentialSubject": {"id": format!("{URL}#list"), "type": "BitstringStatusList",
                "statusPurpose": "revocation", "encodedList": encode_status_list(revoked, 0).unwrap()},
        });
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                list.as_object_mut().unwrap().remove(k);
            } else {
                list[k] = v.clone();
            }
        }
        self.sign(list, Suite::EddsaJcs2022)
    }
    fn credential(&self, index: &str) -> Value {
        self.sign(json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": self.did,
            "credentialSubject": {"id": "did:example:subject"},
            "credentialStatus": {"id": format!("{URL}#{index}"), "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation", "statusListIndex": index, "statusListCredential": URL},
        }), Suite::EddsaJcs2022)
    }
}

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
        .unwrap()
        .into()
}

fn status(credential: &Value, list: &Value, extra: Value) -> Result<bool> {
    let mut input = json!({"credential": credential, "statusLists": {URL: list}});
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    check_status(&input, now())
}

// ---------------------------------------------------------------- proofs

#[test]
fn w3c_eddsa_jcs_2022_vector_verifies_and_reproduces() {
    let (signing, public) = w3c_key();
    let signed = parse(W3C_SIGNED).unwrap();
    assert_eq!(verify_proof(&signed, &public), Ok(()));
    let (doc, proof, value) = unsecure(&signed).unwrap();
    let input = signing_input(&doc, &proof).unwrap();
    assert_eq!(hex(&input), W3C_COMBINED_HASH);
    assert_eq!(
        encode_proof_value(Suite::EddsaJcs2022, &signing.sign(&input).to_bytes()),
        value
    );
}

#[test]
fn changed_document_or_key_is_refused() {
    let (_, public) = w3c_key();
    let mut signed = parse(W3C_SIGNED).unwrap();
    signed["credentialSubject"]["alumniOf"] = json!("Another School");
    assert!(verify_proof(&signed, &public).is_err());
    let signed = parse(W3C_SIGNED).unwrap();
    assert!(verify_proof(&signed, &Issuer::new(9).key.verifying_key().to_bytes()).is_err());
}

#[test]
fn credential_status_is_signed() {
    let issuer = Issuer::new(1);
    let mut cred = issuer.credential("5");
    let key = issuer.key.verifying_key().to_bytes();
    assert!(verify_proof(&cred, &key).is_ok());
    cred["credentialStatus"]["statusListIndex"] = json!("6");
    assert_eq!(
        verify_proof(&cred, &key),
        Err("signature does not verify".into())
    );
}

#[test]
fn integers_beyond_2_53_are_refused() {
    let issuer = Issuer::new(1);
    let key = issuer.key.verifying_key().to_bytes();
    for suite in [Suite::EddsaJcs2022, Suite::Ed25519Signature2020] {
        let max = MAX_SAFE_INTEGER as i64;
        let cred = issuer.sign(
            json!({"type": ["VerifiableCredential"], "n": [max, -max]}),
            suite,
        );
        assert!(verify_proof(&cred, &key).is_ok());
        let (_, proof, _) = unsecure(&cred).unwrap();
        for big in [
            json!(max + 1),
            json!(-max - 1),
            json!(u64::MAX),
            json!({"a": [i64::MIN]}),
        ] {
            let doc = json!({"type": ["VerifiableCredential"], "n": big});
            assert!(signing_input(doc.as_object().unwrap(), &proof).is_err());
        }
        // 2^53 + 1 writes the same JCS bytes as 2^53, so it must not verify.
        let mut cred = issuer.sign(
            json!({"type": ["VerifiableCredential"], "n": 9007199254740992.0}),
            suite,
        );
        cred["n"] = json!(9007199254740993u64);
        assert!(verify_proof(&cred, &key).is_err());
    }
}

#[test]
fn ed25519_signature_2020_padded_and_unpadded() {
    let issuer = Issuer::new(2);
    let key = issuer.key.verifying_key().to_bytes();
    let mut doc = issuer.sign(
        json!({"a": 1, "credentialStatus": {"x": 1}}),
        Suite::Ed25519Signature2020,
    );
    assert!(verify_proof(&doc, &key).is_ok());
    let padded = format!("{}==", doc["proof"]["proofValue"].as_str().unwrap());
    doc["proof"]["proofValue"] = json!(padded);
    assert!(verify_proof(&doc, &key).is_ok());
    doc["proof"]["proofValue"] = json!("!!");
    assert_eq!(
        verify_proof(&doc, &key),
        Err("proofValue is not base64url".into())
    );
}

#[test]
fn malformed_proofs_are_refused() {
    let issuer = Issuer::new(3);
    let key = issuer.key.verifying_key().to_bytes();
    let good = issuer.sign(json!({"a": 1}), Suite::EddsaJcs2022);
    let mut wrong_purpose = good.clone();
    wrong_purpose["proof"]["proofPurpose"] = json!("authentication");
    assert_eq!(
        verify_proof(&wrong_purpose, &key),
        Err("proofPurpose is not assertionMethod".into())
    );
    let mut other_suite = good.clone();
    other_suite["proof"]["cryptosuite"] = json!("eddsa-rdfc-2022");
    assert!(verify_proof(&other_suite, &key)
        .unwrap_err()
        .contains("unsupported"));
    let mut not_multibase = good.clone();
    not_multibase["proof"]["proofValue"] = json!("abc");
    assert!(verify_proof(&not_multibase, &key).is_err());
    let mut bad_base58 = good.clone();
    bad_base58["proof"]["proofValue"] = json!("z0OIl");
    assert!(verify_proof(&bad_base58, &key).is_err());
    let mut short = good.clone();
    short["proof"]["proofValue"] = json!("z2");
    assert_eq!(
        verify_proof(&short, &key),
        Err("signature is not 64 bytes".into())
    );
    let mut set = good.clone();
    set["proof"] = json!([good["proof"]]);
    assert!(verify_proof(&set, &key).is_err());
    assert!(verify_proof(&json!({"a": 1}), &key).is_err());
    assert!(verify_proof(&json!([1]), &key).is_err());
    let mut no_value = good.clone();
    no_value["proof"]
        .as_object_mut()
        .unwrap()
        .remove("proofValue");
    assert!(verify_proof(&no_value, &key).is_err());
    assert!(verify_proof(&good, &[0u8; 32]).is_err() || verify_proof(&good, &[1u8; 32]).is_err());
}

#[test]
fn proof_context_must_lead_document_context() {
    let doc = json!({"@context": ["a", "b"]});
    let proof = |ctx: Value| json!({"type": DATA_INTEGRITY_PROOF, "cryptosuite": EDDSA_JCS_2022, "@context": ctx});
    let d = doc.as_object().unwrap();
    assert!(signing_input(d, proof(json!(["a"])).as_object().unwrap()).is_ok());
    assert!(signing_input(d, proof(json!("a")).as_object().unwrap()).is_ok());
    assert!(signing_input(d, proof(json!(["b"])).as_object().unwrap()).is_err());
    assert!(signing_input(d, proof(json!(["a", "b", "c"])).as_object().unwrap()).is_err());
}

#[test]
fn jcs_orders_keys_and_numbers() {
    let value = parse(r#"{"b":1.0,"a":[1e21,"\u00e9"],"c":-0}"#).unwrap();
    assert_eq!(
        String::from_utf8(canonicalize(&value).unwrap()).unwrap(),
        "{\"a\":[1e+21,\"\u{e9}\"],\"b\":1,\"c\":0}"
    );
    assert!(parse("{").is_err());
}

// ---------------------------------------------------------------- keys

#[test]
fn did_key_without_document() {
    let issuer = Issuer::new(4);
    let key = issuer.key.verifying_key().to_bytes();
    assert_eq!(assertion_key(&issuer.did, &issuer.method(), None), Ok(key));
    assert!(assertion_key(&issuer.did, &format!("{}#other", issuer.did), None).is_err());
    assert!(assertion_key(&issuer.did, &Issuer::new(5).method(), None).is_err());
    assert!(assertion_key("did:web:x.example", "did:web:x.example#k", None).is_err());
    assert!(did_key_public_key("did:key:zNOTVALID0").is_err());
    assert!(did_key_public_key("did:key:abc").is_err());
    // A secp256k1 multikey prefix is not Ed25519.
    let other = format!(
        "did:key:z{}",
        bs58::encode([0xe7, 0x01, 1, 2]).into_string()
    );
    assert!(did_key_public_key(&other).is_err());
    let short = format!(
        "did:key:z{}",
        bs58::encode([0xed, 0x01, 1, 2]).into_string()
    );
    assert!(did_key_public_key(&short).is_err());
}

fn web_doc(jwk_x: &str) -> Value {
    json!({
        "id": "did:web:issuer.example",
        "verificationMethod": [{"id": "did:web:issuer.example#k1", "type": "JsonWebKey2020",
            "controller": "did:web:issuer.example",
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": jwk_x}}],
        "assertionMethod": ["did:web:issuer.example#k1"],
    })
}

#[test]
fn did_document_rules() {
    let key = Issuer::new(6).key.verifying_key().to_bytes();
    let x = URL_SAFE_NO_PAD.encode(key);
    let did = "did:web:issuer.example";
    let vm = "did:web:issuer.example#k1";
    assert_eq!(assertion_key(did, vm, Some(&web_doc(&x))), Ok(key));

    let mut d = web_doc(&x);
    d["id"] = json!("did:web:evil.example");
    assert_eq!(
        assertion_key(did, vm, Some(&d)),
        Err("DID document is not the issuer's".into())
    );
    let mut d = web_doc(&x);
    d["assertionMethod"] = json!([]);
    assert_eq!(
        assertion_key(did, vm, Some(&d)),
        Err("verificationMethod is not an assertionMethod".into())
    );
    let mut d = web_doc(&x);
    d["verificationMethod"][0]["controller"] = json!("did:web:evil.example");
    assert_eq!(
        assertion_key(did, vm, Some(&d)),
        Err("verificationMethod has another controller".into())
    );
    let mut d = web_doc(&x);
    let twice = d["verificationMethod"][0].clone();
    d["verificationMethod"].as_array_mut().unwrap().push(twice);
    assert_eq!(
        assertion_key(did, vm, Some(&d)),
        Err("verificationMethod is not defined exactly once".into())
    );
    let mut d = web_doc(&x);
    d["verificationMethod"][0]["publicKeyJwk"]["crv"] = json!("P-256");
    assert!(assertion_key(did, vm, Some(&d)).is_err());
    let mut d = web_doc("!!");
    assert!(assertion_key(did, vm, Some(&d)).is_err());
    d = web_doc("AAAA");
    assert!(assertion_key(did, vm, Some(&d)).is_err());
    let mut d = web_doc(&x);
    d["verificationMethod"][0]["publicKeyJwk"]
        .as_object_mut()
        .unwrap()
        .remove("x");
    assert!(assertion_key(did, vm, Some(&d)).is_err());

    // publicKeyMultibase works too; no key at all does not.
    let mut d = web_doc(&x);
    let vm_obj = d["verificationMethod"][0].as_object_mut().unwrap();
    vm_obj.remove("publicKeyJwk");
    let mut raw = ED25519_MULTICODEC.to_vec();
    raw.extend_from_slice(&key);
    vm_obj.insert(
        "publicKeyMultibase".into(),
        json!(format!("z{}", bs58::encode(raw).into_string())),
    );
    assert_eq!(assertion_key(did, vm, Some(&d)), Ok(key));
    d["verificationMethod"][0]
        .as_object_mut()
        .unwrap()
        .remove("publicKeyMultibase");
    assert_eq!(
        assertion_key(did, vm, Some(&d)),
        Err("no public key".into())
    );
}

#[test]
fn did_key_document_cannot_swap_the_key() {
    let issuer = Issuer::new(7);
    let other = URL_SAFE_NO_PAD.encode(Issuer::new(8).key.verifying_key().to_bytes());
    let doc = json!({"id": issuer.did, "verificationMethod": [{"id": issuer.method(), "controller": issuer.did,
        "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": other}}], "assertionMethod": [issuer.method()]});
    assert_eq!(
        assertion_key(&issuer.did, &issuer.method(), Some(&doc)),
        Err("DID document key differs from the did:key".into())
    );
}

// ---------------------------------------------------------------- lists

#[test]
fn status_list_round_trip() {
    let encoded = encode_status_list(&[0, 7, 131_071], 0).unwrap();
    assert!(encoded.starts_with('u'));
    let bits = decode_status_list(&encoded).unwrap();
    assert_eq!(bits.len(), 16 * 1024);
    assert_eq!(bits[0], 0x81);
    assert_eq!(bits[16 * 1024 - 1], 0x01);
    assert_eq!(
        decode_status_list(&encode_status_list(&[], 200_001).unwrap())
            .unwrap()
            .len(),
        25_001
    );
    assert!(encode_status_list(&[131_072], 0).is_err());
    // StatusList2021 lists carry bare base64url, sometimes padded or standard base64.
    let bare = encoded[1..].to_string();
    assert_eq!(decode_status_list(&format!("{bare}==")).unwrap(), bits);
    assert_eq!(
        decode_status_list(&bare.replace('-', "+").replace('_', "/")).unwrap(),
        bits
    );
    assert_eq!(
        decode_status_list("u!!!"),
        Err("encodedList is not base64".into())
    );
    assert_eq!(
        decode_status_list("uAAAA"),
        Err("encodedList is not gzip".into())
    );
}

#[test]
fn gzip_bomb_is_bounded() {
    let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&vec![0u8; (MAX_LIST_BYTES + 1) as usize])
        .unwrap();
    let bomb = format!("u{}", URL_SAFE_NO_PAD.encode(gz.finish().unwrap()));
    assert_eq!(
        decode_status_list(&bomb),
        Err("status list is too large".into())
    );
}

#[test]
fn index_parsing() {
    let entry = |i: Value| json!({"statusListIndex": i}).as_object().unwrap().clone();
    assert_eq!(parse_index(&entry(json!("0007"))), Ok(7));
    assert_eq!(parse_index(&entry(json!("000"))), Ok(0));
    assert_eq!(
        parse_index(&entry(json!("9007199254740991"))),
        Ok(MAX_SAFE_INTEGER)
    );
    for bad in [
        json!("9007199254740992"),
        json!("12345678901234567"),
        json!("7a"),
        json!("1.0"),
        json!(" 7"),
        json!(""),
        json!(7),
    ] {
        assert!(parse_index(&entry(bad.clone())).is_err(), "{bad}");
    }
}

#[test]
fn datetime_parsing() {
    for good in [
        "2026-01-01T00:00:00Z",
        "2026-01-01t00:00:00z",
        "2026-01-01T00:00:00.123456789+05:30",
    ] {
        assert!(parse_datetime(good).is_ok(), "{good}");
    }
    for bad in [
        "2026-01-01",
        "2026-01-01T00:00:00",
        "Thu, 01 Jan 2026 00:00:00 GMT",
        "2026-01-01T00:00:00.Z",
        "2026-01-01T24:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-01-01T00:00:00+0530",
    ] {
        assert!(parse_datetime(bad).is_err(), "{bad}");
    }
}

#[test]
fn window_uses_current_member_first() {
    let doc = |v: Value| v.as_object().unwrap().clone();
    assert!(within_window(&doc(json!({})), now()).is_ok());
    assert!(within_window(&doc(json!({"validUntil": "2026-01-01T00:00:00Z"})), now()).is_err());
    assert!(within_window(&doc(json!({"validFrom": "2027-01-01T00:00:00Z"})), now()).is_err());
    assert!(within_window(
        &doc(json!({"expirationDate": "2026-01-01T00:00:00Z"})),
        now()
    )
    .is_err());
    assert!(within_window(
        &doc(
            json!({"validUntil": "2027-01-01T00:00:00Z", "expirationDate": "2026-01-01T00:00:00Z"})
        ),
        now()
    )
    .is_ok());
    assert!(within_window(&doc(json!({"validUntil": 5})), now()).is_err());
}

// ---------------------------------------------------------------- check_status

#[test]
fn active_and_revoked() {
    let issuer = Issuer::new(10);
    let list = issuer.list(&[5], json!({}));
    assert_eq!(status(&issuer.credential("4"), &list, json!({})), Ok(false));
    assert_eq!(status(&issuer.credential("5"), &list, json!({})), Ok(true));
    assert_eq!(
        status(&issuer.credential("131072"), &list, json!({})),
        Err("statusListIndex is past the end of the list".into())
    );
}

#[test]
fn list_must_be_trustworthy() {
    let issuer = Issuer::new(11);
    let cred = issuer.credential("5");
    let mut tampered = issuer.list(&[5], json!({}));
    tampered["credentialSubject"]["encodedList"] = json!(encode_status_list(&[], 0).unwrap());
    assert!(status(&cred, &tampered, json!({}))
        .unwrap_err()
        .starts_with("status list proof"));
    let foreign = Issuer::new(12).list(&[], json!({}));
    assert!(status(&cred, &foreign, json!({}))
        .unwrap_err()
        .contains("not signed by the issuer"));
    let elsewhere = issuer.list(&[], json!({"id": "https://status.example/lists/2"}));
    assert_eq!(
        status(&cred, &elsewhere, json!({})),
        Err("status list id is not its URL".into())
    );
    let expired = issuer.list(&[], json!({"validUntil": "2026-02-01T00:00:00Z"}));
    assert_eq!(
        status(&cred, &expired, json!({})),
        Err("status list has expired".into())
    );
    let early = issuer.list(&[], json!({"validFrom": "2026-12-01T00:00:00Z"}));
    assert_eq!(
        status(&cred, &early, json!({})),
        Err("status list is not yet valid".into())
    );
    let not_a_list = issuer.list(&[], json!({"type": ["VerifiableCredential"]}));
    assert_eq!(
        status(&cred, &not_a_list, json!({})),
        Err("not a status list credential".into())
    );
    let mut suspension = issuer.list(&[], json!({}));
    suspension["credentialSubject"]["statusPurpose"] = json!("suspension");
    let suspension = issuer.sign(
        {
            let mut s = suspension;
            s.as_object_mut().unwrap().remove("proof");
            s
        },
        Suite::EddsaJcs2022,
    );
    assert_eq!(
        status(&cred, &suspension, json!({})),
        Err("status list is for another purpose".into())
    );
    let unsigned = {
        let mut l = issuer.list(&[], json!({}));
        l.as_object_mut().unwrap().remove("proof");
        l
    };
    assert!(status(&cred, &unsigned, json!({})).is_err());
    assert_eq!(
        check_status(&json!({"credential": cred}), now()),
        Err("status list not supplied".into())
    );
    assert_eq!(
        check_status(&json!({"credential": cred, "statusLists": {URL: 1}}), now()),
        Err("status list is not an object".into())
    );
}

#[test]
fn purpose_arrays_only_on_bitstring_lists() {
    let issuer = Issuer::new(13);
    let cred = issuer.credential("1");
    let sign_with = |subject: Value, types: Value| {
        let mut l = issuer.list(&[], json!({"type": types}));
        l.as_object_mut().unwrap().remove("proof");
        for (k, v) in subject.as_object().unwrap() {
            l["credentialSubject"][k] = v.clone();
        }
        issuer.sign(l, Suite::EddsaJcs2022)
    };
    let bitstring = json!(["VerifiableCredential", "BitstringStatusListCredential"]);
    let legacy = json!(["VerifiableCredential", "StatusList2021Credential"]);
    assert_eq!(
        status(
            &cred,
            &sign_with(
                json!({"statusPurpose": ["suspension", "revocation"]}),
                bitstring.clone()
            ),
            json!({})
        ),
        Ok(false)
    );
    assert!(status(
        &cred,
        &sign_with(
            json!({"statusPurpose": ["revocation"], "type": "StatusList2021"}),
            legacy.clone()
        ),
        json!({})
    )
    .is_err());
    assert!(status(
        &cred,
        &sign_with(json!({"statusPurpose": []}), bitstring.clone()),
        json!({})
    )
    .is_err());
    assert!(status(
        &cred,
        &sign_with(json!({"statusPurpose": 1}), bitstring),
        json!({})
    )
    .is_err());
    assert_eq!(
        status(
            &cred,
            &sign_with(json!({"type": "StatusList2021"}), legacy),
            json!({})
        ),
        Ok(false)
    );
}

#[test]
fn entry_rules() {
    let issuer = Issuer::new(14);
    let list = issuer.list(&[], json!({}));
    let with = |k: &str, v: Value| {
        let mut c = issuer.credential("1");
        c["credentialStatus"][k] = v;
        c
    };
    assert_eq!(
        status(&with("statusSize", json!(1)), &list, json!({})),
        Ok(false)
    );
    assert!(status(&with("statusSize", json!(2)), &list, json!({})).is_err());
    assert!(status(&with("statusSize", json!(true)), &list, json!({})).is_err());
    assert!(status(
        &with("type", json!("RevocationList2021Status")),
        &list,
        json!({})
    )
    .is_err());
    assert!(status(
        &with("statusPurpose", json!(["revocation"])),
        &list,
        json!({})
    )
    .is_err());
    assert!(status(&with("statusListCredential", json!(5)), &list, json!({})).is_err());
    let mut no_issuer = issuer.credential("1");
    no_issuer.as_object_mut().unwrap().remove("issuer");
    assert!(status(&no_issuer, &list, json!({})).is_err());
    let mut two = issuer.credential("1");
    two["credentialStatus"] = json!([two["credentialStatus"]]);
    assert_eq!(
        status(&two, &list, json!({})),
        Err("credentialStatus is not one entry".into())
    );
    assert!(check_status(&json!({}), now()).is_err());
}

#[test]
fn configured_list_keepers() {
    let issuer = Issuer::new(15);
    let keeper_did = Issuer::new(16);
    let cred = issuer.credential("1");
    let kept = keeper_did.list(&[], json!({}));
    let bind = |b: Value| json!({"statusListIssuers": {keeper_did.did.clone(): b}});
    assert_eq!(status(&cred, &kept, bind(json!([URL]))), Ok(false));
    assert_eq!(
        status(&cred, &kept, bind(json!(["https://status.example"]))),
        Ok(false)
    );
    assert!(status(&cred, &kept, bind(json!(["https://status.examp"]))).is_err());
    assert!(status(&cred, &kept, bind(json!(["https://status.example/other"]))).is_err());
    assert!(status(&cred, &kept, json!({})).is_err());
    // The owner's own list loses its URL once another issuer keeps it.
    assert!(status(&cred, &issuer.list(&[], json!({})), bind(json!([URL]))).is_err());
    // Without an id, only an unbound owner list is read.
    let no_id = issuer.list(&[], json!({"id": null}));
    assert_eq!(status(&cred, &no_id, json!({})), Ok(false));
    assert!(status(&cred, &no_id, bind(json!(["https://other.example"]))).is_err());
}

#[test]
fn origin_shapes() {
    for good in ["https://a.example", "https://a.example:8443"] {
        assert!(https_origin(good), "{good}");
    }
    for bad in [
        "http://a.example",
        "https://A.example",
        "https://a.example/",
        "https://a.example:",
        "https://",
        "https://a.example:123456",
    ] {
        assert!(!https_origin(bad), "{bad}");
    }
}

#[test]
fn issuer_forms() {
    assert_eq!(issuer_id(Some(&json!("did:x"))), Some("did:x"));
    assert_eq!(issuer_id(Some(&json!({"id": "did:x"}))), Some("did:x"));
    assert_eq!(issuer_id(Some(&json!(1))), None);
    assert_eq!(issuer_id(None), None);
}

#[test]
fn did_web_issuer_list() {
    let key = Issuer::new(17);
    let x = URL_SAFE_NO_PAD.encode(key.key.verifying_key().to_bytes());
    let doc = web_doc(&x);
    let did = "did:web:issuer.example";
    let mut list = json!({"id": URL, "type": ["VerifiableCredential", "BitstringStatusListCredential"], "issuer": did,
        "credentialSubject": {"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": encode_status_list(&[1], 0).unwrap()}});
    let mut proof = json!({"type": DATA_INTEGRITY_PROOF, "cryptosuite": EDDSA_JCS_2022,
        "verificationMethod": "did:web:issuer.example#k1", "proofPurpose": "assertionMethod"});
    let input = signing_input(list.as_object().unwrap(), proof.as_object().unwrap()).unwrap();
    proof["proofValue"] = json!(encode_proof_value(
        Suite::EddsaJcs2022,
        &key.key.sign(&input).to_bytes()
    ));
    list["proof"] = proof;
    let cred = json!({"issuer": did, "credentialStatus": {"type": "BitstringStatusListEntry", "statusPurpose": "revocation",
        "statusListIndex": "1", "statusListCredential": URL}});
    assert_eq!(
        status(&cred, &list, json!({"didDocuments": {did: doc}})),
        Ok(true)
    );
    assert!(status(&cred, &list, json!({})).is_err());
}

#[test]
fn pinned_root_keeps_its_own_list() {
    let root = Issuer::new(18);
    let delegate = Issuer::new(19);
    let cred = delegate.credential("1");
    let pin = json!({"trustedRootIssuer": root.did.clone(), "trustedRootStatusList": URL});
    assert_eq!(
        status(&cred, &root.list(&[], json!({})), pin.clone()),
        Ok(false)
    );
    // The delegate's own list at the root's URL is not the root's.
    assert!(status(&cred, &delegate.list(&[], json!({})), pin.clone()).is_err());
    // With another root pinned, a list without an id is not read.
    assert!(status(&cred, &root.list(&[], json!({"id": null})), pin).is_err());
    let alias = json!({"trustedRootIssuer": delegate.did.clone()});
    assert_eq!(
        status(&cred, &delegate.list(&[], json!({"id": null})), alias),
        Ok(false)
    );
}

// Shared Ed25519 policy set (spec/verify/ed25519-policy, README rule 3).
const POLICY_VECTORS: &str = include_str!("../../../spec/verify/ed25519-policy/vectors.json");

fn policy_dids(kind: &str) -> Vec<(String, Value)> {
    let set = parse(POLICY_VECTORS).unwrap();
    set["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["kind"] == kind)
        .map(|v| (v["input"]["did"].as_str().unwrap().to_owned(), v.clone()))
        .collect()
}

/// y = p + 3: on the curve, not small-order, but not the canonical encoding.
fn non_canonical_key() -> [u8; 32] {
    let mut key = [0xff; 32];
    key[0] = 0xf0;
    key[31] = 0x7f;
    key
}

#[test]
fn did_key_policy_vectors() {
    let refused = policy_dids("did_key_refused");
    assert_eq!(refused.len(), 5);
    let decoded: Vec<&str> = refused
        .iter()
        .filter(|(did, _)| did_key_public_key(did).is_ok())
        .map(|(_, v)| v["id"].as_str().unwrap())
        .collect();
    assert!(
        decoded.is_empty(),
        "refused did:key values decoded: {decoded:?}"
    );
    let honest = policy_dids("did_key_decode");
    assert_eq!(honest.len(), 1);
    for (did, v) in honest {
        let key = did_key_public_key(&did).unwrap_or_else(|e| panic!("{}: {e}", v["id"]));
        assert_eq!(hex(&key), v["expected"]["pubkey_raw_hex"].as_str().unwrap());
    }
    let mut raw = ED25519_MULTICODEC.to_vec();
    raw.extend_from_slice(&non_canonical_key());
    let did = format!("did:key:z{}", bs58::encode(raw).into_string());
    assert!(
        did_key_public_key(&did).is_err(),
        "non-canonical y = p + 3 decoded"
    );
}

#[test]
fn did_document_keys_follow_the_policy() {
    let method = "did:web:issuer.example#k1";
    let mut bad: Vec<Vec<u8>> = policy_dids("did_key_refused")
        .iter()
        .map(|(did, _)| bs58::decode(&did[9..]).into_vec().unwrap()[2..].to_vec())
        .collect();
    bad.push(non_canonical_key().to_vec());
    for key in bad {
        let doc = web_doc(&URL_SAFE_NO_PAD.encode(&key));
        assert!(
            assertion_key("did:web:issuer.example", method, Some(&doc)).is_err(),
            "publicKeyJwk {} accepted",
            hex(&key)
        );
    }
    let honest = Issuer::new(6).key.verifying_key().to_bytes();
    let doc = web_doc(&URL_SAFE_NO_PAD.encode(honest));
    assert_eq!(
        assertion_key("did:web:issuer.example", method, Some(&doc)),
        Ok(honest)
    );
}

// W3C vc-di-ecdsa TestVectors/ecdsa-jcs-2019-p256 (testdata/w3c-ecdsa-jcs-2019-p256/SOURCE.txt).
const W3C_ECDSA_SIGNED: &str =
    include_str!("../testdata/w3c-ecdsa-jcs-2019-p256/signedJCSECDSAP256.json");
const W3C_ECDSA_COMBINED: &str =
    include_str!("../testdata/w3c-ecdsa-jcs-2019-p256/combinedHashJCSECDSAP256.txt");

fn ecdsa_vector() -> (Value, Vec<u8>, String) {
    let signed: Value = serde_json::from_str(W3C_ECDSA_SIGNED).unwrap();
    let vm = signed["proof"]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string();
    let did = vm.split('#').next().unwrap();
    (
        signed.clone(),
        assertion_key_any(did, &vm, None).unwrap(),
        did.to_string(),
    )
}

#[test]
fn w3c_ecdsa_jcs_2019_p256_vector_verifies() {
    let (signed, key, _) = ecdsa_vector();
    assert_eq!(key.len(), 33);
    assert_eq!(verify_proof(&signed, &key), Ok(()));
    let (doc, proof, _) = unsecure(&signed).unwrap();
    assert_eq!(
        hex(&signing_input(&doc, &proof).unwrap()),
        W3C_ECDSA_COMBINED.trim()
    );
    let mut tampered = signed.clone();
    tampered["credentialSubject"]["alumniOf"] = json!("Another School");
    assert!(verify_proof(&tampered, &key).is_err());
    // The suite and the key must agree: no EdDSA reading of an ECDSA proof, and back.
    let mut relabelled = signed.clone();
    relabelled["proof"]["cryptosuite"] = json!(EDDSA_JCS_2022);
    assert!(verify_proof(&relabelled, &key).is_err());
    assert!(verify_proof(&signed, &[7u8; 32]).is_err());
    // The 0.6 Ed25519-only API refuses a P-256 key rather than truncating it.
    let vm = signed["proof"]["verificationMethod"].as_str().unwrap();
    assert!(assertion_key(vm.split('#').next().unwrap(), vm, None).is_err());
}

#[test]
fn ecdsa_jcs_2019_round_trip_and_jwk_did_document() {
    use p256::ecdsa::signature::Signer as _;
    let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let point = sk.verifying_key().to_encoded_point(false);
    let compressed = sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    let did = "did:web:issuer.example";
    let method = format!("{did}#p256");
    let mut doc = json!({"@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
        "issuer": did, "credentialSubject": {"id": "did:example:s"}});
    let proof = json!({"type": DATA_INTEGRITY_PROOF, "cryptosuite": ECDSA_JCS_2019, "created": "2026-12-29T00:00:00Z",
        "verificationMethod": method, "proofPurpose": "assertionMethod"});
    let data = signing_input(doc.as_object().unwrap(), proof.as_object().unwrap()).unwrap();
    let sig: p256::ecdsa::Signature = sk.sign(&data);
    let mut p = proof.clone();
    p["proofValue"] = json!(encode_proof_value(Suite::EcdsaJcs2019, &sig.to_bytes()));
    doc["proof"] = p;
    let web = json!({"id": did, "verificationMethod": [{"id": method, "type": "JsonWebKey", "controller": did,
        "publicKeyJwk": {"kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()), "y": URL_SAFE_NO_PAD.encode(point.y().unwrap())}}],
        "assertionMethod": [method]});
    let key = assertion_key_any(did, &method, Some(&web)).unwrap();
    assert_eq!(key, compressed);
    assert_eq!(verify_proof(&doc, &key), Ok(()));
}

#[test]
fn cached_key_still_refuses_a_changed_document() {
    let issuer = Issuer::new(7);
    let cred = issuer.credential("5");
    let public = issuer.key.verifying_key().to_bytes();
    for _ in 0..3 {
        assert!(verify_proof(&cred, &public).is_ok());
        let mut changed = cred.clone();
        changed["credentialSubject"]["id"] = json!("did:example:other");
        assert!(verify_proof(&changed, &public).is_err());
    }
    let mut wrong = public;
    wrong[5] ^= 1;
    assert!(verify_proof(&cred, &wrong).is_err());
}
