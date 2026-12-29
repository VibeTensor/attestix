//! Adapters against real backends: a Vault dev server and SoftHSM. Each test
//! prints SKIP and returns when its environment variables are missing.

use attestix_keys::pkcs11::{generate, mechanisms, Pkcs11Key};
use attestix_keys::vault::VaultTransit;
use attestix_keys::{verify, Algorithm, KeyError, KeyProvider};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn vault_setup(addr: &str, token: &str) {
    let post = |path: &str, body: serde_json::Value| {
        let _ = ureq::post(&format!("{addr}/v1/{path}"))
            .set("X-Vault-Token", token)
            .send_json(body);
    };
    post("sys/mounts/transit", serde_json::json!({"type": "transit"}));
    post(
        "transit/keys/atx-ed",
        serde_json::json!({"type": "ed25519"}),
    );
    post(
        "transit/keys/atx-p256",
        serde_json::json!({"type": "ecdsa-p256"}),
    );
    post(
        "transit/keys/atx-wrap",
        serde_json::json!({"type": "aes256-gcm96"}),
    );
}

#[test]
fn vault_transit_conformance() {
    let (Some(addr), Some(token)) = (
        env("ATTESTIX_TEST_VAULT_ADDR"),
        env("ATTESTIX_TEST_VAULT_TOKEN"),
    ) else {
        eprintln!("SKIP vault_transit_conformance: ATTESTIX_TEST_VAULT_ADDR / _TOKEN not set");
        return;
    };
    vault_setup(&addr, &token);
    for (key, alg) in [("atx-ed", Algorithm::EdDSA), ("atx-p256", Algorithm::ES256)] {
        let v = VaultTransit::open(&addr, &token, key, None, Some("atx-wrap"), true).unwrap();
        let info = v.describe();
        assert_eq!(info.algorithm, alg);
        assert_eq!(info.provider, "vault-transit");
        assert!(!info.exportable);
        let pk = v.public_key();
        for _ in 0..4 {
            let sig = v.sign(b"attestix").unwrap();
            assert_eq!(sig.len(), 64);
            assert!(verify(&pk, b"attestix", &sig));
        }
        let blob = v.wrap(b"data key bytes").unwrap();
        assert!(String::from_utf8(blob.clone())
            .unwrap()
            .starts_with("vault:v"));
        assert_eq!(v.unwrap(&blob).unwrap(), b"data key bytes");
        assert!(
            !format!("{v:?}").contains(&token),
            "token must not appear in Debug"
        );

        // Rotation inside Vault does not change a provider pinned to its version.
        let _ = ureq::post(&format!("{addr}/v1/transit/keys/{key}/rotate"))
            .set("X-Vault-Token", &token)
            .call();
        let sig = v.sign(b"after rotate").unwrap();
        assert!(verify(&pk, b"after rotate", &sig));
        let latest = VaultTransit::open(&addr, &token, key, None, None, true).unwrap();
        assert_ne!(latest.public_key(), pk, "a fresh open pins the new version");
    }
    match VaultTransit::open(&addr, "wrong-token", "atx-ed", None, None, true) {
        Err(KeyError::Auth(m)) => assert!(!m.contains("wrong-token")),
        other => panic!("expected auth error, got {:?}", other.err()),
    }
    // Provider down: signing fails, no fallback.
    match VaultTransit::open("http://127.0.0.1:9", &token, "atx-ed", None, None, false) {
        Err(KeyError::Unavailable(_)) => {}
        other => panic!("expected unavailable, got {:?}", other.err()),
    }
}

#[test]
fn pkcs11_softhsm_conformance() {
    let (Some(module), Some(token), Some(pin)) = (
        env("ATTESTIX_TEST_PKCS11_MODULE"),
        env("ATTESTIX_TEST_PKCS11_TOKEN"),
        env("ATTESTIX_TEST_PKCS11_PIN"),
    ) else {
        eprintln!(
            "SKIP pkcs11_softhsm_conformance: ATTESTIX_TEST_PKCS11_MODULE / _TOKEN / _PIN not set"
        );
        return;
    };
    let module = std::path::Path::new(&module);
    let mechs = mechanisms(module, &token).unwrap();
    eprintln!("PKCS#11 token {token:?} offers: {mechs:?}");
    for (label, alg) in [
        ("rust-ed", Algorithm::EdDSA),
        ("rust-p256", Algorithm::ES256),
    ] {
        generate(module, &token, &pin, label, alg).unwrap();
        let k = Pkcs11Key::open(module, &token, &pin, label).unwrap();
        let info = k.describe();
        assert_eq!(info.algorithm, alg);
        assert!(!info.exportable, "generated keys are not extractable");
        let sig = k.sign(b"attestix").unwrap();
        assert!(verify(&k.public_key(), b"attestix", &sig));
        assert!(!verify(&k.public_key(), b"attestiX", &sig));
        assert!(matches!(k.wrap(b"x"), Err(KeyError::Unsupported(_))));
    }
    assert!(matches!(
        Pkcs11Key::open(module, &token, "0000-wrong", "rust-ed"),
        Err(KeyError::Auth(_))
    ));
    assert!(matches!(
        Pkcs11Key::open(module, &token, &pin, "no-such-key"),
        Err(KeyError::Unavailable(_))
    ));
}
