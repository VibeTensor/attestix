//! did:x509 with generated test chains only: "CCA India TEST Root" ->
//! "Licensed CA TEST" -> operator. No real certificate is used.

use attestix_keys::x509::resolve;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use sha2::{Digest, Sha256};

struct Chain {
    root: Vec<u8>,
    ca: Vec<u8>,
    leaf: Vec<u8>,
}

fn ca_params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.distinguished_name.push(DnType::CountryName, "IN");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p
}

fn chain(leaf_alg: &'static rcgen::SignatureAlgorithm, leaf_is_ca: bool) -> Chain {
    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let root = ca_params("CCA India TEST Root")
        .self_signed(&root_key)
        .unwrap();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca = ca_params("Licensed CA TEST")
        .signed_by(&ca_key, &root, &root_key)
        .unwrap();
    let leaf_key = KeyPair::generate_for(leaf_alg).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name
        .push(DnType::CommonName, "Attestix operator TEST");
    p.distinguished_name
        .push(DnType::OrganizationName, "Example Operator Pvt Ltd");
    p.distinguished_name.push(DnType::CountryName, "IN");
    p.subject_alt_names = vec![SanType::Rfc822Name("ops@example.in".try_into().unwrap())];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.not_before = rcgen::date_time_ymd(2026, 1, 1);
    p.not_after = rcgen::date_time_ymd(2028, 1, 1);
    if leaf_is_ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    let leaf = p.signed_by(&leaf_key, &ca, &ca_key).unwrap();
    Chain {
        root: root.der().to_vec(),
        ca: ca.der().to_vec(),
        leaf: leaf.der().to_vec(),
    }
}

fn fp(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

const T2027: u64 = 1_798_761_600; // 2027-01-01

#[test]
fn p256_and_ed25519_leaves_resolve_with_policies() {
    for (alg, crv) in [
        (&rcgen::PKCS_ECDSA_P256_SHA256, "P-256"),
        (&rcgen::PKCS_ED25519, "Ed25519"),
    ] {
        let c = chain(alg, false);
        let did = format!(
            "did:x509:0:sha256:{}::subject:C:IN:O:Example%20Operator%20Pvt%20Ltd::san:email:ops%40example.in::eku:1.3.6.1.5.5.7.3.3",
            fp(&c.ca)
        );
        let doc = resolve(
            &did,
            &[c.leaf.clone(), c.ca.clone(), c.root.clone()],
            &[c.root.clone()],
            T2027,
        )
        .unwrap();
        assert_eq!(doc["id"], did.as_str());
        assert_eq!(doc["verificationMethod"][0]["publicKeyJwk"]["crv"], crv);
        assert_eq!(doc["assertionMethod"][0], format!("{did}#0"));
        assert!(doc.get("keyAgreement").is_none());
        // Pinned to the root works too; chain without the root also validates.
        let did_root = format!("did:x509:0:sha256:{}::eku:1.3.6.1.5.5.7.3.3", fp(&c.root));
        assert!(resolve(
            &did_root,
            &[c.leaf.clone(), c.ca.clone(), c.root.clone()],
            &[c.root.clone()],
            T2027
        )
        .is_ok());
        assert!(resolve(
            &format!("did:x509:0:sha256:{}::eku:1.3.6.1.5.5.7.3.3", fp(&c.ca)),
            &[c.leaf.clone(), c.ca.clone()],
            &[c.root.clone()],
            T2027
        )
        .is_ok());
    }
}

#[test]
fn refusals() {
    let c = chain(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    let full = vec![c.leaf.clone(), c.ca.clone(), c.root.clone()];
    let roots = vec![c.root.clone()];
    let ok = |did: &str, chain: &[Vec<u8>], roots: &[Vec<u8>], t: u64| {
        resolve(did, chain, roots, t).is_ok()
    };
    let base = format!("did:x509:0:sha256:{}", fp(&c.ca));
    assert!(ok(
        &format!("{base}::subject:O:Example%20Operator%20Pvt%20Ltd"),
        &full,
        &roots,
        T2027
    ));
    assert!(
        !ok(
            &format!("{base}::subject:O:Other%20Org"),
            &full,
            &roots,
            T2027
        ),
        "wrong subject"
    );
    assert!(
        !ok(
            &format!("{base}::san:email:evil%40example.in"),
            &full,
            &roots,
            T2027
        ),
        "wrong san"
    );
    assert!(
        !ok(
            &format!("{base}::eku:1.3.6.1.5.5.7.3.1"),
            &full,
            &roots,
            T2027
        ),
        "missing eku"
    );
    assert!(
        !ok(
            &format!("{base}::subject:O:Example Operator"),
            &full,
            &roots,
            T2027
        ),
        "unencoded space"
    );
    assert!(
        !ok(
            &format!("did:x509:0:sha256:{}::eku:1.3.6.1.5.5.7.3.3", fp(&c.leaf)),
            &full,
            &roots,
            T2027
        ),
        "leaf pin"
    );
    // The chain's own root is not trusted unless the verifier holds it.
    let other = chain(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    assert!(
        !ok(
            &format!("{base}::eku:1.3.6.1.5.5.7.3.3"),
            &full,
            &[other.root.clone()],
            T2027
        ),
        "untrusted root"
    );
    assert!(
        !ok(&format!("{base}::eku:1.3.6.1.5.5.7.3.3"), &full, &[], T2027),
        "no roots"
    );
    // Outside the leaf's validity window.
    assert!(
        !ok(
            &format!("{base}::eku:1.3.6.1.5.5.7.3.3"),
            &full,
            &roots,
            1_893_456_000
        ),
        "expired"
    );
    assert!(
        !ok(
            &format!("{base}::eku:1.3.6.1.5.5.7.3.3"),
            &[c.leaf.clone()],
            &roots,
            T2027
        ),
        "leaf only"
    );
    assert!(!ok(&format!("{base}"), &full, &roots, T2027), "no policy");
    assert!(
        !ok(
            &format!("did:x509:1:sha256:{}::eku:1.3.6.1.5.5.7.3.3", fp(&c.ca)),
            &full,
            &roots,
            T2027
        ),
        "version"
    );
    // A swapped-in leaf from another chain under the same DID.
    assert!(!ok(
        &format!("{base}::eku:1.3.6.1.5.5.7.3.3"),
        &[other.leaf.clone(), c.ca.clone(), c.root.clone()],
        &roots,
        T2027
    ));
}

#[test]
fn pinned_ca_must_be_in_the_verified_path() {
    // Review finding 1: a leaf from another trusted CA, with the same subject and
    // SAN, plus the victim's pinned CA appended but unused by the path.
    let victim = chain(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    let other = chain(&rcgen::PKCS_ECDSA_P256_SHA256, false);
    let roots = vec![victim.root.clone(), other.root.clone()];
    let did = format!(
        "did:x509:0:sha256:{}::subject:O:Example%20Operator%20Pvt%20Ltd::eku:1.3.6.1.5.5.7.3.3",
        fp(&victim.ca)
    );
    let attack = vec![other.leaf.clone(), other.ca.clone(), victim.ca.clone()];
    assert!(
        resolve(&did, &attack, &roots, T2027).is_err(),
        "unused pinned CA must not count"
    );
    assert!(resolve(
        &did,
        &[victim.leaf.clone(), victim.ca.clone()],
        &roots,
        T2027
    )
    .is_ok());
    // Pinning the trust anchor itself still works.
    let did_root = format!(
        "did:x509:0:sha256:{}::eku:1.3.6.1.5.5.7.3.3",
        fp(&victim.root)
    );
    assert!(resolve(
        &did_root,
        &[victim.leaf.clone(), victim.ca.clone()],
        &roots,
        T2027
    )
    .is_ok());
    assert!(resolve(
        &did_root,
        &[other.leaf.clone(), other.ca.clone(), victim.root.clone()],
        &roots,
        T2027
    )
    .is_err());
}
