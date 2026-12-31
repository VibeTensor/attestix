//! did:x509 resolution (method spec: https://github.com/microsoft/did-x509/blob/main/specification.md,
//! version 0, DRAFT).
//!
//! `did:x509:0:<sha256|sha384|sha512>:<base64url digest of a non-leaf CA cert>::<policy>(::<policy>)*`
//! with policies `subject`, `san` and `eku`. Unlike the spec's default, the chain
//! is not trusted on its own: it must validate (RFC 5280, via rustls-webpki) to
//! one of the verifier's own roots, at the time given. The leaf key (P-256 or
//! Ed25519) becomes a `JsonWebKey` verification method.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use der::asn1::ObjectIdentifier;
use der::oid::AssociatedOid;
use der::{Decode, Tag, Tagged};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde_json::{json, Value};
use sha2::Digest;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, SubjectAltName};
use x509_cert::Certificate;

use crate::{Algorithm, KeyError, PublicKey};

fn bad(m: impl Into<String>) -> KeyError {
    KeyError::Invalid(format!("did:x509: {}", m.into()))
}

/// EKU OIDs webpki can be asked for (it needs 'static OIDs). DER content bytes.
const EKUS: &[(&str, &[u8])] = &[
    ("1.3.6.1.5.5.7.3.1", &[43, 6, 1, 5, 5, 7, 3, 1]),
    ("1.3.6.1.5.5.7.3.2", &[43, 6, 1, 5, 5, 7, 3, 2]),
    ("1.3.6.1.5.5.7.3.3", &[43, 6, 1, 5, 5, 7, 3, 3]),
    ("1.3.6.1.5.5.7.3.4", &[43, 6, 1, 5, 5, 7, 3, 4]),
    ("1.3.6.1.5.5.7.3.8", &[43, 6, 1, 5, 5, 7, 3, 8]),
    ("1.3.6.1.5.5.7.3.36", &[43, 6, 1, 5, 5, 7, 3, 36]),
    (
        "1.3.6.1.4.1.311.10.3.12",
        &[43, 6, 1, 4, 1, 130, 55, 10, 3, 12],
    ),
    (
        "1.3.6.1.4.1.311.10.3.13",
        &[43, 6, 1, 4, 1, 130, 55, 10, 3, 13],
    ),
];

fn pct_decode(s: &str) -> Result<String, KeyError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s
                    .get(i + 1..i + 3)
                    .ok_or_else(|| bad("bad percent-encoding"))?;
                out.push(u8::from_str_radix(h, 16).map_err(|_| bad("bad percent-encoding"))?);
                i += 3;
            }
            c if c.is_ascii_alphanumeric() || b"-._".contains(&c) => {
                out.push(c);
                i += 1;
            }
            _ => return Err(bad("unencoded reserved character in a policy value")),
        }
    }
    String::from_utf8(out).map_err(|_| bad("policy value is not UTF-8"))
}

fn subject_oid(key: &str) -> Result<ObjectIdentifier, KeyError> {
    let dotted = match key {
        "CN" => "2.5.4.3",
        "L" => "2.5.4.7",
        "ST" => "2.5.4.8",
        "O" => "2.5.4.10",
        "OU" => "2.5.4.11",
        "C" => "2.5.4.6",
        "STREET" => "2.5.4.9",
        k if k.contains('.') => k,
        k => return Err(bad(format!("unknown subject key {k:?}"))),
    };
    ObjectIdentifier::new(dotted).map_err(|_| bad("bad subject OID"))
}

fn text(any: &der::Any) -> Option<String> {
    match any.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
            std::str::from_utf8(any.value()).ok().map(String::from)
        }
        _ => None,
    }
}

fn extension<T: AssociatedOid + for<'a> Decode<'a>>(
    c: &Certificate,
) -> Result<Option<T>, KeyError> {
    for e in c.tbs_certificate.extensions.iter().flatten() {
        if e.extn_id == T::OID {
            return T::from_der(e.extn_value.as_bytes())
                .map(Some)
                .map_err(|_| bad("malformed extension"));
        }
    }
    Ok(None)
}

fn leaf_key(c: &Certificate) -> Result<PublicKey, KeyError> {
    let spki = &c.tbs_certificate.subject_public_key_info;
    let raw = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| bad("bad public key"))?;
    let ec = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    let p256 = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    let ed = ObjectIdentifier::new_unwrap("1.3.101.112");
    if spki.algorithm.oid == ed {
        return PublicKey::new(Algorithm::EdDSA, raw);
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
    if spki.algorithm.oid == ec && curve == Some(p256) {
        return PublicKey::new(Algorithm::ES256, raw);
    }
    Err(KeyError::Unsupported(
        "did:x509: leaf key must be P-256 or Ed25519".into(),
    ))
}

/// The DID document for `did`, or an error saying which check failed.
/// `chain` is DER, leaf first; `roots` are the verifier's own trusted roots (DER).
pub fn resolve(
    did: &str,
    chain: &[Vec<u8>],
    roots: &[Vec<u8>],
    unix_time: u64,
) -> Result<Value, KeyError> {
    let mut parts = did.split("::");
    let head: Vec<&str> = parts.next().unwrap_or("").split(':').collect();
    let policies: Vec<&str> = parts.collect();
    let ["did", "x509", "0", hash, fp] = head.as_slice() else {
        return Err(bad("expected did:x509:0:<hash>:<fingerprint>::<policy>"));
    };
    if policies.is_empty() {
        return Err(bad("at least one policy is required"));
    }
    if chain.len() < 2 {
        return Err(bad(
            "the chain needs the leaf and at least one CA certificate",
        ));
    }
    if roots.is_empty() {
        return Err(bad("the verifier has no trust roots configured"));
    }
    let digest = |d: &[u8]| -> Result<Vec<u8>, KeyError> {
        Ok(match *hash {
            "sha256" => sha2::Sha256::digest(d).to_vec(),
            "sha384" => sha2::Sha384::digest(d).to_vec(),
            "sha512" => sha2::Sha512::digest(d).to_vec(),
            _ => return Err(bad("hash must be sha256, sha384 or sha512")),
        })
    };
    let leaf =
        Certificate::from_der(&chain[0]).map_err(|_| bad("leaf is not a DER certificate"))?;
    let eku: Vec<ObjectIdentifier> = extension::<ExtendedKeyUsage>(&leaf)?
        .map(|e| e.0)
        .unwrap_or_default();

    // Policies, all against the leaf.
    let mut wanted_eku = None;
    for p in &policies {
        let (name, value) = p
            .split_once(':')
            .ok_or_else(|| bad("policy needs name:value"))?;
        match name {
            "subject" => {
                let items: Vec<&str> = value.split(':').collect();
                if items.len() % 2 != 0 || items.is_empty() {
                    return Err(bad("subject policy needs key:value pairs"));
                }
                let mut seen = std::collections::HashSet::new();
                for kv in items.chunks(2) {
                    if !seen.insert(kv[0]) {
                        return Err(bad("repeated subject key"));
                    }
                    let oid = subject_oid(kv[0])?;
                    let want = pct_decode(kv[1])?;
                    let found = leaf
                        .tbs_certificate
                        .subject
                        .0
                        .iter()
                        .flat_map(|rdn| rdn.0.iter())
                        .any(|atv| {
                            atv.oid == oid && text(&atv.value).as_deref() == Some(want.as_str())
                        });
                    if !found {
                        return Err(bad(format!("subject {} does not match", kv[0])));
                    }
                }
            }
            "san" => {
                let (kind, v) = value
                    .split_once(':')
                    .ok_or_else(|| bad("san policy needs type:value"))?;
                let want = pct_decode(v)?;
                let names = extension::<SubjectAltName>(&leaf)?
                    .map(|s| s.0)
                    .unwrap_or_default();
                let found = names.iter().any(|n| match (kind, n) {
                    ("email", GeneralName::Rfc822Name(s))
                    | ("dns", GeneralName::DnsName(s))
                    | ("uri", GeneralName::UniformResourceIdentifier(s)) => s.as_str() == want,
                    _ => false,
                });
                if !["email", "dns", "uri"].contains(&kind) {
                    return Err(KeyError::Unsupported(format!(
                        "did:x509: san type {kind:?} is not supported"
                    )));
                }
                if !found {
                    return Err(bad("san does not match"));
                }
            }
            "eku" => {
                let oid =
                    ObjectIdentifier::new(value).map_err(|_| bad("eku must be a dotted OID"))?;
                if !eku.contains(&oid) {
                    return Err(bad("leaf does not carry the required EKU"));
                }
                wanted_eku = Some(value);
            }
            other => {
                return Err(KeyError::Unsupported(format!(
                    "did:x509: policy {other:?} is not supported"
                )))
            }
        }
    }

    // Chain validation to the verifier's roots, never to a root the chain brings.
    let ders: Vec<CertificateDer> = chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let root_ders: Vec<CertificateDer> = roots
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // Keep which root each anchor came from, to hash the anchor of the verified path.
    let (anchor_roots, anchors): (Vec<usize>, Vec<_>) = root_ders
        .iter()
        .enumerate()
        .filter_map(|(i, d)| webpki::anchor_from_trusted_cert(d).ok().map(|a| (i, a)))
        .unzip();
    if anchors.is_empty() {
        return Err(bad("no usable trust root"));
    }
    let ee = webpki::EndEntityCert::try_from(&ders[0]).map_err(|e| bad(format!("leaf: {e:?}")))?;
    let usage_oid = wanted_eku
        .or_else(|| {
            EKUS.iter()
                .map(|(d, _)| *d)
                .find(|d| eku.iter().any(|o| o.to_string() == *d))
        })
        .unwrap_or("1.3.6.1.5.5.7.3.3");
    let usage = EKUS
        .iter()
        .find(|(d, _)| *d == usage_oid)
        .map(|(_, b)| *b)
        .ok_or_else(|| {
            KeyError::Unsupported(format!(
                "did:x509: EKU {usage_oid} is not in the supported list"
            ))
        })?;
    let path = ee
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &ders[1..],
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(unix_time)),
            webpki::KeyUsage::required_if_present(usage),
            None,
            None,
        )
        .map_err(|e| bad(format!("chain does not validate to a trusted root: {e:?}")))?;
    // The pinned CA must be on the path webpki verified (an intermediate or its
    // trust anchor), not merely somewhere in the chain the presenter sent.
    let anchor_der = anchors
        .iter()
        .position(|a| std::ptr::eq(a, path.anchor()))
        .map(|i| roots[anchor_roots[i]].clone())
        .ok_or_else(|| bad("verified path has no known trust anchor"))?;
    let mut on_path: Vec<Vec<u8>> = path
        .intermediate_certificates()
        .map(|c| c.der().to_vec())
        .collect();
    on_path.push(anchor_der);
    let mut pinned = false;
    for ca in &on_path {
        if URL_SAFE_NO_PAD.encode(digest(ca)?) == *fp {
            pinned = true;
        }
    }
    if !pinned {
        return Err(bad(
            "no CA certificate on the verified path matches the DID fingerprint",
        ));
    }

    let pk = leaf_key(&leaf)?;
    let jwk = match pk.algorithm {
        Algorithm::EdDSA => {
            json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(&pk.bytes)})
        }
        _ => {
            let (x, y) = pk.xy();
            json!({"kty": "EC", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y)})
        }
    };
    let vm = format!("{did}#0");
    let mut doc = json!({
        "@context": "https://www.w3.org/ns/cid/v1",
        "id": did,
        "verificationMethod": [{"id": vm, "type": "JsonWebKey", "controller": did, "publicKeyJwk": jwk}],
    });
    let ku = extension::<KeyUsage>(&leaf)?;
    let (sign, agree) = match &ku {
        None => (true, true),
        Some(k) => (k.digital_signature(), k.key_agreement()),
    };
    if !sign && !agree {
        return Err(bad(
            "leaf key usage allows neither digitalSignature nor keyAgreement",
        ));
    }
    if sign {
        doc["authentication"] = json!([vm]);
        doc["assertionMethod"] = json!([vm]);
    }
    if agree {
        doc["keyAgreement"] = json!([vm]);
    }
    Ok(doc)
}
