//! Signature algorithms by their JOSE names (docs/keys.md, "Algorithm identifiers").
//!
//! `EdDSA` is Ed25519 (strict RFC 8032), the default. `ES256` is ECDSA P-256 with
//! SHA-256: the signature is raw r || s (64 bytes), low-S only. A public key is
//! raw bytes: 32 for Ed25519, SEC1 (33 compressed or 65 uncompressed) for P-256,
//! so the key itself names the algorithm and a verifier cannot be talked into a
//! different one.
//!
//! `ML-DSA-65` is FIPS 204 ML-DSA-65, pure, empty context (the RFC 9964 JOSE
//! name): 1952-byte public key, 3309-byte signature. The hybrids
//! `attestix-hybrid-EdDSA+ML-DSA-65-v1` and `attestix-hybrid-ES256+ML-DSA-65-v1`
//! use the classical key followed by the ML-DSA key, and the classical signature
//! (64 bytes) followed by the ML-DSA signature over the same message; both must
//! verify. They are not the IETF composite construction (RFC 10073), hence the
//! Attestix-only names. `EdDSA+ML-DSA-65` and `ES256+ML-DSA-65` are read as aliases.

pub const EDDSA: &str = "EdDSA";
pub const ES256: &str = "ES256";
pub const MLDSA65: &str = "ML-DSA-65";
pub const EDDSA_MLDSA65: &str = "attestix-hybrid-EdDSA+ML-DSA-65-v1";
pub const ES256_MLDSA65: &str = "attestix-hybrid-ES256+ML-DSA-65-v1";

/// The current name for an algorithm identifier (old hybrid names included).
pub fn canonical_alg(alg: &str) -> &str {
    match alg {
        "EdDSA+ML-DSA-65" => EDDSA_MLDSA65,
        "ES256+ML-DSA-65" => ES256_MLDSA65,
        other => other,
    }
}
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

/// The algorithm a raw public key belongs to, or None for anything else.
pub fn alg_of_key(public_key: &[u8]) -> Option<&'static str> {
    match (public_key.len(), public_key.first()) {
        (32, _) => Some(EDDSA),
        (33, Some(2 | 3)) | (65, Some(4)) => Some(ES256),
        (MLDSA65_PK_LEN, _) => Some(MLDSA65),
        (n, _) if n == 32 + MLDSA65_PK_LEN => Some(EDDSA_MLDSA65),
        (n, Some(2 | 3)) if n == 33 + MLDSA65_PK_LEN => Some(ES256_MLDSA65),
        _ => None,
    }
}

/// FIPS 204 ML-DSA-65 verify, pure, empty context.
pub fn mldsa65_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(public_key),
        Signature::<MlDsa65>::try_from(signature),
    ) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(message, &[], &sig)
}

/// ECDSA P-256 / SHA-256 over `message`; refuses high-S and malformed input.
pub fn es256_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(public_key),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    // A high-S twin of a valid signature is a second encoding: refuse it.
    if sig.normalize_s().is_some() {
        return false;
    }
    vk.verify(message, &sig).is_ok()
}

/// Verify under `alg`; the key must belong to `alg` (no algorithm switching).
pub fn verify(alg: &str, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let alg = canonical_alg(alg);
    if alg_of_key(public_key) != Some(alg) {
        return false;
    }
    match alg {
        EDDSA => crate::canonical::ed25519_verify(public_key, message, signature),
        ES256 => es256_verify(public_key, message, signature),
        MLDSA65 => mldsa65_verify(public_key, message, signature),
        EDDSA_MLDSA65 | ES256_MLDSA65 => {
            // Both halves, same message; never one alone (no stripping).
            let k = public_key.len() - MLDSA65_PK_LEN;
            signature.len() == 64 + MLDSA65_SIG_LEN
                && verify(
                    if alg == EDDSA_MLDSA65 { EDDSA } else { ES256 },
                    &public_key[..k],
                    message,
                    &signature[..64],
                )
                && mldsa65_verify(&public_key[k..], message, &signature[64..])
        }
        _ => false,
    }
}

/// Verify under whatever algorithm the key belongs to.
pub fn verify_any(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    alg_of_key(public_key).is_some_and(|alg| verify(alg, public_key, message, signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;

    fn p256_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng)
    }

    #[test]
    fn es256_round_trip_both_point_encodings() {
        let sk = p256_key();
        let sig: p256::ecdsa::Signature = sk.sign(b"hello");
        let sig = sig.normalize_s().unwrap_or(sig).to_bytes();
        for compress in [true, false] {
            let pk = sk.verifying_key().to_encoded_point(compress);
            assert_eq!(alg_of_key(pk.as_bytes()), Some(ES256));
            assert!(verify(ES256, pk.as_bytes(), b"hello", &sig));
            assert!(verify_any(pk.as_bytes(), b"hello", &sig));
            assert!(!verify(ES256, pk.as_bytes(), b"hellO", &sig));
            // The key decides: an ES256 key is never checked as EdDSA.
            assert!(!verify(EDDSA, pk.as_bytes(), b"hello", &sig));
        }
    }

    #[test]
    fn es256_refuses_high_s() {
        let sk = p256_key();
        let pk = sk.verifying_key().to_encoded_point(true);
        let sig: p256::ecdsa::Signature = sk.sign(b"m");
        let low = sig.normalize_s().unwrap_or(sig);
        let (r, s) = low.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r, -*s).unwrap();
        assert!(verify(ES256, pk.as_bytes(), b"m", &low.to_bytes()));
        assert!(!verify(ES256, pk.as_bytes(), b"m", &high.to_bytes()));
    }

    #[test]
    fn eddsa_dispatch_and_garbage() {
        use ed25519_dalek::{Signer as _, SigningKey};
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let sig = sk.sign(b"x").to_bytes();
        assert!(verify(EDDSA, &pk, b"x", &sig));
        assert!(!verify(ES256, &pk, b"x", &sig));
        assert_eq!(alg_of_key(&[4u8; 33]), None);
        assert!(!verify_any(&[], b"x", &sig));
        assert!(!verify("none", &pk, b"x", &sig));
    }
}
