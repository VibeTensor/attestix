//! Attestix key providers (design V1.1 section 7.1).
//!
//! One contract, [`KeyProvider`], over every place a signing key can live. A
//! provider describes itself, discloses its public key (which carries its
//! algorithm), signs, and optionally wraps data keys. No method returns private
//! key bytes, and no type here implements `Debug` over key material.
//!
//! Algorithms use JOSE names (docs/keys.md, "Algorithm identifiers"): `EdDSA`
//! (Ed25519, default), `ES256` (ECDSA P-256, SHA-256), `ES256K` (secp256k1,
//! anchoring only), `ML-DSA-65` (FIPS 204; local software keys only). ECDSA
//! signatures are raw r || s, 64 bytes, low-S.
//! There is no fallback: a provider that cannot sign returns an error.

pub mod local;
pub mod pkcs11;
pub mod vault;
pub mod x509;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

pub const EDDSA: &str = "EdDSA";
pub const ES256: &str = "ES256";
pub const ES256K: &str = "ES256K";
pub const MLDSA65: &str = "ML-DSA-65";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    EdDSA,
    ES256,
    ES256K,
    MlDsa65,
}

impl Algorithm {
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::EdDSA => EDDSA,
            Algorithm::ES256 => ES256,
            Algorithm::ES256K => ES256K,
            Algorithm::MlDsa65 => MLDSA65,
        }
    }
    pub fn parse(name: &str) -> Result<Algorithm, KeyError> {
        match name {
            EDDSA => Ok(Algorithm::EdDSA),
            ES256 => Ok(Algorithm::ES256),
            ES256K => Ok(Algorithm::ES256K),
            MLDSA65 => Ok(Algorithm::MlDsa65),
            other => Err(KeyError::Unsupported(format!(
                "unknown algorithm {other:?}; expected EdDSA, ES256, ES256K or ML-DSA-65"
            ))),
        }
    }
}

impl std::fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A public key: raw 32 bytes for EdDSA, SEC1 compressed (33 bytes) for ECDSA,
/// the 1952-byte FIPS 204 encoding for ML-DSA-65.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    pub algorithm: Algorithm,
    pub bytes: Vec<u8>,
}

impl PublicKey {
    /// Checks the bytes and stores ECDSA points compressed.
    pub fn new(algorithm: Algorithm, bytes: &[u8]) -> Result<PublicKey, KeyError> {
        let bad = |what: &str| KeyError::Invalid(format!("not a valid {what} public key"));
        let bytes = match algorithm {
            Algorithm::EdDSA => {
                let b: [u8; 32] = bytes.try_into().map_err(|_| bad("Ed25519"))?;
                ed25519_dalek::VerifyingKey::from_bytes(&b).map_err(|_| bad("Ed25519"))?;
                b.to_vec()
            }
            Algorithm::ES256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map_err(|_| bad("P-256"))?
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
            Algorithm::ES256K => k256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map_err(|_| bad("secp256k1"))?
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
            Algorithm::MlDsa65 => {
                ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(bytes)
                    .map_err(|_| bad("ML-DSA-65"))?;
                bytes.to_vec()
            }
        };
        Ok(PublicKey { algorithm, bytes })
    }

    /// `did:key` (multicodec ed25519-pub 0xed, p256-pub 0x1200, secp256k1-pub 0xe7,
    /// mldsa-65-pub 0x1211, the last one draft in the multicodec table).
    pub fn did_key(&self) -> String {
        let mut b = match self.algorithm {
            Algorithm::EdDSA => vec![0xed, 0x01],
            Algorithm::ES256 => vec![0x80, 0x24],
            Algorithm::ES256K => vec![0xe7, 0x01],
            Algorithm::MlDsa65 => vec![0x91, 0x24],
        };
        b.extend_from_slice(&self.bytes);
        format!("did:key:z{}", bs58::encode(b).into_string())
    }

    pub fn from_did_key(did: &str) -> Result<PublicKey, KeyError> {
        let body = did
            .strip_prefix("did:key:z")
            .ok_or_else(|| KeyError::Invalid("not a did:key".into()))?;
        let b = bs58::decode(body)
            .into_vec()
            .map_err(|_| KeyError::Invalid("did:key is not base58btc".into()))?;
        let (alg, rest) = match b.as_slice() {
            [0xed, 0x01, rest @ ..] => (Algorithm::EdDSA, rest),
            [0x80, 0x24, rest @ ..] => (Algorithm::ES256, rest),
            [0xe7, 0x01, rest @ ..] => (Algorithm::ES256K, rest),
            [0x91, 0x24, rest @ ..] => (Algorithm::MlDsa65, rest),
            _ => {
                return Err(KeyError::Unsupported(
                    "did:key with an unknown multicodec".into(),
                ))
            }
        };
        PublicKey::new(alg, rest)
    }

    /// RFC 7638 JWK thumbprint (SHA-256, base64url): the key id on every provider.
    pub fn thumbprint(&self) -> String {
        let jwk = match self.algorithm {
            // draft-ietf-cose-dilithium: AKP key, thumbprint members alg, kty, pub.
            Algorithm::MlDsa65 => format!(
                r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(&self.bytes)
            ),
            Algorithm::EdDSA => format!(
                r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(&self.bytes)
            ),
            Algorithm::ES256 | Algorithm::ES256K => {
                let (x, y) = self.xy();
                let crv = if self.algorithm == Algorithm::ES256 {
                    "P-256"
                } else {
                    "secp256k1"
                };
                format!(
                    r#"{{"crv":"{crv}","kty":"EC","x":"{}","y":"{}"}}"#,
                    URL_SAFE_NO_PAD.encode(x),
                    URL_SAFE_NO_PAD.encode(y)
                )
            }
        };
        URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes()))
    }

    /// Affine x and y of an ECDSA key (empty for EdDSA).
    pub fn xy(&self) -> (Vec<u8>, Vec<u8>) {
        let point = match self.algorithm {
            Algorithm::EdDSA | Algorithm::MlDsa65 => return (vec![], vec![]),
            Algorithm::ES256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(&self.bytes)
                .unwrap()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            Algorithm::ES256K => k256::ecdsa::VerifyingKey::from_sec1_bytes(&self.bytes)
                .unwrap()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        (point[1..33].to_vec(), point[33..65].to_vec())
    }
}

/// What a provider says about its key. `hardware` is true only when the key is
/// generated and used inside a device that reports itself as hardware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: String,
    pub algorithm: Algorithm,
    pub exportable: bool,
    pub hardware: bool,
    pub provider: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The backend cannot be reached or refused the call. Signing fails; nothing falls back.
    Unavailable(String),
    /// Wrong password, PIN or token.
    Auth(String),
    Unsupported(String),
    Invalid(String),
}

impl KeyError {
    pub fn kind(&self) -> &'static str {
        match self {
            KeyError::Unavailable(_) => "unavailable",
            KeyError::Auth(_) => "auth",
            KeyError::Unsupported(_) => "unsupported",
            KeyError::Invalid(_) => "invalid",
        }
    }
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (KeyError::Unavailable(m)
        | KeyError::Auth(m)
        | KeyError::Unsupported(m)
        | KeyError::Invalid(m)) = self;
        write!(f, "{}: {m}", self.kind())
    }
}

pub trait KeyProvider: Send + Sync {
    fn describe(&self) -> KeyInfo;
    fn public_key(&self) -> PublicKey;
    /// EdDSA: 64-byte signature over `msg`. ES256/ES256K: SHA-256 of `msg`, raw r || s, low-S.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError>;
    fn wrap(&self, _dek: &[u8]) -> Result<Vec<u8>, KeyError> {
        Err(KeyError::Unsupported(format!(
            "{} cannot wrap keys",
            self.describe().provider
        )))
    }
    fn unwrap(&self, _blob: &[u8]) -> Result<Vec<u8>, KeyError> {
        Err(KeyError::Unsupported(format!(
            "{} cannot unwrap keys",
            self.describe().provider
        )))
    }
}

/// Raw ECDSA r || s with s folded to the low half (one encoding per signature).
pub fn low_s(alg: Algorithm, rs: &[u8]) -> Result<Vec<u8>, KeyError> {
    let bad = || KeyError::Invalid("ECDSA signature must be 64 bytes r || s".into());
    match alg {
        Algorithm::ES256 => {
            let s = p256::ecdsa::Signature::from_slice(rs).map_err(|_| bad())?;
            Ok(s.normalize_s().unwrap_or(s).to_bytes().to_vec())
        }
        Algorithm::ES256K => {
            let s = k256::ecdsa::Signature::from_slice(rs).map_err(|_| bad())?;
            Ok(s.normalize_s().unwrap_or(s).to_bytes().to_vec())
        }
        Algorithm::EdDSA | Algorithm::MlDsa65 => Ok(rs.to_vec()),
    }
}

/// Independent of any provider: does `sig` verify for `pk` over `msg`?
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &[u8]) -> bool {
    match pk.algorithm {
        Algorithm::EdDSA | Algorithm::ES256 | Algorithm::MlDsa65 => {
            attestix_core::sig::verify(pk.algorithm.name(), &pk.bytes, msg, sig)
        }
        Algorithm::ES256K => {
            use k256::ecdsa::signature::Verifier;
            let (Ok(vk), Ok(s)) = (
                k256::ecdsa::VerifyingKey::from_sec1_bytes(&pk.bytes),
                k256::ecdsa::Signature::from_slice(sig),
            ) else {
                return false;
            };
            s.normalize_s().is_none() && vk.verify(msg, &s).is_ok()
        }
    }
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("operating system random source");
    b
}

#[cfg(feature = "python")]
pub mod python;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_key_round_trip_and_known_vector() {
        // did:key spec test vector (Ed25519).
        let did = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";
        let pk = PublicKey::from_did_key(did).unwrap();
        assert_eq!(pk.algorithm, Algorithm::EdDSA);
        assert_eq!(pk.did_key(), did);
        // did:key spec test vector (P-256).
        let did = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";
        let pk = PublicKey::from_did_key(did).unwrap();
        assert_eq!(pk.algorithm, Algorithm::ES256);
        assert_eq!(pk.did_key(), did);
        assert!(PublicKey::from_did_key("did:key:z2J9gaYxrKVpdoG9A4gRnmpnRCcxU6agDtFVVBVdn1JedouoZN7SzcyREXXzWgt3gGiwpoHq7K68X4m32D8HgzG8wv3sY5j7").is_err());
    }

    #[test]
    fn thumbprint_matches_rfc8037_vector() {
        // RFC 8037 appendix A.3.
        let x = URL_SAFE_NO_PAD
            .decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
            .unwrap();
        let pk = PublicKey::new(Algorithm::EdDSA, &x).unwrap();
        assert_eq!(
            pk.thumbprint(),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    #[test]
    fn low_s_and_verify_es256k() {
        use k256::ecdsa::signature::Signer;
        let sk = k256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pk = PublicKey::new(
            Algorithm::ES256K,
            &sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .unwrap();
        let s: k256::ecdsa::Signature = sk.sign(b"m");
        let sig = low_s(Algorithm::ES256K, &s.to_bytes()).unwrap();
        assert!(verify(&pk, b"m", &sig));
        assert!(!verify(&pk, b"n", &sig));
        assert_eq!(pk.bytes.len(), 33);
    }

    #[test]
    fn mldsa65_did_key_matches_the_v1_1_vector() {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../../../spec/verify/v1.1/vectors.json")).unwrap();
        let raw: Vec<u8> = (0..1952)
            .map(|i| {
                u8::from_str_radix(
                    &doc["mldsa65_pubkey_raw_hex"].as_str().unwrap()[2 * i..2 * i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        let pk = PublicKey::new(Algorithm::MlDsa65, &raw).unwrap();
        assert_eq!(pk.did_key(), doc["mldsa65_did"].as_str().unwrap());
        assert_eq!(PublicKey::from_did_key(&pk.did_key()).unwrap(), pk);
        assert!(PublicKey::new(Algorithm::MlDsa65, &raw[..100]).is_err());
    }

    #[test]
    fn unknown_algorithm_is_refused() {
        assert!(matches!(
            Algorithm::parse("RS256"),
            Err(KeyError::Unsupported(_))
        ));
        assert_eq!(Algorithm::parse("ES256").unwrap(), Algorithm::ES256);
    }
}
