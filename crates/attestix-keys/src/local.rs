//! Local key files.
//!
//! v2 (written by this crate): `"format": "attestix-key/v2"`, the private key
//! sealed with XChaCha20-Poly1305 under an Argon2id key from the password and a
//! random 16-byte salt; the algorithm, DID and public key are bound as AEAD
//! associated data. Read only: the 0.6 formats, `private_key_b64` (plaintext
//! base64 seed) and `private_key_encrypted` (Fernet under PBKDF2-HMAC-SHA256
//! with the fixed salt `attestix-signing-key-v1`, 480000 iterations).
//!
//! Without a password only the 0.6 plaintext format can be written, so a fresh
//! install without `ATTESTIX_KEY_PASSWORD` behaves exactly as before.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{low_s, random, Algorithm, KeyError, KeyInfo, KeyProvider, PublicKey};

pub const FORMAT_V2: &str = "attestix-key/v2";
const LEGACY_SALT: &[u8] = b"attestix-signing-key-v1";
const LEGACY_ITERATIONS: u32 = 480_000;
/// Argon2id parameters for new files (RFC 9106 section 4, second option, p=1).
pub const ARGON2_M_KIB: u32 = 65_536;
pub const ARGON2_T: u32 = 3;
pub const ARGON2_P: u32 = 1;

enum Secret {
    Ed(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    K256(k256::ecdsa::SigningKey),
    /// The 32-byte FIPS 204 seed (xi); the key is re-derived from it.
    MlDsa([u8; 32], Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Secret::MlDsa(seed, _) = self {
            zeroize::Zeroize::zeroize(seed);
        }
    }
}

impl Secret {
    fn generate(alg: Algorithm) -> Secret {
        let seed = Zeroizing::new(random::<32>());
        Secret::from_bytes(alg, &*seed).expect("a random scalar is a valid key")
    }
    fn from_bytes(alg: Algorithm, b: &[u8]) -> Result<Secret, KeyError> {
        let bad = || KeyError::Invalid("key file holds malformed key material".into());
        Ok(match alg {
            Algorithm::EdDSA => Secret::Ed(ed25519_dalek::SigningKey::from_bytes(
                b.try_into().map_err(|_| bad())?,
            )),
            Algorithm::ES256 => {
                Secret::P256(p256::ecdsa::SigningKey::from_slice(b).map_err(|_| bad())?)
            }
            Algorithm::ES256K => {
                Secret::K256(k256::ecdsa::SigningKey::from_slice(b).map_err(|_| bad())?)
            }
            Algorithm::MlDsa65 => {
                let seed: [u8; 32] = b.try_into().map_err(|_| bad())?;
                Secret::MlDsa(
                    seed,
                    Box::new(ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(
                        &seed.into(),
                    )),
                )
            }
        })
    }
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Secret::Ed(k) => k.to_bytes().to_vec(),
            Secret::P256(k) => k.to_bytes().to_vec(),
            Secret::K256(k) => k.to_bytes().to_vec(),
            Secret::MlDsa(seed, _) => seed.to_vec(),
        })
    }
    fn alg(&self) -> Algorithm {
        match self {
            Secret::Ed(_) => Algorithm::EdDSA,
            Secret::P256(_) => Algorithm::ES256,
            Secret::K256(_) => Algorithm::ES256K,
            Secret::MlDsa(..) => Algorithm::MlDsa65,
        }
    }
    fn public(&self) -> PublicKey {
        let bytes = match self {
            Secret::Ed(k) => k.verifying_key().to_bytes().to_vec(),
            Secret::P256(k) => k.verifying_key().to_encoded_point(true).as_bytes().to_vec(),
            Secret::K256(k) => k.verifying_key().to_encoded_point(true).as_bytes().to_vec(),
            Secret::MlDsa(_, k) => ml_dsa::Keypair::verifying_key(&**k).encode().to_vec(),
        };
        PublicKey {
            algorithm: self.alg(),
            bytes,
        }
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        match self {
            Secret::Ed(k) => k.sign(msg).to_bytes().to_vec(),
            Secret::P256(k) => {
                let s: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(k, msg);
                low_s(Algorithm::ES256, &s.to_bytes()).unwrap()
            }
            Secret::K256(k) => {
                let s: k256::ecdsa::Signature = k256::ecdsa::signature::Signer::sign(k, msg);
                low_s(Algorithm::ES256K, &s.to_bytes()).unwrap()
            }
            // FIPS 204 deterministic variant, pure, empty context.
            Secret::MlDsa(_, k) => k
                .expanded_key()
                .sign_deterministic(msg, &[])
                .expect("empty context")
                .encode()
                .to_vec(),
        }
    }
}

/// Which on-disk format a key file uses.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Format {
    V2,
    LegacyFernet,
    LegacyPlaintext,
}

pub struct LocalKey {
    secret: Secret,
    public: PublicKey,
    format: Format,
    path: PathBuf,
}

impl std::fmt::Debug for LocalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LocalKey({}, {:?})",
            self.path.display(),
            self.public.algorithm
        )
    }
}

fn read_json(path: &Path) -> Result<Value, KeyError> {
    let text = fs::read_to_string(path).map_err(|e| {
        KeyError::Unavailable(format!(
            "cannot read key file {}: {}",
            path.display(),
            e.kind()
        ))
    })?;
    serde_json::from_str(&text)
        .map_err(|_| KeyError::Invalid(format!("key file {} is not valid JSON", path.display())))
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str, KeyError> {
    v.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| KeyError::Invalid(format!("key file is missing {name:?}")))
}

fn b64u(v: &Value, name: &str) -> Result<Vec<u8>, KeyError> {
    URL_SAFE_NO_PAD
        .decode(field(v, name)?)
        .map_err(|_| KeyError::Invalid(format!("key file field {name:?} is not base64url")))
}

fn argon2_key(
    password: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    // Bounds: refuse parameters weaker than RFC 9106 minimums or large enough to exhaust memory.
    if !(19_456..=1_048_576).contains(&m)
        || !(1..=16).contains(&t)
        || !(1..=8).contains(&p)
        || salt.len() < 16
    {
        return Err(KeyError::Invalid(
            "key file KDF parameters are out of range".into(),
        ));
    }
    let params = argon2::Params::new(m, t, p, Some(32))
        .map_err(|_| KeyError::Invalid("bad Argon2 parameters".into()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(password.as_bytes(), salt, &mut *out)
        .map_err(|_| KeyError::Invalid("Argon2 failed".into()))?;
    Ok(out)
}

fn aad(alg: Algorithm, did: &str, public: &[u8]) -> Vec<u8> {
    format!(
        "{FORMAT_V2}|{}|{did}|{}",
        alg.name(),
        URL_SAFE_NO_PAD.encode(public)
    )
    .into_bytes()
}

/// The v2 JSON for `secret` under `password` (fresh salt and nonce every time).
fn seal_v2(secret: &Secret, password: &str) -> Result<Value, KeyError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let public = secret.public();
    let did = public.did_key();
    let salt = random::<16>();
    let nonce = random::<24>();
    let key = argon2_key(password, &salt, ARGON2_M_KIB, ARGON2_T, ARGON2_P)?;
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&*key).unwrap();
    let ad = aad(public.algorithm, &did, &public.bytes);
    let raw = secret.bytes();
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &raw,
                aad: &ad,
            },
        )
        .map_err(|_| KeyError::Invalid("encryption failed".into()))?;
    Ok(json!({
        "format": FORMAT_V2,
        "alg": public.algorithm.name(),
        "did_key": did,
        "public_key": URL_SAFE_NO_PAD.encode(&public.bytes),
        "kdf": {"name": "argon2id", "m_kib": ARGON2_M_KIB, "t": ARGON2_T, "p": ARGON2_P,
                "salt": URL_SAFE_NO_PAD.encode(salt)},
        "aead": "xchacha20poly1305",
        "nonce": URL_SAFE_NO_PAD.encode(nonce),
        "ciphertext": URL_SAFE_NO_PAD.encode(ct),
        "note": "Attestix signing key (encrypted). Do NOT share.",
    }))
}

/// Seal a secret (e.g. an agent's exported did:key seed) in the v2 envelope.
pub fn seal_bytes(alg: Algorithm, raw: &[u8], password: &str) -> Result<Value, KeyError> {
    seal_v2(&Secret::from_bytes(alg, raw)?, password)
}

fn open_v2(v: &Value, password: Option<&str>) -> Result<Secret, KeyError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let password = password.ok_or_else(|| {
        KeyError::Auth(
            "key file is encrypted but no key password is set (ATTESTIX_KEY_PASSWORD)".into(),
        )
    })?;
    let alg = Algorithm::parse(field(v, "alg")?)?;
    let did = field(v, "did_key")?;
    let public = b64u(v, "public_key")?;
    let kdf = v
        .get("kdf")
        .ok_or_else(|| KeyError::Invalid("key file is missing \"kdf\"".into()))?;
    if kdf.get("name").and_then(Value::as_str) != Some("argon2id")
        || field(v, "aead")? != "xchacha20poly1305"
    {
        return Err(KeyError::Unsupported(
            "key file uses an unknown KDF or cipher".into(),
        ));
    }
    let num = |n: &str| {
        kdf.get(n)
            .and_then(Value::as_u64)
            .and_then(|x| u32::try_from(x).ok())
            .ok_or_else(|| KeyError::Invalid(format!("kdf.{n} missing")))
    };
    let key = argon2_key(
        password,
        &b64u(kdf, "salt")?,
        num("m_kib")?,
        num("t")?,
        num("p")?,
    )?;
    let nonce: [u8; 24] = b64u(v, "nonce")?
        .try_into()
        .map_err(|_| KeyError::Invalid("nonce must be 24 bytes".into()))?;
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&*key).unwrap();
    let ct = b64u(v, "ciphertext")?;
    let raw = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &ct,
                    aad: &aad(alg, did, &public),
                },
            )
            .map_err(|_| {
                KeyError::Auth("key file decryption failed (wrong key password?)".into())
            })?,
    );
    let secret = Secret::from_bytes(alg, &raw)?;
    if secret.public().bytes != public {
        return Err(KeyError::Invalid(
            "key file public key does not match its private key".into(),
        ));
    }
    Ok(secret)
}

/// Fernet (spec: github.com/fernet/spec) as `cryptography.fernet` writes it.
fn fernet_decrypt(key_b64: &[u8], token: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    use hmac::Mac;
    let auth = || KeyError::Auth("key file decryption failed (wrong key password?)".into());
    let key = Zeroizing::new(URL_SAFE.decode(key_b64).map_err(|_| auth())?);
    let t = URL_SAFE
        .decode(token.trim())
        .map_err(|_| KeyError::Invalid("Fernet token is not base64url".into()))?;
    if t.len() < 1 + 8 + 16 + 16 + 32 || t[0] != 0x80 {
        return Err(KeyError::Invalid("not a Fernet token".into()));
    }
    let (body, tag) = t.split_at(t.len() - 32);
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&key[..16]).unwrap();
    mac.update(body);
    mac.verify_slice(tag).map_err(|_| auth())?;
    let mut buf = body[25..].to_vec();
    let out = cbc::Decryptor::<aes::Aes128>::new_from_slices(&key[16..32], &body[9..25])
        .unwrap()
        .decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf)
        .map_err(|_| auth())?
        .to_vec();
    buf.iter_mut().for_each(|b| *b = 0);
    Ok(Zeroizing::new(out))
}

fn legacy_fernet_key(password: &str) -> Zeroizing<Vec<u8>> {
    let mut dk = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
        password.as_bytes(),
        LEGACY_SALT,
        LEGACY_ITERATIONS,
        &mut *dk,
    );
    Zeroizing::new(URL_SAFE.encode(*dk).into_bytes())
}

fn check_did(v: &Value, secret: &Secret) -> Result<(), KeyError> {
    let did = field(v, "did_key")?;
    if did.starts_with("did:key:") && did != secret.public().did_key() {
        return Err(KeyError::Invalid(
            "key file did_key does not match the private key".into(),
        ));
    }
    Ok(())
}

/// The format of a key file, without decrypting it.
pub fn file_format(path: &Path) -> Result<Format, KeyError> {
    let v = read_json(path)?;
    if v.get("format").and_then(Value::as_str) == Some(FORMAT_V2) {
        Ok(Format::V2)
    } else if v.get("private_key_encrypted").is_some() {
        Ok(Format::LegacyFernet)
    } else if v.get("private_key_b64").is_some() {
        Ok(Format::LegacyPlaintext)
    } else {
        Err(KeyError::Invalid("key file has no known key field".into()))
    }
}

/// Write `v` to `path` without replacing an existing file (owner-only on POSIX).
fn write_new(path: &Path, v: &Value, replace: bool) -> Result<(), KeyError> {
    let io = |e: std::io::Error| {
        KeyError::Unavailable(format!(
            "cannot write key file {}: {}",
            path.display(),
            e.kind()
        ))
    };
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("key"),
        URL_SAFE_NO_PAD.encode(random::<9>())
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let result = (|| {
        let mut f = opts.open(&tmp).map_err(io)?;
        f.write_all(serde_json::to_string_pretty(v).unwrap().as_bytes())
            .map_err(io)?;
        f.sync_all().map_err(io)?;
        drop(f);
        if replace {
            fs::rename(&tmp, path).map_err(io)
        } else {
            // A hard link fails if the target exists: two processes cannot both mint a key.
            fs::hard_link(&tmp, path).map_err(io)
        }
    })();
    let _ = fs::remove_file(&tmp);
    result
}

impl LocalKey {
    /// Open an existing key file in any supported format.
    pub fn open(path: &Path, password: Option<&str>) -> Result<LocalKey, KeyError> {
        let v = read_json(path)?;
        let format = file_format(path)?;
        let secret = match format {
            Format::V2 => open_v2(&v, password)?,
            Format::LegacyFernet => {
                let password = password.ok_or_else(|| {
                    KeyError::Auth(
                        "key file is encrypted but no key password is set (ATTESTIX_KEY_PASSWORD)"
                            .into(),
                    )
                })?;
                let raw = fernet_decrypt(
                    &legacy_fernet_key(password),
                    field(&v, "private_key_encrypted")?,
                )?;
                Secret::from_bytes(Algorithm::EdDSA, &raw)?
            }
            Format::LegacyPlaintext => {
                let raw = Zeroizing::new(
                    STANDARD
                        .decode(field(&v, "private_key_b64")?)
                        .map_err(|_| KeyError::Invalid("private_key_b64 is not base64".into()))?,
                );
                Secret::from_bytes(Algorithm::EdDSA, &raw)?
            }
        };
        check_did(&v, &secret)?;
        Ok(LocalKey {
            public: secret.public(),
            secret,
            format,
            path: path.to_path_buf(),
        })
    }

    /// Create a new key file; refuses to replace one. Without a password only an
    /// EdDSA key in the 0.6 plaintext format can be written (the 0.6 default).
    pub fn create(
        path: &Path,
        alg: Algorithm,
        password: Option<&str>,
    ) -> Result<LocalKey, KeyError> {
        let secret = Secret::generate(alg);
        let public = secret.public();
        let (v, format) = match password {
            Some(pw) => (seal_v2(&secret, pw)?, Format::V2),
            None if alg == Algorithm::EdDSA => (
                json!({
                    "did_key": public.did_key(),
                    "algorithm": "Ed25519",
                    "note": "Attestix server signing key. Do NOT share.",
                    "private_key_b64": STANDARD.encode(&*secret.bytes()),
                }),
                Format::LegacyPlaintext,
            ),
            None => {
                return Err(KeyError::Unsupported(
                    "a local ES256, ES256K or ML-DSA-65 key needs a key password (ATTESTIX_KEY_PASSWORD)".into(),
                ))
            }
        };
        write_new(path, &v, false)?;
        Ok(LocalKey {
            secret,
            public,
            format,
            path: path.to_path_buf(),
        })
    }

    pub fn format(&self) -> Format {
        self.format
    }
}

/// Rewrite a key file in v2. The new file is written next to the old one, opened
/// again and compared with the old key before it replaces it. Returns false when
/// the file is already v2.
pub fn upgrade(path: &Path, password: &str) -> Result<bool, KeyError> {
    let old = LocalKey::open(path, Some(password))?;
    if old.format == Format::V2 {
        return Ok(false);
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staged = dir.join(format!(
        ".{}.v2-staged",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("key")
    ));
    let _ = fs::remove_file(&staged);
    write_new(&staged, &seal_v2(&old.secret, password)?, false)?;
    let check = LocalKey::open(&staged, Some(password));
    let same = matches!(&check, Ok(k) if *k.secret.bytes() == *old.secret.bytes() && k.public == old.public);
    if !same {
        let _ = fs::remove_file(&staged);
        return Err(KeyError::Invalid(
            "upgraded key file did not decrypt to the same key; nothing changed".into(),
        ));
    }
    fs::rename(&staged, path)
        .map_err(|e| KeyError::Unavailable(format!("cannot replace key file: {}", e.kind())))?;
    Ok(true)
}

impl KeyProvider for LocalKey {
    fn describe(&self) -> KeyInfo {
        KeyInfo {
            id: self.public.thumbprint(),
            algorithm: self.public.algorithm,
            exportable: true,
            hardware: false,
            provider: "local".into(),
        }
    }
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        Ok(self.secret.sign(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "atx-keys-{}-{}",
            name,
            URL_SAFE_NO_PAD.encode(random::<6>())
        ));
        fs::create_dir_all(&d).unwrap();
        d.join("key.json")
    }

    #[test]
    fn v2_round_trip_every_algorithm_and_no_seed_on_disk() {
        for alg in [
            Algorithm::EdDSA,
            Algorithm::ES256,
            Algorithm::ES256K,
            Algorithm::MlDsa65,
        ] {
            let p = tmp("v2");
            let k = LocalKey::create(&p, alg, Some("pw")).unwrap();
            let text = fs::read_to_string(&p).unwrap();
            let raw = k.secret.bytes();
            for enc in [
                STANDARD.encode(&*raw),
                URL_SAFE_NO_PAD.encode(&*raw),
                hex(&raw),
            ] {
                assert!(!text.contains(&enc), "raw key bytes found in the file");
            }
            let again = LocalKey::open(&p, Some("pw")).unwrap();
            assert_eq!(again.public, k.public);
            let sig = again.sign(b"msg").unwrap();
            assert!(verify(&k.public_key(), b"msg", &sig));
            assert!(matches!(
                LocalKey::open(&p, Some("wrong")),
                Err(KeyError::Auth(_))
            ));
            assert!(matches!(LocalKey::open(&p, None), Err(KeyError::Auth(_))));
            assert!(
                LocalKey::create(&p, alg, Some("pw")).is_err(),
                "must not replace a key"
            );
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn tampered_v2_header_is_refused() {
        let p = tmp("tamper");
        LocalKey::create(&p, Algorithm::EdDSA, Some("pw")).unwrap();
        let other = LocalKey::create(&tmp("other"), Algorithm::EdDSA, Some("pw")).unwrap();
        let mut v = read_json(&p).unwrap();
        v["did_key"] = other.public.did_key().into();
        fs::write(&p, v.to_string()).unwrap();
        assert!(LocalKey::open(&p, Some("pw")).is_err());
    }

    // Generated with Python cryptography, the 0.6 code path (tests/fixtures/keys).
    const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    #[test]
    fn reads_legacy_plaintext_and_fernet_and_upgrades() {
        let seed: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed.clone().try_into().unwrap());
        let did = PublicKey::new(Algorithm::EdDSA, &sk.verifying_key().to_bytes())
            .unwrap()
            .did_key();
        let plain = tmp("v0");
        fs::write(
            &plain,
            json!({"did_key": did, "private_key_b64": STANDARD.encode(&seed)}).to_string(),
        )
        .unwrap();
        let k = LocalKey::open(&plain, None).unwrap();
        assert_eq!(k.format(), Format::LegacyPlaintext);
        assert_eq!(k.public_key().did_key(), did);

        let fernet = tmp("v1");
        fs::write(&fernet, json!({"did_key": did, "private_key_encrypted": include_str!("../tests/fernet_token.txt").trim(),
            "encryption": "fernet-pbkdf2-sha256"}).to_string()).unwrap();
        let k = LocalKey::open(&fernet, Some("a long test value")).unwrap();
        assert_eq!(k.format(), Format::LegacyFernet);
        assert_eq!(k.public_key().did_key(), did);
        assert!(matches!(
            LocalKey::open(&fernet, Some("nope")),
            Err(KeyError::Auth(_))
        ));

        assert!(upgrade(&fernet, "a long test value").unwrap());
        assert!(
            !upgrade(&fernet, "a long test value").unwrap(),
            "idempotent"
        );
        let k = LocalKey::open(&fernet, Some("a long test value")).unwrap();
        assert_eq!(k.format(), Format::V2);
        assert_eq!(k.public_key().did_key(), did);
        assert!(upgrade(&plain, "pw2").unwrap());
        assert_eq!(
            LocalKey::open(&plain, Some("pw2"))
                .unwrap()
                .public_key()
                .did_key(),
            did
        );
        assert!(!fs::read_to_string(&plain)
            .unwrap()
            .contains(&STANDARD.encode(&seed)));
    }

    #[test]
    fn no_password_writes_only_legacy_eddsa() {
        let p = tmp("nopw");
        assert_eq!(
            LocalKey::create(&p, Algorithm::EdDSA, None)
                .unwrap()
                .format(),
            Format::LegacyPlaintext
        );
        assert!(matches!(
            LocalKey::create(&tmp("nopw2"), Algorithm::ES256, None),
            Err(KeyError::Unsupported(_))
        ));
        assert!(format!("{:?}", LocalKey::open(&p, None).unwrap()).starts_with("LocalKey("));
    }
}
