//! PKCS#11 tokens through `cryptoki` (tested with SoftHSM 2).
//!
//! EdDSA needs `CKM_EDDSA` (PKCS#11 3.0) and an `CKK_EC_EDWARDS` key; ES256 uses
//! `CKM_ECDSA` over a SHA-256 digest computed here. Device support varies: call
//! [`mechanisms`] to see what a token offers. Keys made by [`generate`] are
//! sensitive and not extractable, so the private key never leaves the token.
//! `hardware` in [`KeyInfo`] is the slot's own CKF_HW_SLOT flag (false for SoftHSM).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use sha2::{Digest, Sha256};

use crate::{low_s, Algorithm, KeyError, KeyInfo, KeyProvider, PublicKey};

/// DER OIDs for CKA_EC_PARAMS.
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// PrintableString "edwards25519", the older form some tokens use.
const NAME_ED25519: &[u8] = b"\x13\x0cedwards25519";

pub struct Pkcs11Key {
    session: Mutex<Session>,
    key: ObjectHandle,
    public: PublicKey,
    exportable: bool,
    hardware: bool,
    _ctx: Pkcs11,
}

impl std::fmt::Debug for Pkcs11Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pkcs11Key({:?})", self.public.algorithm)
    }
}

fn err(what: &str) -> impl Fn(cryptoki::error::Error) -> KeyError + '_ {
    move |e| match e {
        cryptoki::error::Error::Pkcs11(rv, _) if format!("{rv:?}").contains("PIN") => {
            KeyError::Auth(format!("PKCS#11 {what}: {rv:?}"))
        }
        e => KeyError::Unavailable(format!("PKCS#11 {what}: {e}")),
    }
}

/// One initialized context per module for the life of the process: a module is
/// loaded once by the OS, and dropping a second context would C_Finalize it
/// under every other open session.
fn context(module: &Path) -> Result<Pkcs11, KeyError> {
    static CONTEXTS: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();
    let mut map = CONTEXTS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| KeyError::Unavailable("PKCS#11 context lock poisoned".into()))?;
    if let Some(ctx) = map.get(module) {
        return Ok(ctx.clone());
    }
    let ctx = Pkcs11::new(module).map_err(err("load module"))?;
    match ctx.initialize(CInitializeArgs::OsThreads) {
        Ok(()) | Err(cryptoki::error::Error::AlreadyInitialized) => {}
        Err(cryptoki::error::Error::Pkcs11(
            cryptoki::error::RvError::CryptokiAlreadyInitialized,
            _,
        )) => {}
        Err(e) => return Err(err("initialize")(e)),
    }
    map.insert(module.to_path_buf(), ctx.clone());
    Ok(ctx)
}

fn slot(ctx: &Pkcs11, token: &str) -> Result<Slot, KeyError> {
    for s in ctx.get_slots_with_token().map_err(err("list slots"))? {
        if ctx
            .get_token_info(s)
            .map_err(err("token info"))?
            .label()
            .trim()
            == token
        {
            return Ok(s);
        }
    }
    Err(KeyError::Unavailable(format!(
        "no PKCS#11 token labelled {token:?}"
    )))
}

fn login(module: &Path, ctx: &Pkcs11, s: Slot, pin: &str) -> Result<Session, KeyError> {
    // Login state is per token and application, so a second session is already
    // logged in. Remember a hash of the PIN that logged in, so a later caller
    // with a wrong PIN is still refused.
    static LOGINS: OnceLock<Mutex<HashMap<(PathBuf, u64), [u8; 32]>>> = OnceLock::new();
    let key = (module.to_path_buf(), s.id());
    let digest: [u8; 32] = Sha256::digest(pin.as_bytes()).into();
    let session = ctx.open_rw_session(s).map_err(err("open session"))?;
    let mut logins = LOGINS
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| KeyError::Unavailable("PKCS#11 login lock poisoned".into()))?;
    match session.login(UserType::User, Some(&AuthPin::new(pin.into()))) {
        Ok(()) => {
            logins.insert(key, digest);
            Ok(session)
        }
        Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _))
            if logins.get(&key).is_some_and(|d| subtle_eq(d, &digest)) =>
        {
            Ok(session)
        }
        Err(e) => Err(KeyError::Auth(format!("PKCS#11 login failed: {e}"))),
    }
}

fn subtle_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Which of the mechanisms Attestix needs the token offers.
pub fn mechanisms(module: &Path, token: &str) -> Result<Vec<&'static str>, KeyError> {
    let ctx = context(module)?;
    let list = ctx
        .get_mechanism_list(slot(&ctx, token)?)
        .map_err(err("mechanisms"))?;
    let mut out = vec![];
    for (m, name) in [
        (MechanismType::EDDSA, "CKM_EDDSA"),
        (
            MechanismType::ECC_EDWARDS_KEY_PAIR_GEN,
            "CKM_EC_EDWARDS_KEY_PAIR_GEN",
        ),
        (MechanismType::ECDSA, "CKM_ECDSA"),
        (MechanismType::ECC_KEY_PAIR_GEN, "CKM_EC_KEY_PAIR_GEN"),
    ] {
        if list.contains(&m) {
            out.push(name);
        }
    }
    Ok(out)
}

/// Generate a non-extractable key pair on the token under `label`.
pub fn generate(
    module: &Path,
    token: &str,
    pin: &str,
    label: &str,
    alg: Algorithm,
) -> Result<(), KeyError> {
    let ctx = context(module)?;
    let session = login(module, &ctx, slot(&ctx, token)?, pin)?;
    let (mech, params) = match alg {
        Algorithm::EdDSA => (Mechanism::EccEdwardsKeyPairGen, OID_ED25519),
        Algorithm::ES256 => (Mechanism::EccKeyPairGen, OID_P256),
        Algorithm::ES256K | Algorithm::MlDsa65 => {
            return Err(KeyError::Unsupported(
                "PKCS#11 adapter: EdDSA and ES256 only".into(),
            ))
        }
    };
    let label = label.as_bytes().to_vec();
    let public = [
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::EcParams(params.to_vec()),
        Attribute::Label(label.clone()),
    ];
    let private = [
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::Label(label),
    ];
    session
        .generate_key_pair(&mech, &public, &private)
        .map_err(err("generate key pair"))?;
    Ok(())
}

fn octets(der: &[u8]) -> Vec<u8> {
    // CKA_EC_POINT is a DER OCTET STRING around the point (short or 0x81 length).
    match der {
        [0x04, n, rest @ ..] if *n as usize == rest.len() => rest.to_vec(),
        [0x04, 0x81, n, rest @ ..] if *n as usize == rest.len() => rest.to_vec(),
        other => other.to_vec(),
    }
}

impl Pkcs11Key {
    pub fn open(module: &Path, token: &str, pin: &str, label: &str) -> Result<Pkcs11Key, KeyError> {
        let ctx = context(module)?;
        let s = slot(&ctx, token)?;
        let hardware = ctx
            .get_slot_info(s)
            .map_err(err("slot info"))?
            .hardware_slot();
        let session = login(module, &ctx, s, pin)?;
        let find = |class| {
            session
                .find_objects(&[
                    Attribute::Class(class),
                    Attribute::Label(label.as_bytes().to_vec()),
                ])
                .map_err(err("find key"))
        };
        let key = *find(ObjectClass::PRIVATE_KEY)?.first().ok_or_else(|| {
            KeyError::Unavailable(format!("no private key labelled {label:?} on the token"))
        })?;
        let pubh = *find(ObjectClass::PUBLIC_KEY)?.first().ok_or_else(|| {
            KeyError::Unavailable(format!("no public key labelled {label:?} on the token"))
        })?;
        let mut key_type = None;
        let mut exportable = true;
        for a in session
            .get_attributes(key, &[AttributeType::KeyType, AttributeType::Extractable])
            .map_err(err("key attributes"))?
        {
            match a {
                Attribute::KeyType(t) => key_type = Some(t),
                Attribute::Extractable(x) => exportable = x,
                _ => {}
            }
        }
        let (mut point, mut params) = (vec![], vec![]);
        for a in session
            .get_attributes(pubh, &[AttributeType::EcPoint, AttributeType::EcParams])
            .map_err(err("public key attributes"))?
        {
            match a {
                Attribute::EcPoint(p) => point = octets(&p),
                Attribute::EcParams(p) => params = p,
                _ => {}
            }
        }
        let alg = match key_type {
            Some(KeyType::EC_EDWARDS) if params == OID_ED25519 || params == NAME_ED25519 => {
                Algorithm::EdDSA
            }
            Some(KeyType::EC) if params == OID_P256 => Algorithm::ES256,
            _ => {
                return Err(KeyError::Unsupported(
                    "PKCS#11 key is neither Ed25519 nor P-256".into(),
                ))
            }
        };
        Ok(Pkcs11Key {
            public: PublicKey::new(alg, &point)?,
            session: Mutex::new(session),
            key,
            exportable,
            hardware,
            _ctx: ctx,
        })
    }
}

impl KeyProvider for Pkcs11Key {
    fn describe(&self) -> KeyInfo {
        KeyInfo {
            id: self.public.thumbprint(),
            algorithm: self.public.algorithm,
            exportable: self.exportable,
            hardware: self.hardware,
            provider: "pkcs11".into(),
        }
    }
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let session = self
            .session
            .lock()
            .map_err(|_| KeyError::Unavailable("PKCS#11 session poisoned".into()))?;
        let sig = match self.public.algorithm {
            Algorithm::EdDSA => session.sign(&eddsa(), self.key, msg).map_err(err("sign"))?,
            _ => low_s(
                Algorithm::ES256,
                &session
                    .sign(&Mechanism::Ecdsa, self.key, &Sha256::digest(msg))
                    .map_err(err("sign"))?,
            )?,
        };
        Ok(sig)
    }
}

fn eddsa() -> Mechanism<'static> {
    Mechanism::Eddsa(cryptoki::mechanism::eddsa::EddsaParams::new(
        cryptoki::mechanism::eddsa::EddsaSignatureScheme::Pure,
    ))
}
