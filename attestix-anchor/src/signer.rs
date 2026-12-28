//! secp256k1 signers for EVM anchoring. Config holds a reference, never a key:
//! `azurekv://VAULT/keys/NAME[/VERSION]`, or `keyfile:PATH` / `env:EVM_PRIVATE_KEY`
//! on test chains only. No type here implements Debug, so a key cannot be printed.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

use crate::net::{Http, NetError};

pub trait ExternalSigner: Send + Sync {
    /// r || s || recovery id (0 or 1), low-s.
    fn secp256k1_sign(&self, digest: [u8; 32]) -> Result<[u8; 65], String>;
    fn address(&self) -> [u8; 20];
}

/// Anvil, Hardhat, and the public testnets of the preset chains.
pub const TEST_CHAIN_IDS: &[u64] = &[
    31337, 1337, 84532, 11155111, 17000, 560048, 421614, 11155420, 80002,
];

pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

pub fn address_of(vk: &VerifyingKey) -> [u8; 20] {
    let p = vk.to_encoded_point(false);
    keccak(&p.as_bytes()[1..])[12..].try_into().unwrap()
}

fn pack(sig: &Signature, rec: u8) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out[64] = rec;
    out
}

/// Low-s and the recovery id that yields `vk` (remote signers return only r || s).
pub fn normalise(digest: &[u8; 32], sig: Signature, vk: &VerifyingKey) -> Result<[u8; 65], String> {
    let sig = sig.normalize_s().unwrap_or(sig);
    for rec in 0..2u8 {
        let id = RecoveryId::from_byte(rec).unwrap();
        if VerifyingKey::recover_from_prehash(digest, &sig, id)
            .ok()
            .as_ref()
            == Some(vk)
        {
            return Ok(pack(&sig, rec));
        }
    }
    Err("signature does not match the signer's public key".into())
}

pub struct LocalKey {
    key: SigningKey,
}

impl LocalKey {
    pub fn from_hex(text: &str) -> Result<LocalKey, String> {
        let b = hex::decode(text.trim().trim_start_matches("0x"))
            .map_err(|_| "key is not hex".to_string())?;
        let key =
            SigningKey::from_slice(&b).map_err(|_| "not a valid secp256k1 key".to_string())?;
        Ok(LocalKey { key })
    }
}

impl ExternalSigner for LocalKey {
    fn secp256k1_sign(&self, digest: [u8; 32]) -> Result<[u8; 65], String> {
        let (sig, rec) = self
            .key
            .sign_prehash_recoverable(&digest)
            .map_err(|_| "signing failed".to_string())?;
        normalise(&digest, sig, self.key.verifying_key()).or(Ok(pack(&sig, rec.to_byte())))
    }
    fn address(&self) -> [u8; 20] {
        address_of(self.key.verifying_key())
    }
}

fn test_only(chain_id: u64, what: &str) -> Result<(), String> {
    if !TEST_CHAIN_IDS.contains(&chain_id) {
        return Err(format!(
            "{what} is allowed only on test chain ids; use azurekv:// for chain {chain_id}"
        ));
    }
    eprintln!("attestix-anchor: warning: {what} holds a hot key; test chains only");
    Ok(())
}

pub fn from_reference(
    reference: &str,
    chain_id: u64,
    timeout: Duration,
) -> Result<Box<dyn ExternalSigner>, String> {
    if let Some(path) = reference.strip_prefix("keyfile:") {
        test_only(chain_id, "keyfile signer")?;
        let text = std::fs::read_to_string(path).map_err(|_| "cannot read keyfile".to_string())?;
        return Ok(Box::new(LocalKey::from_hex(&text)?));
    }
    if reference == "env:EVM_PRIVATE_KEY" {
        test_only(chain_id, "EVM_PRIVATE_KEY")?;
        let text = std::env::var("EVM_PRIVATE_KEY")
            .map_err(|_| "EVM_PRIVATE_KEY is not set".to_string())?;
        return Ok(Box::new(LocalKey::from_hex(&text)?));
    }
    if let Some(rest) = reference.strip_prefix("azurekv://") {
        return Ok(Box::new(AzureKv::new(rest, timeout)?));
    }
    if reference.starts_with("pkcs11:") {
        return Err("pkcs11 signers are not in this release".into());
    }
    Err(
        "unknown signer reference (use azurekv://VAULT/keys/NAME, or keyfile: on test chains)"
            .into(),
    )
}

/// Azure Key Vault P-256K key (HSM tier recommended), reached by managed identity.
pub struct AzureKv {
    http: Http,
    token_http: Http,
    key_url: String,
    vk: VerifyingKey,
}

const KV_API: &str = "api-version=7.4";

fn name_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn net(e: NetError) -> String {
    format!("Key Vault: {}", e.text())
}

impl AzureKv {
    pub fn new(rest: &str, timeout: Duration) -> Result<AzureKv, String> {
        let parts: Vec<&str> = rest.split('/').collect();
        let ok = (parts.len() == 3 || parts.len() == 4)
            && parts[1] == "keys"
            && name_ok(parts[0], 24)
            && name_ok(parts[2], 127)
            && parts.get(3).map_or(true, |v| name_ok(v, 64));
        if !ok {
            return Err("azurekv reference must be azurekv://VAULT/keys/NAME[/VERSION]".into());
        }
        // Test hook only: a local Key Vault stub. Real vaults are always https.
        let (base, private) = match std::env::var("ATTESTIX_AZUREKV_ENDPOINT") {
            Ok(b) => (b.trim_end_matches('/').to_string(), true),
            Err(_) => (format!("https://{}.vault.azure.net", parts[0]), false),
        };
        Http::check_url(&base, private)?;
        let http = Http::new(private, timeout);
        // IMDS is link-local by design; this client only ever calls the fixed token endpoint.
        let token_http = Http::new(true, timeout);
        let key_url = format!("{base}/keys/{}", parts[2]);
        let auth = format!("Bearer {}", token(&token_http)?);
        let url = match parts.get(3) {
            Some(v) => format!("{key_url}/{v}?{KV_API}"),
            None => format!("{key_url}?{KV_API}"),
        };
        let body = http
            .request("GET", &url, &[("Authorization", &auth)], None, 1 << 16)
            .map_err(net)?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| "Key Vault: bad key response")?;
        let key = &v["key"];
        if key["crv"] != "P-256K" || !matches!(key["kty"].as_str(), Some("EC") | Some("EC-HSM")) {
            return Err("Key Vault key must be EC P-256K".into());
        }
        let coord = |k: &str| {
            URL_SAFE_NO_PAD
                .decode(key[k].as_str().unwrap_or("").trim_end_matches('='))
                .ok()
                .filter(|b| b.len() == 32)
        };
        let (x, y) = coord("x")
            .zip(coord("y"))
            .ok_or("Key Vault: bad key coordinates")?;
        let mut sec1 = vec![4u8];
        sec1.extend(x);
        sec1.extend(y);
        let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "Key Vault: bad public key")?;
        // Sign with the exact version we read the public key from.
        let version = key["kid"]
            .as_str()
            .and_then(|k| k.rsplit('/').next())
            .filter(|v| name_ok(v, 64))
            .ok_or("Key Vault: key has no version")?;
        Ok(AzureKv {
            http,
            token_http,
            key_url: format!("{key_url}/{version}"),
            vk,
        })
    }
}

fn token(token_http: &Http) -> Result<String, String> {
    // ponytail: one token fetch per call; cache until expiry if ticks get frequent.
    let resource = "https%3A%2F%2Fvault.azure.net";
    let body = match (std::env::var("IDENTITY_ENDPOINT"), std::env::var("IDENTITY_HEADER")) {
            (Ok(ep), Ok(h)) => token_http.request("GET", &format!("{ep}?resource={resource}&api-version=2019-08-01"), &[("X-IDENTITY-HEADER", &h)], None, 1 << 16),
            _ => {
                let ep = std::env::var("ATTESTIX_AZURE_IMDS_ENDPOINT").unwrap_or_else(|_| "http://169.254.169.254".into());
                token_http.request("GET", &format!("{ep}/metadata/identity/oauth2/token?api-version=2018-02-01&resource={resource}"), &[("Metadata", "true")], None, 1 << 16)
            }
        }
        .map_err(|e| format!("managed identity token: {}", e.text()))?;
    let v: Value =
        serde_json::from_slice(&body).map_err(|_| "managed identity token: bad response")?;
    v["access_token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "managed identity token: no access_token".into())
}

impl ExternalSigner for AzureKv {
    fn secp256k1_sign(&self, digest: [u8; 32]) -> Result<[u8; 65], String> {
        let auth = format!("Bearer {}", token(&self.token_http)?);
        let req = json!({"alg": "ES256K", "value": URL_SAFE_NO_PAD.encode(digest)}).to_string();
        let body = self
            .http
            .request(
                "POST",
                &format!("{}/sign?{KV_API}", self.key_url),
                &[("Authorization", &auth)],
                Some(("application/json", req.as_bytes())),
                1 << 16,
            )
            .map_err(net)?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| "Key Vault: bad sign response")?;
        let raw = URL_SAFE_NO_PAD
            .decode(v["value"].as_str().unwrap_or("").trim_end_matches('='))
            .map_err(|_| "Key Vault: bad signature encoding")?;
        let sig = Signature::from_slice(&raw).map_err(|_| "Key Vault: signature must be r || s")?;
        normalise(&digest, sig, &self.vk)
    }
    fn address(&self) -> [u8; 20] {
        address_of(&self.vk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_key_is_test_chain_only_and_low_s() {
        let dir = std::env::temp_dir().join(format!("atx-key-{}", std::process::id()));
        // Anvil's first well-known test account.
        std::fs::write(
            &dir,
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80\n", // gitleaks:allow (public Anvil dev key)
        )
        .unwrap();
        let r = format!("keyfile:{}", dir.display());
        assert!(from_reference(&r, 8453, Duration::from_secs(1))
            .err()
            .unwrap()
            .contains("test chain"));
        let s = from_reference(&r, 31337, Duration::from_secs(1)).unwrap();
        assert_eq!(
            hex::encode(s.address()),
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        for i in 0..32u8 {
            let d = keccak(&[i]);
            let sig = s.secp256k1_sign(d).unwrap();
            let parsed = Signature::from_slice(&sig[..64]).unwrap();
            assert!(parsed.normalize_s().is_none(), "low-s");
            let vk = VerifyingKey::recover_from_prehash(
                &d,
                &parsed,
                RecoveryId::from_byte(sig[64]).unwrap(),
            )
            .unwrap();
            assert_eq!(address_of(&vk), s.address());
        }
        let _ = std::fs::remove_file(&dir);
        assert!(from_reference("pkcs11:x", 31337, Duration::from_secs(1)).is_err());
        assert!(from_reference("0xdeadbeef", 31337, Duration::from_secs(1)).is_err());
        assert!(from_reference("azurekv://bad name/keys/k", 1, Duration::from_secs(1)).is_err());
        assert!(LocalKey::from_hex("zz").err().unwrap() == "key is not hex");
    }
}
