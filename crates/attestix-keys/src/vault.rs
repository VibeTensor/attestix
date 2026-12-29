//! HashiCorp Vault Transit (https://developer.hashicorp.com/vault/api-docs/secret/transit).
//!
//! Signs with a Transit key of type `ed25519` (EdDSA) or `ecdsa-p256` (ES256,
//! `marshaling_algorithm=jws` so Vault returns raw r || s). The key version is
//! pinned when the provider is opened: a Vault-side rotation does not silently
//! change the signing key or DID; rotate in Attestix (`attestix keys rotate`).
//! Wrap and unwrap use a second Transit key through encrypt and decrypt. The
//! private key never leaves Vault. The token is never put in errors or logs.

use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};

use crate::{low_s, Algorithm, KeyError, KeyInfo, KeyProvider, PublicKey};

pub struct VaultTransit {
    addr: String,
    token: zeroize::Zeroizing<String>,
    key: String,
    version: u64,
    wrap_key: Option<String>,
    public: PublicKey,
    exportable: bool,
    agent: ureq::Agent,
}

impl std::fmt::Debug for VaultTransit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VaultTransit({}, {} v{})",
            self.addr, self.key, self.version
        )
    }
}

fn safe_name(s: &str) -> Result<&str, KeyError> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(KeyError::Invalid(format!(
            "Vault key name {s:?} must be letters, digits, - _ ."
        )));
    }
    Ok(s)
}

impl VaultTransit {
    /// `version`: None pins the latest version at open time. Plain `http://` is
    /// allowed only to a loopback host unless `allow_http` is set: the token and
    /// any data key would otherwise cross the network in clear.
    pub fn open(
        addr: &str,
        token: &str,
        key: &str,
        version: Option<u64>,
        wrap_key: Option<&str>,
        allow_http: bool,
    ) -> Result<VaultTransit, KeyError> {
        let addr = addr.trim_end_matches('/').to_string();
        if let Some(rest) = addr.strip_prefix("http://") {
            let host = rest.split(['/', '?']).next().unwrap_or("");
            let host = host.rsplit_once(':').map_or(host, |(h, p)| {
                if p.chars().all(|c| c.is_ascii_digit()) {
                    h
                } else {
                    host
                }
            });
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !(loopback || allow_http) {
                return Err(KeyError::Invalid(
                    "Vault address must be https:// (plain http only to a loopback host)".into(),
                ));
            }
        } else if !addr.starts_with("https://") {
            return Err(KeyError::Invalid(
                "Vault address must be an https:// URL".into(),
            ));
        }
        safe_name(key)?;
        if let Some(w) = wrap_key {
            safe_name(w)?;
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(15))
            .redirects(0)
            .build();
        let mut v = VaultTransit {
            addr,
            token: zeroize::Zeroizing::new(token.to_string()),
            key: key.into(),
            version: 0,
            wrap_key: wrap_key.map(String::from),
            public: PublicKey {
                algorithm: Algorithm::EdDSA,
                bytes: vec![],
            },
            exportable: false,
            agent,
        };
        let info = v.call("GET", &format!("keys/{key}"), None)?;
        let d = &info["data"];
        let alg = match d["type"].as_str() {
            Some("ed25519") => Algorithm::EdDSA,
            Some("ecdsa-p256") => Algorithm::ES256,
            other => {
                return Err(KeyError::Unsupported(format!(
                    "Vault key type {other:?}; use ed25519 or ecdsa-p256"
                )))
            }
        };
        let latest = d["latest_version"]
            .as_u64()
            .ok_or_else(|| KeyError::Invalid("Vault: no latest_version".into()))?;
        v.version = version.unwrap_or(latest);
        let pk = d["keys"][v.version.to_string()]["public_key"]
            .as_str()
            .ok_or_else(|| {
                KeyError::Invalid(format!(
                    "Vault: key version {} has no public key",
                    v.version
                ))
            })?;
        v.public = match alg {
            Algorithm::EdDSA => PublicKey::new(
                alg,
                &STANDARD
                    .decode(pk)
                    .map_err(|_| KeyError::Invalid("Vault: bad public key".into()))?,
            )?,
            _ => {
                use p256::pkcs8::DecodePublicKey;
                let vk = p256::ecdsa::VerifyingKey::from_public_key_pem(pk)
                    .map_err(|_| KeyError::Invalid("Vault: bad P-256 public key".into()))?;
                PublicKey::new(alg, vk.to_encoded_point(true).as_bytes())?
            }
        };
        v.exportable = d["exportable"].as_bool().unwrap_or(false);
        Ok(v)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, KeyError> {
        let url = format!("{}/v1/transit/{path}", self.addr);
        let req = self
            .agent
            .request(method, &url)
            .set("X-Vault-Token", &self.token);
        let res = match body {
            Some(b) => req.send_json(b),
            None => req.call(),
        };
        match res {
            Ok(r) => r
                .into_json()
                .map_err(|_| KeyError::Invalid("Vault: response is not JSON".into())),
            Err(ureq::Error::Status(code @ (401 | 403), _)) => Err(KeyError::Auth(format!(
                "Vault refused the token (HTTP {code})"
            ))),
            Err(ureq::Error::Status(code, r)) => {
                let detail: Value = r.into_json().unwrap_or(Value::Null);
                let errs = detail["errors"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                    .unwrap_or_default();
                Err(KeyError::Unavailable(format!(
                    "Vault HTTP {code}: {}",
                    errs.chars().take(200).collect::<String>()
                )))
            }
            Err(ureq::Error::Transport(t)) => Err(KeyError::Unavailable(format!(
                "Vault unreachable: {}",
                t.kind()
            ))),
        }
    }

    fn vault_bytes(s: &str) -> Result<Vec<u8>, KeyError> {
        // "vault:v<N>:<base64>"
        let b64 = s
            .splitn(3, ':')
            .nth(2)
            .ok_or_else(|| KeyError::Invalid("Vault: malformed signature".into()))?;
        STANDARD
            .decode(b64)
            .or_else(|_| URL_SAFE.decode(b64))
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64))
            .map_err(|_| KeyError::Invalid("Vault: signature is not base64".into()))
    }
}

impl KeyProvider for VaultTransit {
    fn describe(&self) -> KeyInfo {
        KeyInfo {
            id: self.public.thumbprint(),
            algorithm: self.public.algorithm,
            exportable: self.exportable,
            // Vault itself is software; an HSM-backed managed key is not detected here.
            hardware: false,
            provider: "vault-transit".into(),
        }
    }
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut body = json!({"input": STANDARD.encode(msg), "key_version": self.version});
        if self.public.algorithm == Algorithm::ES256 {
            body["hash_algorithm"] = "sha2-256".into();
            body["marshaling_algorithm"] = "jws".into();
        }
        let r = self.call("POST", &format!("sign/{}", self.key), Some(body))?;
        let sig = Self::vault_bytes(r["data"]["signature"].as_str().unwrap_or(""))?;
        let sig = low_s(self.public.algorithm, &sig)?;
        if !crate::verify(&self.public, msg, &sig) {
            return Err(KeyError::Invalid(
                "Vault returned a signature that does not verify under the pinned key".into(),
            ));
        }
        Ok(sig)
    }
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, KeyError> {
        let w = self
            .wrap_key
            .as_ref()
            .ok_or_else(|| KeyError::Unsupported("no Vault wrap key configured".into()))?;
        let r = self.call(
            "POST",
            &format!("encrypt/{w}"),
            Some(json!({"plaintext": STANDARD.encode(dek)})),
        )?;
        Ok(r["data"]["ciphertext"]
            .as_str()
            .ok_or_else(|| KeyError::Invalid("Vault: no ciphertext".into()))?
            .as_bytes()
            .to_vec())
    }
    fn unwrap(&self, blob: &[u8]) -> Result<Vec<u8>, KeyError> {
        let w = self
            .wrap_key
            .as_ref()
            .ok_or_else(|| KeyError::Unsupported("no Vault wrap key configured".into()))?;
        let ct = std::str::from_utf8(blob)
            .map_err(|_| KeyError::Invalid("not a Vault ciphertext".into()))?;
        let r = self.call(
            "POST",
            &format!("decrypt/{w}"),
            Some(json!({"ciphertext": ct})),
        )?;
        STANDARD
            .decode(r["data"]["plaintext"].as_str().unwrap_or(""))
            .map_err(|_| KeyError::Invalid("Vault: plaintext is not base64".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_only_to_loopback_unless_opted_in() {
        // Review finding 5: the token and data keys must not cross a network in clear.
        let err = VaultTransit::open("http://vault.example:8200", "t", "k", None, None, false)
            .unwrap_err();
        assert!(
            matches!(&err, KeyError::Invalid(m) if m.contains("https")),
            "{err}"
        );
        // Loopback is allowed (it then fails to connect: nothing listens on port 9).
        for addr in ["http://127.0.0.1:9", "http://localhost:9", "http://[::1]:9"] {
            assert!(
                matches!(
                    VaultTransit::open(addr, "t", "k", None, None, false),
                    Err(KeyError::Unavailable(_))
                ),
                "{addr}"
            );
        }
        assert!(matches!(
            VaultTransit::open("http://vault.example:9", "t", "k", None, None, true),
            Err(KeyError::Unavailable(_))
        ));
    }
}
