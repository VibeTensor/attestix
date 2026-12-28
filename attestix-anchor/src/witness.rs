//! Customer-run witness: a small service that checks the instance signature
//! against its allowlist and co-signs `{record, witnessed_at, witness}` with its
//! own key, on its own host, keeping an append-only list of what it signed.
//!
//! Ceiling: each tick is a fresh salted tree, so a witness proves "seen at this
//! time", not "nothing was removed". C2SP checkpoint cosigning is a later opt-in.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::journal::Journal;
use crate::net::Http;
use crate::provider::*;
use crate::receipt::*;
use crate::trust::{valid_at, Trust};

pub const COSIGN_TYPE: &str = "attestix.witness-cosignature/v1";
const MAX_SKEW: i64 = 300;

pub fn signed_body(record: &PublicRecord, witnessed_at: &str, witness: &str) -> Value {
    json!({"record": serde_json::to_value(record).unwrap(), "witnessed_at": witnessed_at, "witness": witness})
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    pub url: String,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default = "thirty")]
    pub timeout_secs: u64,
}

pub(crate) fn thirty() -> u64 {
    30
}

pub struct WitnessPublisher {
    name: String,
    cfg: WitnessConfig,
    http: Http,
}

impl WitnessPublisher {
    pub fn new(name: &str, cfg: WitnessConfig) -> Result<WitnessPublisher, String> {
        Http::check_url(&cfg.url, cfg.allow_private)?;
        let http = Http::new(cfg.allow_private, Duration::from_secs(cfg.timeout_secs));
        Ok(WitnessPublisher {
            name: name.into(),
            cfg,
            http,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cosign {
    #[serde(rename = "type")]
    kind: String,
    witness: String,
    witnessed_at: String,
    signature: String,
}

impl AnchorPublisher for WitnessPublisher {
    fn describe(&self) -> Description {
        Description {
            provider: "witness".into(),
            instance: self.name.clone(),
            params: Default::default(),
            needs: Needs {
                key: false,
                funds: false,
                account: false,
            },
            offline_verify: true,
        }
    }

    fn publish(
        &self,
        record: &PublicRecord,
        _journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        // A co-signature is idempotent: resending the same record is harmless, so no journal state.
        let body = serde_json::to_vec(record).unwrap();
        let url = format!("{}/cosign", self.cfg.url.trim_end_matches('/'));
        let out = self
            .http
            .post(&url, "application/json", &body, 64 * 1024)
            .map_err(|e| match e {
                crate::net::NetError::Status(c) if (400..500).contains(&c) => {
                    AnchorError::Permanent(format!("witness refused the record (HTTP {c})"))
                }
                e => AnchorError::Retryable(format!("witness {}", e.text())),
            })?;
        let text = std::str::from_utf8(&out)
            .map_err(|_| AnchorError::Permanent("witness reply is not UTF-8".into()))?;
        check_strict(text).map_err(AnchorError::Permanent)?;
        let c: Cosign = serde_json::from_str(text)
            .map_err(|e| AnchorError::Permanent(format!("witness reply: {}", clean(&e))))?;
        if c.kind != COSIGN_TYPE
            || parse_time(&c.witnessed_at).is_err()
            || !verify_json(
                &c.witness,
                &signed_body(record, &c.witnessed_at, &c.witness),
                &c.signature,
            )
        {
            return Err(AnchorError::Permanent(
                "witness reply does not verify".into(),
            ));
        }
        let mut proof = Map::new();
        proof.insert("witness".into(), json!(c.witness));
        proof.insert("witnessed_at".into(), json!(c.witnessed_at));
        proof.insert("signature".into(), json!(c.signature));
        Ok(Outcome::Final(Receipt::new(
            "witness", &self.name, record, true, proof,
        )))
    }
}

pub fn verify(r: &Receipt, trust: &Trust) -> Verification {
    let v = |s, d: &str| Verification::of(r, Mode::Offline, s, d);
    let Some(record) = &r.record else {
        return v(Status::Invalid, "witness receipt has no record");
    };
    let (Ok(did), Ok(at), Ok(sig)) = (
        r.proof_str("witness"),
        r.proof_str("witnessed_at"),
        r.proof_str("signature"),
    ) else {
        return v(Status::Invalid, "witness proof is incomplete");
    };
    if r.proof.len() != 3 {
        return v(Status::Invalid, "witness proof has unknown fields");
    }
    let Ok(t) = parse_time(at) else {
        return v(Status::Invalid, "witnessed_at is not a time");
    };
    if !verify_json(did, &signed_body(record, at, did), sig) {
        return v(Status::Invalid, "witness signature does not verify");
    }
    if !record.signature_valid() {
        return v(
            Status::Invalid,
            "instance signature on the record does not verify",
        );
    }
    let trusted = trust
        .witness
        .iter()
        .any(|w| w.did == did && valid_at(&w.valid_from, &w.valid_to, t).unwrap_or(false));
    if !trusted {
        return v(
            Status::Untrusted,
            "witness is not in the trust file for that time",
        );
    }
    v(Status::Verified, "independent witness co-signature").at(rfc3339(t), format!("witness {did}"))
}

// --- the service ---------------------------------------------------------------

pub struct WitnessService {
    key: SigningKey,
    did: String,
    allow: Vec<String>,
    log: Mutex<File>,
}

impl WitnessService {
    pub fn new(
        seed: [u8; 32],
        allow: Vec<String>,
        log_path: &str,
    ) -> Result<WitnessService, String> {
        let key = SigningKey::from_bytes(&seed);
        let did = ed25519_did_key(&key.verifying_key().to_bytes());
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let log = opts.open(log_path).map_err(|_| "cannot open witness log")?;
        Ok(WitnessService {
            key,
            did,
            allow,
            log: Mutex::new(log),
        })
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// One `POST /v1/cosign` body to a status code and reply body.
    pub fn handle(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let err = |code: u16, m: &str| (code, json!({"error": m}).to_string().into_bytes());
        if body.len() > 64 * 1024 {
            return err(413, "record too large");
        }
        let Ok(text) = std::str::from_utf8(body) else {
            return err(400, "not UTF-8");
        };
        let record = match PublicRecord::parse(text) {
            Ok(r) => r,
            Err(e) => return err(400, &e),
        };
        if !self.allow.contains(&record.signer) {
            return err(403, "signer is not on this witness's allowlist");
        }
        if !record.signature_valid() {
            return err(400, "instance signature does not verify");
        }
        let now = now();
        if parse_time(&record.time).map_or(true, |t| t > now + MAX_SKEW) {
            return err(400, "record time is in the future");
        }
        let at = rfc3339(now);
        let signature = sign_json(&self.key, &signed_body(&record, &at, &self.did));
        // Log before replying: a co-signature that was handed out is always on the list.
        let line = json!({"witnessed_at": at, "root": record.root, "signer": record.signer, "time": record.time, "signature": signature}).to_string();
        let logged = self
            .log
            .lock()
            .map(|mut f| {
                f.write_all(format!("{line}\n").as_bytes())
                    .and_then(|_| f.sync_all())
                    .is_ok()
            })
            .unwrap_or(false);
        if !logged {
            return err(500, "witness log write failed");
        }
        (200, json!({"type": COSIGN_TYPE, "witness": self.did, "witnessed_at": at, "signature": signature}).to_string().into_bytes())
    }

    /// Serve on `addr` until the process ends. Returns the bound address.
    pub fn spawn(self: Arc<Self>, addr: &str) -> Result<String, String> {
        let server = tiny_http::Server::http(addr).map_err(|_| "cannot bind witness address")?;
        let bound = server
            .server_addr()
            .to_ip()
            .map(|a| a.to_string())
            .unwrap_or_default();
        std::thread::spawn(move || {
            for mut req in server.incoming_requests() {
                let (code, body) = match (req.method(), req.url()) {
                    (tiny_http::Method::Post, "/v1/cosign") => {
                        let mut buf = Vec::new();
                        let _ = req.as_reader().take(64 * 1024 + 1).read_to_end(&mut buf);
                        self.handle(&buf)
                    }
                    (tiny_http::Method::Get, "/v1/health") => {
                        (200, json!({"witness": self.did}).to_string().into_bytes())
                    }
                    _ => (404, b"{\"error\":\"not found\"}".to_vec()),
                };
                let header =
                    tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap();
                let _ = req.respond(
                    tiny_http::Response::from_data(body)
                        .with_status_code(code)
                        .with_header(header),
                );
            }
        });
        Ok(bound)
    }
}
