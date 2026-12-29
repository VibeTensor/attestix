//! Witnesses over the C2SP tlog-witness protocol: the client sends the old
//! size, an RFC 6962 consistency proof and the new signed checkpoint to
//! `<prefix>/add-checkpoint`; the witness checks the log signature, that the
//! old size is the one it last cosigned, and the proof, persists the new size,
//! and returns a `cosignature/v1` line. Any C2SP witness (OmniWitness,
//! litewitness) works the same way once it knows the origin and log key.
//!
//! Because the log is one append-only tree per deployment, a witness detects
//! rollback and forks across ticks, not only "seen at this time".

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::journal::{Entry, Journal, State};
use crate::net::Http;
use crate::note;
use crate::provider::*;
use crate::receipt::*;
use crate::trust::{valid_at, Trust};

const MAX_BODY: usize = 64 * 1024;
const SIG_PREFIX: &str = "\u{2014} ";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    /// URL prefix; the client POSTs to `<url>/add-checkpoint`.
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
    url: String,
    http: Http,
}

impl WitnessPublisher {
    pub fn new(name: &str, cfg: WitnessConfig) -> Result<WitnessPublisher, String> {
        Http::check_url(&cfg.url, cfg.allow_private)?;
        let http = Http::new(cfg.allow_private, Duration::from_secs(cfg.timeout_secs));
        Ok(WitnessPublisher {
            name: name.into(),
            url: format!("{}/add-checkpoint", cfg.url.trim_end_matches('/')),
            http,
        })
    }

    /// The size this witness last cosigned for us, from the journal.
    fn last_size(&self, journal: &dyn Journal) -> u64 {
        journal
            .entries()
            .iter()
            .rev()
            .find(|e| e.instance == self.name && e.state == State::Final)
            .and_then(|e| e.data.get("size")?.as_u64())
            .unwrap_or(0)
    }
}

/// Signature lines from a witness reply; each must be a well-formed note signature.
fn lines(note: &str, reply: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(reply).map_err(|_| "witness reply is not UTF-8")?;
    let out: Vec<String> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if out.is_empty() || out.len() > 8 || out.iter().any(|l| !l.starts_with(SIG_PREFIX)) {
        return Err("witness reply is not cosignature lines".into());
    }
    signed_note::Note::from_bytes(format!("{note}{}\n", out.join("\n")).as_bytes())
        .map_err(|_| "witness reply is not a valid note signature")?;
    Ok(out)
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
        cp: &PublicCheckpoint,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        let key = cp.key();
        if let Some(e) = journal
            .latest(&self.name, &key)
            .filter(|e| e.state == State::Final)
        {
            return serde_json::from_value(e.data["receipt"].clone())
                .map(Outcome::Final)
                .map_err(|_| AnchorError::Permanent("journal receipt is corrupt".into()));
        }
        let mut old = self.last_size(journal);
        // A 409 tells us the size the witness holds; retry once from there.
        for _ in 0..2 {
            if old > cp.parsed_size {
                return Err(AnchorError::Permanent(format!("witness has cosigned size {old}, larger than this checkpoint: rollback or fork")));
            }
            let proof = note::consistency_proof(&cp.leaves, old as usize).ok_or_else(|| {
                AnchorError::Permanent("no consistency proof for that size".into())
            })?;
            let mut body = format!("old {old}\n");
            for h in proof {
                body.push_str(&STANDARD.encode(h));
                body.push('\n');
            }
            body.push('\n');
            body.push_str(&cp.note);
            let (code, out) = self
                .http
                .post_any(
                    &self.url,
                    "text/plain; charset=utf-8",
                    body.as_bytes(),
                    64 * 1024,
                )
                .map_err(|e| AnchorError::Retryable(format!("witness {}", e.text())))?;
            let permanent = |m: &str| Err(AnchorError::Permanent(m.into()));
            match code {
                200 => {
                    let ls = lines(&cp.note, &out).map_err(AnchorError::Permanent)?;
                    let mut proof = Map::new();
                    proof.insert("cosignatures".into(), json!(ls));
                    let receipt = Receipt::new("witness", &self.name, cp, true, proof);
                    let mut d = Map::new();
                    d.insert("size".into(), json!(cp.parsed_size));
                    d.insert("receipt".into(), serde_json::to_value(&receipt).unwrap());
                    journal
                        .record(Entry {
                            instance: self.name.clone(),
                            root: key,
                            state: State::Final,
                            at: now(),
                            data: d,
                        })
                        .map_err(AnchorError::Retryable)?;
                    return Ok(Outcome::Final(receipt));
                }
                409 => {
                    old = std::str::from_utf8(&out)
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                        .ok_or_else(|| {
                            AnchorError::Permanent("witness 409 without a size".into())
                        })?;
                }
                403 => return permanent(
                    "witness rejected the log signature (is this origin and key registered there?)",
                ),
                404 => return permanent("witness does not know this origin"),
                422 => return permanent("witness rejected the consistency proof"),
                400 => return permanent("witness rejected the request as malformed"),
                c => return Err(AnchorError::Retryable(format!("witness HTTP status {c}"))),
            }
        }
        Err(AnchorError::Retryable(
            "witness size kept changing; try next tick".into(),
        ))
    }
}

pub fn verify(r: &Receipt, note_text: &str, trust: &Trust) -> Verification {
    let v = |s, d: &str| Verification::of(r, Mode::Offline, s, d);
    let Some(ls) = r.proof.get("cosignatures").and_then(Value::as_array) else {
        return v(Status::Invalid, "witness proof has no cosignatures");
    };
    if r.proof.len() != 1 {
        return v(Status::Invalid, "witness proof has unknown fields");
    }
    let ls: Vec<&str> = ls.iter().filter_map(Value::as_str).collect();
    if ls.is_empty()
        || ls.len() > 8
        || ls
            .iter()
            .any(|l| !l.starts_with(SIG_PREFIX) || l.contains('\n'))
    {
        return v(Status::Invalid, "cosignatures are not signature lines");
    }
    let vkeys: Vec<String> = trust.witness.iter().map(|w| w.vkey.clone()).collect();
    match note::cosigned_by(&format!("{note_text}{}\n", ls.join("\n")), &vkeys) {
        Err((s, m)) => v(s, &m),
        Ok(signed) => {
            let ok = signed.iter().find(|(name, ts)| {
                trust.witness.iter().any(|w| {
                    note::parse_vkey(&w.vkey).is_ok_and(|k| &k.0 == name)
                        && valid_at(&w.valid_from, &w.valid_to, *ts as i64).unwrap_or(false)
                })
            });
            match ok {
                Some((name, ts)) => v(Status::Verified, "witness cosignature (cosignature/v1)")
                    .at(rfc3339(*ts as i64), format!("witness {name}")),
                None => v(
                    Status::Untrusted,
                    "witness key is not trusted for that time",
                ),
            }
        }
    }
}

// --- the service ---------------------------------------------------------------

pub struct WitnessService {
    key: SigningKey,
    name: String,
    logs: Vec<String>,
    state: Mutex<BTreeMap<String, (u64, [u8; 32])>>,
    state_path: String,
    log_path: String,
}

fn reply(code: u16, ct: &str, body: impl Into<Vec<u8>>) -> (u16, String, Vec<u8>) {
    (code, ct.into(), body.into())
}

impl WitnessService {
    /// `logs`: C2SP verifier keys of the logs it witnesses (key name = origin).
    pub fn new(
        seed: [u8; 32],
        name: &str,
        logs: Vec<String>,
        state_path: &str,
        log_path: &str,
    ) -> Result<WitnessService, String> {
        if !signed_note::is_key_name_valid(name) {
            return Err("witness name must not contain spaces or +".into());
        }
        let mut state = BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(state_path) {
            let v: Value =
                serde_json::from_str(&text).map_err(|_| "witness state file is corrupt")?;
            for (origin, s) in v.as_object().ok_or("witness state file is corrupt")? {
                let size = s["size"].as_u64().ok_or("witness state file is corrupt")?;
                let root = Root::from_hex(s["root"].as_str().unwrap_or(""))
                    .map_err(|_| "witness state file is corrupt")?;
                state.insert(origin.clone(), (size, root.0));
            }
        }
        Ok(WitnessService {
            key: SigningKey::from_bytes(&seed),
            name: name.into(),
            logs,
            state: Mutex::new(state),
            state_path: state_path.into(),
            log_path: log_path.into(),
        })
    }

    /// The C2SP verifier key for `seed` and `name`, without reading any state
    /// file (for keygen).
    pub fn verifier_key(seed: [u8; 32], name: &str) -> Result<String, String> {
        if !signed_note::is_key_name_valid(name) {
            return Err("witness name must not contain spaces or +".into());
        }
        let key = SigningKey::from_bytes(&seed);
        Ok(note::vkey(
            name,
            note::ALG_COSIGNATURE_V1,
            &key.verifying_key().to_bytes(),
        ))
    }

    pub fn vkey(&self) -> String {
        note::vkey(
            &self.name,
            note::ALG_COSIGNATURE_V1,
            &self.key.verifying_key().to_bytes(),
        )
    }

    fn persist(&self, state: &BTreeMap<String, (u64, [u8; 32])>) -> Result<(), String> {
        let v: Map<String, Value> = state
            .iter()
            .map(|(o, (s, r))| (o.clone(), json!({"size": s, "root": hex::encode(r)})))
            .collect();
        let tmp = format!("{}.tmp", self.state_path);
        // Flush through the handle that wrote the file: Windows refuses
        // FlushFileBuffers on a read-only handle (ERROR_ACCESS_DENIED).
        std::fs::File::create(&tmp)
            .and_then(|mut f| {
                f.write_all(Value::Object(v).to_string().as_bytes())
                    .and_then(|_| f.sync_all())
            })
            .map_err(|_| "state write failed")?;
        std::fs::rename(&tmp, &self.state_path).map_err(|_| "state write failed".into())
    }

    /// One `add-checkpoint` request body to (status, content type, body).
    pub fn handle(&self, body: &[u8]) -> (u16, String, Vec<u8>) {
        let bad = |m: &str| reply(400, "text/plain", format!("{m}\n"));
        if body.len() > MAX_BODY {
            return bad("request too large");
        }
        let Ok(text) = std::str::from_utf8(body) else {
            return bad("not UTF-8");
        };
        let Some((head, note_text)) = text.split_once("\n\n") else {
            return bad("missing blank line");
        };
        let mut it = head.split('\n');
        let size_text = it
            .next()
            .and_then(|l| l.strip_prefix("old "))
            .filter(|n| n.len() == 1 || !n.starts_with('0'));
        let Some(old) = size_text.and_then(|n| n.parse::<u64>().ok()) else {
            return bad("first line must be old <size>");
        };
        let mut proof = Vec::new();
        for l in it {
            match STANDARD
                .decode(l)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            {
                Some(h) if proof.len() < 64 => proof.push(h),
                _ => return bad("bad consistency proof line"),
            }
        }
        let parsed = match note::parse(note_text) {
            Ok((_, p)) => p,
            Err(_) => return bad("malformed checkpoint"),
        };
        if !self
            .logs
            .iter()
            .any(|v| note::parse_vkey(v).is_ok_and(|k| k.0 == parsed.origin))
        {
            return reply(404, "text/plain", "unknown log\n");
        }
        if note::check(note_text, &self.logs).is_err() {
            return reply(403, "text/plain", "log signature does not verify\n");
        }
        let Ok(mut state) = self.state.lock() else {
            return reply(500, "text/plain", "state lock\n");
        };
        let (size, root) = state.get(&parsed.origin).copied().unwrap_or((0, [0u8; 32]));
        if old != size {
            return reply(409, "text/x.tlog.size", format!("{size}\n"));
        }
        if parsed.size < old {
            return bad("checkpoint is smaller than the old size");
        }
        if !note::consistent(old, &root, parsed.size, &parsed.root, &proof) {
            return reply(422, "text/plain", "consistency proof does not verify\n");
        }
        // Persist the new size before handing out a cosignature for it.
        let mut next = state.clone();
        next.insert(parsed.origin.clone(), (parsed.size, parsed.root));
        let ts = now().max(0) as u64;
        let line = match note::cosign(&self.key, &self.name, &parsed.text, ts) {
            Ok(l) => l,
            Err(_) => return reply(500, "text/plain", "signing failed\n"),
        };
        let entry = json!({"origin": parsed.origin, "size": parsed.size, "root": hex::encode(parsed.root), "time": ts}).to_string();
        let logged = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .and_then(|mut f| {
                f.write_all(format!("{entry}\n").as_bytes())
                    .and_then(|_| f.sync_all())
            });
        if logged.is_err() || self.persist(&next).is_err() {
            return reply(500, "text/plain", "state write failed\n");
        }
        *state = next;
        reply(200, "text/x.tlog.cosignature", line)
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
                let (code, ct, body) = match (req.method(), req.url()) {
                    (tiny_http::Method::Post, u) if u.ends_with("/add-checkpoint") => {
                        let mut buf = Vec::new();
                        let _ = req
                            .as_reader()
                            .take(MAX_BODY as u64 + 1)
                            .read_to_end(&mut buf);
                        self.handle(&buf)
                    }
                    (tiny_http::Method::Get, u) if u.ends_with("/health") => {
                        reply(200, "text/plain", format!("{}\n", self.vkey()))
                    }
                    _ => reply(404, "text/plain", "not found\n"),
                };
                let header = tiny_http::Header::from_bytes("Content-Type", ct.as_bytes()).unwrap();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_state_file_is_still_refused() {
        // A serving witness must not start from an emptied state file: that
        // would let it accept a checkpoint older than one it already cosigned.
        let dir = std::env::temp_dir().join(format!("atx-witness-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("w.state");
        std::fs::write(&state, "").unwrap();
        let state = state.to_string_lossy().into_owned();
        assert!(
            WitnessService::new([7u8; 32], "witness.test", vec![], &state, "unused.log").is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn state_is_replaced_and_reloaded() {
        let dir = std::env::temp_dir().join(format!("atx-witness-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("w.state").to_string_lossy().into_owned();
        let log = dir.join("w.log").to_string_lossy().into_owned();
        let w = WitnessService::new([7u8; 32], "witness.test", vec![], &state, &log).unwrap();
        for size in [1u64, 2] {
            let mut m = BTreeMap::new();
            m.insert("origin.test".to_string(), (size, [size as u8; 32]));
            w.persist(&m)
                .expect("persist works on every platform, twice");
        }
        let again = WitnessService::new([7u8; 32], "witness.test", vec![], &state, &log).unwrap();
        assert_eq!(
            again.state.lock().unwrap().get("origin.test"),
            Some(&(2, [2u8; 32]))
        );
        assert!(!std::path::Path::new(&format!("{state}.tmp")).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
