//! Provider conformance (design section 12), against local infrastructure only:
//! Anvil with AnchorLog and EAS, an OpenSSL test TSA, the witness service in
//! process, a Key Vault stub. No real funds. Run `tests/infra/setup.sh` first;
//! tests that need missing infrastructure say so and skip.

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use attestix_anchor::journal::{Entry, FileJournal, Journal, MemJournal, State};
use attestix_anchor::provider::*;
use attestix_anchor::receipt::*;
use attestix_anchor::signer::address_of;
use attestix_anchor::trust::Trust;
use attestix_anchor::witness::WitnessService;
use attestix_anchor::{build, evm, note, publish_json, rfc3161, verify, verify_text};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

macro_rules! need {
    ($($k:literal),*) => {{
        $(if std::env::var($k).is_err() { use std::io::Write; let _ = writeln!(std::io::stderr(), "SKIPPED (reported ok, did not run): {} not set; use tests/infra/run.sh", $k); return; })*
    }};
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap()
}

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).unwrap();
    b
}

fn tmp(name: &str) -> String {
    let d = std::env::temp_dir().join(format!(
        "atx-conf-{}-{}-{}",
        std::process::id(),
        name,
        hex::encode(&rand32()[..4])
    ));
    d.to_string_lossy().into_owned()
}

/// One test log key and origin for the process; each `Log` has its own leaves.
fn log_key() -> &'static SigningKey {
    static K: std::sync::OnceLock<SigningKey> = std::sync::OnceLock::new();
    K.get_or_init(|| SigningKey::from_bytes(&rand32()))
}

const ORIGIN: &str = "attestix.test/deployment";

fn log_vkey() -> String {
    note::vkey(
        ORIGIN,
        note::ALG_ED25519,
        &log_key().verifying_key().to_bytes(),
    )
}

/// The deployment log: each `tick()` appends a fresh salted tick root and
/// returns the newly signed checkpoint.
struct Log {
    leaves: Mutex<Vec<[u8; 32]>>,
}

impl Log {
    fn new() -> Log {
        Log {
            leaves: Mutex::new(Vec::new()),
        }
    }
    fn tick(&self) -> PublicCheckpoint {
        let mut ls = self.leaves.lock().unwrap();
        ls.push(rand32());
        let body = note::body(ORIGIN, ls.len() as u64, note::root_of(&ls)).unwrap();
        let sig = ed25519_dalek::Signer::sign(log_key(), &body);
        let n = note::signed(
            &body,
            &log_key().verifying_key().to_bytes(),
            &sig.to_bytes(),
        )
        .unwrap();
        PublicCheckpoint::new(n, ls.len() as u64 - 1, ls.clone()).unwrap()
    }
}

fn rpc(url: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp = ureq::post(url)
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
        .unwrap();
    let v: Value = serde_json::from_reader(resp.into_reader()).unwrap();
    assert!(v.get("error").is_none(), "{method}: {v}");
    v["result"].clone()
}

fn tx_count(url: &str, addr: &str) -> u64 {
    u64::from_str_radix(
        rpc(url, "eth_getTransactionCount", json!([addr, "latest"]))
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

/// A fresh funded test key per test, so parallel tests never share a nonce.
fn evm_key(url: &str) -> (String, String) {
    let seed = rand32();
    let key = k256::ecdsa::SigningKey::from_slice(&seed).unwrap();
    let addr = format!("0x{}", hex::encode(address_of(key.verifying_key())));
    let path = tmp("key");
    std::fs::write(&path, hex::encode(seed)).unwrap();
    rpc(
        url,
        "anvil_setBalance",
        json!([addr, "0x56BC75E2D63100000"]),
    );
    (path, addr)
}

/// Trust with the test log key added (unless the test sets `log` itself).
fn trust(mut v: Value) -> Trust {
    if v.get("log").is_none() {
        v["log"] = json!([{"vkey": log_vkey()}]);
    }
    Trust::parse(&v.to_string()).unwrap()
}

/// Forwards every request to `target` (path dropped), records bodies, and can
/// swallow the answer to the next eth_sendRawTransaction or eth_sendUserOperation
/// (a timeout after submit).
struct Proxy {
    url: String,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    stall_send: Arc<AtomicBool>,
    /// If set, the answer to eth_supportedEntryPoints (a bundler offering other versions).
    entry_points: Arc<Mutex<Option<Value>>>,
}

fn proxy(target: String) -> Proxy {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stall = Arc::new(AtomicBool::new(false));
    let eps = Arc::new(Mutex::new(None::<Value>));
    let (s2, st2, e2) = (seen.clone(), stall.clone(), eps.clone());
    std::thread::spawn(move || {
        for mut req in server.incoming_requests() {
            let mut body = Vec::new();
            req.as_reader().read_to_end(&mut body).unwrap();
            s2.lock().unwrap().push(body.clone());
            let ask = String::from_utf8_lossy(&body).contains("eth_supportedEntryPoints");
            if let Some(v) = e2.lock().unwrap().clone().filter(|_| ask) {
                let out = json!({"jsonrpc": "2.0", "id": 1, "result": v}).to_string();
                let _ = req.respond(tiny_http::Response::from_string(out));
                continue;
            }
            let ct = req
                .headers()
                .iter()
                .find(|h| h.field.equiv("Content-Type"))
                .map(|h| h.value.to_string())
                .unwrap_or_else(|| "application/json".into());
            let (code, out) = match ureq::post(&target)
                .set("Content-Type", &ct)
                .send_bytes(&body)
            {
                Ok(r) | Err(ureq::Error::Status(_, r)) => {
                    let code = r.status();
                    let mut b = Vec::new();
                    r.into_reader().read_to_end(&mut b).unwrap();
                    (code, b)
                }
                Err(_) => (502, vec![]),
            };
            if st2.load(Ordering::SeqCst)
                && ["eth_sendRawTransaction", "eth_sendUserOperation"]
                    .iter()
                    .any(|m| String::from_utf8_lossy(&body).contains(m))
            {
                st2.store(false, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
            let _ = req.respond(tiny_http::Response::from_data(out).with_status_code(code));
        }
    });
    Proxy {
        url,
        seen,
        stall_send: stall,
        entry_points: eps,
    }
}

fn bump(c: char) -> char {
    match c {
        '0'..='8' | 'a'..='y' | 'A'..='Y' => (c as u8 + 1) as char,
        '9' => '0',
        'z' => 'a',
        'Z' => 'A',
        _ => 'x',
    }
}

fn mutate(v: &Value) -> Value {
    match v {
        Value::String(s) => {
            let mut c: Vec<char> = s.chars().collect();
            let i = c.len() / 2;
            c[i] = bump(c[i]);
            Value::String(c.into_iter().collect())
        }
        Value::Number(n) => json!(n.as_u64().unwrap() + 1),
        Value::Array(a) => Value::Array(
            a.iter()
                .enumerate()
                .map(|(i, x)| if i == 0 { mutate(x) } else { x.clone() })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Checks 1, 2, 3, 10 and 11 for any provider: round trip, Verified, wrong
/// root, every proof field changed, wrong and missing trust, duplicate keys,
/// oversize, and verification with no writer config at all.
fn conformance(r: &Receipt, good: &Trust, wrong: &Trust, offline: bool) {
    let text = r.to_json();
    assert_eq!(&Receipt::parse(&text).unwrap(), r, "JSON round trip");
    let root = Root::from_hex(&r.root).unwrap();
    let v = verify(r, &root, good, offline);
    assert_eq!(v.status, Status::Verified, "{}: {}", r.provider, v.detail);
    assert!(v.proven_time.is_some() && v.time_source.is_some());
    assert_eq!(
        verify_text(&text, &r.root, good, offline).status,
        Status::Verified,
        "from text, no config"
    );
    assert_ne!(
        verify(r, &Root([0x11; 32]), good, offline).status,
        Status::Verified,
        "wrong root"
    );
    for k in r.proof.keys() {
        let mut t = r.clone();
        t.proof.insert(k.clone(), mutate(&r.proof[k]));
        let v = verify(&t, &root, good, offline);
        assert_ne!(
            v.status,
            Status::Verified,
            "{}: changed proof.{k} still verifies",
            r.provider
        );
    }
    let mut extra = r.clone();
    extra.proof.insert("x".into(), json!(1));
    assert_ne!(
        verify(&extra, &root, good, offline).status,
        Status::Verified,
        "unknown proof field"
    );
    // The checkpoint and the inclusion proof are bound too.
    if let (Some(cp), Some(inc)) = (&r.checkpoint, &r.inclusion) {
        let mut t = r.clone();
        let size = format!("\n{}\n", inc.index + 1);
        t.checkpoint = Some(cp.replacen(&size, &format!("\n{}\n", inc.index + 2), 1));
        assert_ne!(
            verify(&t, &root, good, offline).status,
            Status::Verified,
            "changed checkpoint size"
        );
        let mut t = r.clone();
        t.inclusion.as_mut().unwrap().index += 1;
        assert_ne!(
            verify(&t, &root, good, offline).status,
            Status::Verified,
            "changed inclusion index"
        );
        let mut t = r.clone();
        t.checkpoint = None;
        t.inclusion = None;
        assert_ne!(
            verify(&t, &root, good, offline).status,
            Status::Verified,
            "no checkpoint"
        );
        let untrusted_log = Trust {
            log: vec![],
            ..good.clone()
        };
        assert_eq!(
            verify(r, &root, &untrusted_log, offline).status,
            Status::Untrusted,
            "log key not trusted"
        );
    }
    let w = verify(r, &root, wrong, offline);
    assert_eq!(
        w.status,
        Status::Untrusted,
        "wrong trust anchor: {}",
        w.detail
    );
    assert_eq!(
        verify(r, &root, &Trust::default(), offline).status,
        Status::Untrusted,
        "missing trust anchor"
    );
    let dup = text.replacen("\"provider\":", "\"provider\":\"x\",\"provider\":", 1);
    assert!(Receipt::parse(&dup).unwrap_err().contains("duplicate"));
    assert_eq!(
        verify_text(&dup, &r.root, good, offline).status,
        Status::Invalid
    );
    let big = text.replacen(
        "\"created\":\"",
        &format!("\"created\":\"{}", "9".repeat(MAX_STRING + 1)),
        1,
    );
    assert_eq!(
        verify_text(&big, &r.root, good, offline).status,
        Status::Invalid,
        "oversized field"
    );
    let mut v2 = r.clone();
    v2.provider_version = 2;
    assert!(
        Receipt::parse(&v2.to_json()).is_err(),
        "unknown major version"
    );
}

fn no_secret(haystack: &str, secrets: &[&str]) {
    for s in secrets {
        assert!(!haystack.contains(s), "secret or URL leaked: {s}");
    }
}

// --- none ----------------------------------------------------------------------

#[test]
fn none_is_never_verified() {
    let log = Log::new();
    let rec = log.tick();
    let out = publish_json(
        "off",
        &json!({"type": "none"}),
        &rec,
        &mut MemJournal::default(),
    );
    let r: Receipt = serde_json::from_value(out["receipt"].clone()).unwrap();
    let v = verify(&r, &rec.leaf, &Trust::default(), true);
    assert_eq!(
        (v.status, v.detail.as_str()),
        (Status::Unsupported, "not anchored")
    );
    assert!(build("off", &json!({"type": "none", "x": 1})).is_err());
    assert!(build("x", &json!({"type": "carrier-pigeon"}))
        .err()
        .unwrap()
        .contains("unknown provider type"));
    assert!(build(
        "x",
        &json!({"type": "witness", "url": "https://w", "extra": 1})
    )
    .err()
    .unwrap()
    .contains("unknown field"));
}

// --- witness ---------------------------------------------------------------------

/// A real witness service in process for the test log. Returns (prefix URL, vkey, state path).
fn witness() -> (String, String, String) {
    let state = tmp("wstate");
    let svc = Arc::new(
        WitnessService::new(
            rand32(),
            "witness.test",
            vec![log_vkey()],
            &state,
            &tmp("wlog"),
        )
        .unwrap(),
    );
    let vkey = svc.vkey();
    let addr = svc.spawn("127.0.0.1:0").unwrap();
    (format!("http://{addr}/v1"), vkey, state)
}

fn wcfg(url: &str) -> Value {
    json!({"type": "witness", "url": url, "allow_private": true, "timeout_secs": 5})
}

#[test]
fn witness_conformance() {
    let log = Log::new();
    let (url, wkey, state) = witness();
    let p = proxy(format!("{url}/add-checkpoint"));
    let cfg = wcfg(&p.url);
    let rec = log.tick();
    let mut j = MemJournal::default();
    let out = publish_json("office", &cfg, &rec, &mut j);
    assert_eq!(out["ok"], true, "{out}");
    let r: Receipt = serde_json::from_value(out["receipt"].clone()).unwrap();
    let good = trust(json!({"witness": [{"vkey": wkey}]}));
    let (_, other, _) = witness();
    conformance(
        &r,
        &good,
        &trust(json!({"witness": [{"vkey": other}]})),
        true,
    );
    // An expired witness key window gives Untrusted, not Verified.
    let old = trust(json!({"witness": [{"vkey": wkey, "valid_to": "2020-01-01"}]}));
    assert_eq!(verify(&r, &rec.leaf, &old, true).status, Status::Untrusted);
    // 8: the witness saw "old N", proof hashes and the public checkpoint only.
    let body = String::from_utf8(p.seen.lock().unwrap()[0].clone()).unwrap();
    assert_eq!(body, format!("old 0\n\n{}", rec.note));
    // The next ticks are appended with a consistency proof from the size it holds.
    for _ in 0..3 {
        let next = log.tick();
        assert_eq!(publish_json("office", &cfg, &next, &mut j)["ok"], true);
    }
    let last = String::from_utf8(p.seen.lock().unwrap().last().unwrap().clone()).unwrap();
    assert!(
        last.starts_with("old 3\n") && last.lines().nth(1).unwrap().len() == 44,
        "{last}"
    );
    assert!(std::fs::read_to_string(&state)
        .unwrap()
        .contains("\"size\":4"));
    // A client that lost its journal gets 409 with the witness's size and retries.
    let next = log.tick();
    let out = publish_json("office", &cfg, &next, &mut MemJournal::default());
    assert_eq!(out["ok"], true, "409 retry: {out}");
    // A fork (same origin and key, different history) is refused: rollback or split view.
    let fork = Log::new();
    for _ in 0..6 {
        fork.tick();
    }
    let out = publish_json("office", &cfg, &fork.tick(), &mut MemJournal::default());
    assert_eq!(out["error"], "permanent", "{out}");
    assert!(
        out["detail"].as_str().unwrap().contains("consistency"),
        "{out}"
    );
    // A smaller tree than the witness holds is a rollback.
    let short = Log::new();
    let out = publish_json("office", &cfg, &short.tick(), &mut MemJournal::default());
    assert!(
        out["detail"].as_str().unwrap().contains("rollback")
            || out["detail"].as_str().unwrap().contains("consistency"),
        "{out}"
    );
    // A log the witness does not know, or a checkpoint signed by another key: refused.
    let (url2, _, _) = witness();
    let stranger = SigningKey::from_bytes(&rand32());
    let body = note::body("attestix.test/other", 1, note::root_of(&[[1u8; 32]])).unwrap();
    let n = note::signed(
        &body,
        &stranger.verifying_key().to_bytes(),
        &ed25519_dalek::Signer::sign(&stranger, &body).to_bytes(),
    )
    .unwrap();
    let cp = PublicCheckpoint::new(n, 0, vec![[1u8; 32]]).unwrap();
    assert!(
        publish_json("w", &wcfg(&url2), &cp, &mut MemJournal::default())["detail"]
            .as_str()
            .unwrap()
            .contains("origin")
    );
    let body = note::body(ORIGIN, 1, note::root_of(&[[1u8; 32]])).unwrap();
    let n = note::signed(
        &body,
        &stranger.verifying_key().to_bytes(),
        &ed25519_dalek::Signer::sign(&stranger, &body).to_bytes(),
    )
    .unwrap();
    let cp = PublicCheckpoint::new(n, 0, vec![[1u8; 32]]).unwrap();
    assert!(
        publish_json("w", &wcfg(&url2), &cp, &mut MemJournal::default())["detail"]
            .as_str()
            .unwrap()
            .contains("signature")
    );
    // Witness down: retryable, and no URL in the error.
    let down = json!({"type": "witness", "url": "http://127.0.0.1:9/v1?token=SECRETWIT", "allow_private": true, "timeout_secs": 2});
    let out = publish_json("office", &down, &rec, &mut MemJournal::default());
    assert_eq!(out["error"], "retryable");
    no_secret(&out.to_string(), &["SECRETWIT", "127.0.0.1"]);
    // Without allow_private the guard refuses loopback and plain http.
    assert!(build("w", &json!({"type": "witness", "url": url})).is_err());
    let guarded = json!({"type": "witness", "url": "https://127.0.0.1:1/v1", "timeout_secs": 2});
    assert_eq!(
        publish_json("w", &guarded, &rec, &mut MemJournal::default())["error"],
        "retryable"
    );
}

// --- RFC 3161 ----------------------------------------------------------------------

fn tsa_trust(var: &str) -> Trust {
    trust(json!({"rfc3161": [{"roots": [std::fs::read_to_string(env(var)).unwrap()]}]}))
}

fn raw_receipt(path: &str, rec: &PublicCheckpoint) -> Receipt {
    let nonce = rfc3161::new_nonce();
    let req = rfc3161::request(&rec.digest, &nonce);
    let mut out = Vec::new();
    ureq::post(&format!("{}/{path}", env("TSA_URL")))
        .set("Content-Type", "application/timestamp-query")
        .send_bytes(&req)
        .unwrap()
        .into_reader()
        .read_to_end(&mut out)
        .unwrap();
    let token = rfc3161::token_from_reply(&out).unwrap();
    let mut proof = serde_json::Map::new();
    use base64::Engine;
    proof.insert(
        "token".into(),
        json!(base64::engine::general_purpose::STANDARD.encode(&token)),
    );
    proof.insert("nonce".into(), json!(hex::encode(nonce)));
    proof.insert("policy".into(), json!("1.2.3.4.1"));
    proof.insert("gen_time".into(), json!(rfc3339(now())));
    Receipt::new("rfc3161", "tsa", rec, true, proof)
}

#[test]
fn rfc3161_conformance() {
    need!("TSA_URL", "TSA_ROOT", "OTHER_ROOT");
    let log = Log::new();
    let p = proxy(format!("{}/good", env("TSA_URL")));
    let cfg = json!({"type": "rfc3161", "url": p.url, "allow_private": true});
    let rec = log.tick();
    let jpath = tmp("tsa-journal");
    let mut j = FileJournal::open(&jpath).unwrap();
    let out = publish_json("tsa", &cfg, &rec, &mut j);
    assert_eq!(out["ok"], true, "{out}");
    let r: Receipt = serde_json::from_value(out["receipt"].clone()).unwrap();
    conformance(&r, &tsa_trust("TSA_ROOT"), &tsa_trust("OTHER_ROOT"), true);
    let v = verify(&r, &rec.leaf, &tsa_trust("TSA_ROOT"), true);
    assert_eq!(v.mode, Mode::Offline);
    // 8: the TSA saw a 77-byte request: the root as imprint and a nonce, nothing else.
    let seen = p.seen.lock().unwrap().clone();
    assert_eq!(seen[0].len(), 77);
    assert_eq!(
        &seen[0][24..56],
        &rec.digest,
        "the imprint is the checkpoint digest"
    );
    // Publishing the same root again returns the journalled receipt without a new request.
    let again = publish_json("tsa", &cfg, &rec, &mut FileJournal::open(&jpath).unwrap());
    assert_eq!(again["receipt"], out["receipt"]);
    assert_eq!(p.seen.lock().unwrap().len(), 1);
    // Wrong nonce from the TSA: refused at publish.
    let bad = json!({"type": "rfc3161", "url": format!("{}/badnonce", env("TSA_URL")), "allow_private": true});
    let out = publish_json("tsa", &bad, &log.tick(), &mut MemJournal::default());
    assert!(out["detail"].as_str().unwrap().contains("nonce"), "{out}");
    // Wrong EKU: refused at publish, and Invalid at verify.
    let weku = json!({"type": "rfc3161", "url": format!("{}/wrongeku", env("TSA_URL")), "allow_private": true});
    let out = publish_json("tsa", &weku, &log.tick(), &mut MemJournal::default());
    assert!(out["detail"].as_str().unwrap().contains("EKU"), "{out}");
    let r = raw_receipt("wrongeku", &rec);
    let v = verify(&r, &rec.leaf, &tsa_trust("TSA_ROOT"), true);
    assert_eq!(v.status, Status::Invalid, "{}", v.detail);
    // Expired TSA certificate at genTime: Invalid.
    let r = raw_receipt("expired", &rec);
    let v = verify(&r, &rec.leaf, &tsa_trust("TSA_ROOT"), true);
    assert_eq!(v.status, Status::Invalid, "{}", v.detail);
    assert!(
        v.detail.contains("Expired") || v.detail.contains("expired"),
        "{}",
        v.detail
    );
    // 7: crash after journalling the request; the retry sends the same nonce.
    let rec2 = log.tick();
    let mut crash = Crash::new(State::Prepared);
    let first = publish_json("tsa", &cfg, &rec2, &mut crash);
    assert_eq!(first["error"], "retryable");
    let nonce = crash.inner.entries[0].data["nonce"].clone();
    let out = publish_json("tsa", &cfg, &rec2, &mut crash.inner);
    assert_eq!(out["receipt"]["proof"]["nonce"], nonce);
    // TSA down: retryable.
    let down = json!({"type": "rfc3161", "url": "http://127.0.0.1:9/tsr", "allow_private": true, "timeout_secs": 2});
    assert_eq!(
        publish_json("tsa", &down, &rec, &mut MemJournal::default())["error"],
        "retryable"
    );
}

/// Writes the entry, then fails once on `on`: a crash right after that journal state.
struct Crash {
    inner: MemJournal,
    on: State,
    armed: bool,
}

impl Crash {
    fn new(on: State) -> Crash {
        Crash {
            inner: MemJournal::default(),
            on,
            armed: true,
        }
    }
}

impl Journal for Crash {
    fn record(&mut self, e: Entry) -> Result<(), String> {
        let hit = self.armed && e.state == self.on;
        self.inner.record(e)?;
        if hit {
            self.armed = false;
            return Err("simulated crash".into());
        }
        Ok(())
    }
    fn entries(&self) -> &[Entry] {
        self.inner.entries()
    }
}

// --- EVM -------------------------------------------------------------------------

fn evm_cfg(url: &str, key: &str, extra: Value) -> Value {
    let mut c = json!({"type": "evm", "chain_id": 31337, "rpc_url": url, "signer": format!("keyfile:{key}"), "allow_private": true,
                       "confirmations": 0, "timeout_secs": 5, "receipt_wait_secs": 10});
    c.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    c
}

fn evm_trust(url: &str, attester: &str, extra: Value) -> Trust {
    let mut c = json!({"chain_id": 31337, "rpc_url": url, "allow_private": true, "confirmations": 0, "attesters": [{"address": attester}]});
    c.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    trust(json!({"evm": [c]}))
}

fn published(out: &Value) -> Receipt {
    assert_eq!(out["ok"], true, "{out}");
    serde_json::from_value(out["receipt"].clone()).unwrap()
}

#[test]
fn evm_calldata_conformance() {
    need!("ANVIL_URL");
    let a = env("ANVIL_URL");
    let (key, addr) = evm_key(&a);
    // The RPC URL carries a fake API key in its path; it must never leak.
    let p = proxy(a.clone());
    let url = format!("{}/v1/SECRETRPCKEY", p.url);
    let log = Log::new();
    let rec = log.tick();
    let jpath = tmp("evm-journal");
    let mut j = FileJournal::open(&jpath).unwrap();
    let r = published(&publish_json(
        "base",
        &evm_cfg(&url, &key, json!({})),
        &rec,
        &mut j,
    ));
    assert_eq!(
        (r.status.as_str(), r.proof["mode"].as_str()),
        ("final", Some("calldata"))
    );
    let (_, other) = evm_key(&a);
    conformance(
        &r,
        &evm_trust(&a, &addr, json!({})),
        &evm_trust(&a, &other, json!({})),
        false,
    );
    // EVM is online only: offline gives Unavailable; a down RPC gives Unavailable, never Invalid.
    let root = rec.leaf;
    assert_eq!(
        verify(&r, &root, &evm_trust(&a, &addr, json!({})), true).status,
        Status::Unavailable
    );
    assert_eq!(
        verify(
            &r,
            &root,
            &evm_trust("http://127.0.0.1:9", &addr, json!({})),
            false
        )
        .status,
        Status::Unavailable
    );
    // Attester rotation: a key valid only before this block is not trusted for it.
    let rotated = evm_trust(
        &a,
        &addr,
        json!({"attesters": [{"address": addr, "valid_to": "2020-01-01"}]}),
    );
    assert_eq!(verify(&r, &root, &rotated, false).status, Status::Untrusted);
    // 8: the only transaction data on the wire is "ATX1" || checkpoint digest.
    let sent: Vec<String> = p
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .filter(|b| b.contains("eth_sendRawTransaction"))
        .collect();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains(&format!(
        "{}{}",
        hex::encode(b"ATX1"),
        hex::encode(rec.digest)
    )));
    // 9: no RPC URL or key in receipts, journal or errors.
    let key_hex = std::fs::read_to_string(&key).unwrap();
    let journal_text = std::fs::read_to_string(&jpath).unwrap();
    for text in [r.to_json(), journal_text.clone()] {
        no_secret(&text, &["SECRETRPCKEY", &p.url, &key_hex, "http"]);
    }
    let dead = publish_json(
        "base",
        &evm_cfg("http://127.0.0.1:9/v1/SECRETRPCKEY", &key, json!({})),
        &log.tick(),
        &mut MemJournal::default(),
    );
    assert_eq!(dead["error"], "retryable");
    no_secret(&dead.to_string(), &["SECRETRPCKEY", "127.0.0.1", &key_hex]);
    let d = build("base", &evm_cfg(&url, &key, json!({})))
        .unwrap()
        .describe();
    no_secret(
        &serde_json::to_string(&d).unwrap(),
        &["SECRETRPCKEY", &p.url],
    );
    // Publishing the same root again reuses the journal: no second transaction.
    let n = tx_count(&a, &addr);
    let again = published(&publish_json(
        "base",
        &evm_cfg(&url, &key, json!({})),
        &rec,
        &mut FileJournal::open(&jpath).unwrap(),
    ));
    assert_eq!(
        (again.proof["tx_hash"].clone(), tx_count(&a, &addr)),
        (r.proof["tx_hash"].clone(), n)
    );
}

#[test]
fn evm_timeout_after_submit_sends_one_transaction() {
    need!("ANVIL_URL");
    let a = env("ANVIL_URL");
    let (key, addr) = evm_key(&a);
    let p = proxy(a.clone());
    let cfg = evm_cfg(&p.url, &key, json!({"timeout_secs": 2}));
    let log = Log::new();
    let rec = log.tick();
    let mut j = MemJournal::default();
    p.stall_send.store(true, Ordering::SeqCst);
    let first = publish_json("base", &cfg, &rec, &mut j);
    assert_eq!(first["error"], "unknown", "{first}");
    assert_eq!(j.entries.last().unwrap().state, State::Submitted);
    let r = published(&publish_json("base", &cfg, &rec, &mut j));
    assert_eq!(r.status, "final");
    assert_eq!(
        tx_count(&a, &addr),
        1,
        "a timeout after submit must not create a second anchor"
    );
}

#[test]
fn evm_crash_at_each_journal_state_resumes() {
    need!("ANVIL_URL");
    let a = env("ANVIL_URL");
    for state in [
        State::Prepared,
        State::Submitted,
        State::Pending,
        State::Final,
    ] {
        let (key, addr) = evm_key(&a);
        let confirmations = if state == State::Pending { 1000 } else { 0 };
        let cfg = evm_cfg(&a, &key, json!({"confirmations": confirmations}));
        let log = Log::new();
        let rec = log.tick();
        let mut crash = Crash::new(state);
        let first = publish_json("base", &cfg, &rec, &mut crash);
        assert_eq!(first["ok"], false, "{state:?}: {first}");
        let mut out = publish_json("base", &cfg, &rec, &mut crash.inner);
        if state == State::Pending {
            assert_eq!(out["status"], "pending", "{out}");
            rpc(&a, "anvil_mine", json!([1000]));
            out = publish_json("base", &cfg, &rec, &mut crash.inner);
        }
        assert_eq!(published(&out).status, "final", "{state:?}");
        assert_eq!(tx_count(&a, &addr), 1, "{state:?}: exactly one anchor");
    }
}

#[test]
fn evm_contract_and_eas_modes() {
    need!("ANVIL_URL", "ANCHOR_LOG", "EAS_ADDR");
    let a = env("ANVIL_URL");
    let (key, addr) = evm_key(&a);
    let log = Log::new();
    let anchor_log = env("ANCHOR_LOG");
    let rec = log.tick();
    let r = published(&publish_json(
        "base",
        &evm_cfg(
            &a,
            &key,
            json!({"mode": "contract", "contract": anchor_log}),
        ),
        &rec,
        &mut MemJournal::default(),
    ));
    let good = evm_trust(&a, &addr, json!({"anchor_log": [anchor_log]}));
    conformance(&r, &good, &evm_trust(&a, &addr, json!({})), false);

    let eas = env("EAS_ADDR");
    let schema = format!(
        "0x{}",
        hex::encode(evm::eas_schema_uid(evm::LEGACY_SCHEMA, &[0u8; 20], true))
    );
    let rec = log.tick();
    let cfg = evm_cfg(
        &a,
        &key,
        json!({"mode": "eas", "contract": eas, "schema_uid": schema}),
    );
    let r = published(&publish_json(
        "base-eas",
        &cfg,
        &rec,
        &mut MemJournal::default(),
    ));
    assert!(r.proof["attestation_uid"].as_str().unwrap().len() == 66);
    let good = evm_trust(
        &a,
        &addr,
        json!({"eas": [{"contract": eas, "schema_uid": schema}]}),
    );
    let wrong = evm_trust(
        &a,
        &addr,
        json!({"eas": [{"contract": eas, "schema_uid": format!("0x{}", "00".repeat(32))}]}),
    );
    conformance(&r, &good, &wrong, false);

    // Legacy anchors.json entry: tx_hash stored without 0x; and a uid alone.
    let entry = json!({"artifact_hash": hex::encode(rec.digest), "attestation_uid": r.proof["attestation_uid"], "chain_id": 31337, "eas_contract": eas,
                       "tx_hash": r.proof["tx_hash"].as_str().unwrap().trim_start_matches("0x"), "attester": addr, "schema_uid": schema,
                       "block_number": r.proof["block_number"], "anchored_at": "2026-12-28T00:00:00+00:00"});
    let legacy = evm::legacy_receipt(&entry).unwrap();
    let v = verify(&legacy, &Root(rec.digest), &good, false);
    assert_eq!(v.status, Status::Verified, "{}", v.detail);
    assert!(v.detail.contains("ids in clear"));
    let uid_only = evm::legacy_receipt(&json!({"artifact_hash": hex::encode(rec.digest), "attestation_uid": r.proof["attestation_uid"], "chain_id": 31337, "eas_contract": eas})).unwrap();
    assert_eq!(
        verify(&uid_only, &Root(rec.digest), &good, false).status,
        Status::Verified
    );
    assert_eq!(
        verify(&uid_only, &Root(rec.digest), &wrong, false).status,
        Status::Untrusted
    );
    assert_eq!(
        verify(&uid_only, &Root([7; 32]), &good, false).status,
        Status::Invalid
    );
}

#[test]
fn evm_budgets_fee_spike_reorg_finality_and_chain_id() {
    need!("ANVIL_URL_SIDE", "ANVIL_URL_1337");
    let a = env("ANVIL_URL_SIDE");
    let (key, addr) = evm_key(&a);
    let log = Log::new();
    // Budgets: anchors per day, and worst-case fee per day.
    let mut j = MemJournal::default();
    let cfg = evm_cfg(&a, &key, json!({"max_anchors_per_day": 1}));
    published(&publish_json("base", &cfg, &log.tick(), &mut j));
    assert_eq!(
        publish_json("base", &cfg, &log.tick(), &mut j)["error"],
        "budget_exceeded"
    );
    let tight = evm_cfg(&a, &key, json!({"max_fee_per_day_wei": "1000"}));
    assert_eq!(
        publish_json("base", &tight, &log.tick(), &mut MemJournal::default())["error"],
        "budget_exceeded"
    );
    // Fee spike above the per-gas cap: skipped this tick, nothing sent.
    let n = tx_count(&a, &addr);
    rpc(
        &a,
        "anvil_setNextBlockBaseFeePerGas",
        json!(["0x2540BE400000"]),
    );
    rpc(&a, "evm_mine", json!([]));
    let capped = evm_cfg(&a, &key, json!({"max_fee_per_gas_wei": "100000000000"}));
    let out = publish_json("base", &capped, &log.tick(), &mut MemJournal::default());
    assert_eq!(out["error"], "retryable", "{out}");
    assert_eq!(tx_count(&a, &addr), n);
    rpc(&a, "anvil_setNextBlockBaseFeePerGas", json!(["0x3B9ACA00"]));
    rpc(&a, "evm_mine", json!([]));

    // Finality: pending under 3 confirmations; reorged out, then resent with the same bytes.
    let rec = log.tick();
    let cfg = evm_cfg(&a, &key, json!({"confirmations": 3}));
    let snap = rpc(&a, "evm_snapshot", json!([]));
    let mut j = MemJournal::default();
    let pending = published(&publish_json("base", &cfg, &rec, &mut j));
    assert_eq!(pending.status, "pending");
    let t3 = evm_trust(&a, &addr, json!({"confirmations": 3}));
    assert_eq!(
        verify(&pending, &rec.leaf, &t3, false).status,
        Status::Pending
    );
    let p = build("base", &cfg).unwrap();
    assert!(matches!(
        p.refresh(&pending, &mut j).unwrap(),
        Outcome::Pending(_)
    ));
    rpc(&a, "evm_revert", json!([snap]));
    let v = verify(&pending, &rec.leaf, &t3, false);
    assert_eq!(
        v.status,
        Status::Pending,
        "dropped pending tx: {}",
        v.detail
    );
    assert!(
        p.refresh(&pending, &mut j).is_err(),
        "refresh never resubmits"
    );
    let mut fin_receipt = pending.clone();
    fin_receipt.status = "final".into();
    assert_eq!(
        verify(&fin_receipt, &rec.leaf, &t3, false).status,
        Status::Invalid,
        "reorged-out final receipt"
    );
    let resent = published(&publish_json("base", &cfg, &rec, &mut j));
    assert_eq!(
        resent.proof["tx_hash"], pending.proof["tx_hash"],
        "same bytes, same hash"
    );
    rpc(&a, "anvil_mine", json!([3]));
    let fin = published(&publish_json("base", &cfg, &rec, &mut j));
    assert_eq!(fin.status, "final");
    assert_eq!(verify(&fin, &rec.leaf, &t3, false).status, Status::Verified);
    // The default rule is the `finalized` tag.
    let tag = evm_trust(&a, &addr, json!({}));
    let tag = Trust {
        evm: vec![attestix_anchor::trust::TrustedChain {
            confirmations: None,
            ..tag.evm[0].clone()
        }],
        ..tag
    };
    rpc(&a, "anvil_mine", json!([200]));
    let v = verify(&fin, &rec.leaf, &tag, false);
    assert_eq!(v.status, Status::Verified, "finalized tag: {}", v.detail);

    // Wrong chain id: the publisher refuses; a verifier on the wrong RPC reports Unavailable.
    let wrong = evm_cfg(&a, &key, json!({"chain_id": 1337}));
    assert_eq!(
        publish_json("base", &wrong, &log.tick(), &mut MemJournal::default())["error"],
        "permanent"
    );
    let other_rpc = evm_trust(&env("ANVIL_URL_1337"), &addr, json!({}));
    let v = verify(&fin, &rec.leaf, &other_rpc, false);
    assert_eq!(v.status, Status::Unavailable, "{}", v.detail);
    // Hot keys are refused outside test chains.
    assert!(build(
        "base",
        &evm_cfg(
            &a,
            &key,
            json!({"chain_id": 8453, "max_fee_per_day_wei": "1"})
        )
    )
    .err()
    .unwrap()
    .contains("test chain"));
    assert!(build(
        "base",
        &json!({"type": "evm", "preset": "base", "signer": "azurekv://v/keys/k"})
    )
    .err()
    .unwrap()
    .contains("max_fee_per_day_wei"));
}

// --- Key Vault signer (stub) ---------------------------------------------------------

fn sub_n(s: &[u8]) -> Vec<u8> {
    let n =
        hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap();
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = n[i] as i16 - s[i] as i16 - borrow;
        borrow = if d < 0 { 1 } else { 0 };
        out[i] = (d + if d < 0 { 256 } else { 0 }) as u8;
    }
    out.to_vec()
}

/// Managed-identity token endpoint and Key Vault keys API, returning high-s
/// signatures every other time so the signer must normalise.
fn kv_stub() -> (String, String) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let key = k256::ecdsa::SigningKey::from_slice(&rand32()).unwrap();
    let addr = format!("0x{}", hex::encode(address_of(key.verifying_key())));
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        let mut flip = false;
        for mut req in server.incoming_requests() {
            let auth = req
                .headers()
                .iter()
                .find(|h| h.field.equiv("Authorization"))
                .map(|h| h.value.to_string());
            let mut body = String::new();
            req.as_reader().read_to_string(&mut body).unwrap();
            let u = req.url().to_string();
            let resp = if u.starts_with("/metadata/identity/oauth2/token") {
                json!({"access_token": "stub-token"})
            } else if auth.as_deref() != Some("Bearer stub-token") {
                let _ = req.respond(tiny_http::Response::from_string("{}").with_status_code(401));
                continue;
            } else if u.starts_with("/keys/anchor/v1abc/sign") {
                let v: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(v["alg"], "ES256K");
                let digest = URL_SAFE_NO_PAD
                    .decode(v["value"].as_str().unwrap())
                    .unwrap();
                let (sig, _) = key.sign_prehash_recoverable(&digest);
                let mut raw = sig.to_bytes().to_vec();
                flip = !flip;
                if flip {
                    let hi = sub_n(&raw[32..]);
                    raw.truncate(32);
                    raw.extend(hi);
                }
                json!({"kid": "x", "value": URL_SAFE_NO_PAD.encode(raw)})
            } else if u.starts_with("/keys/anchor") {
                let p = key.verifying_key().to_sec1_point(false);
                json!({"key": {"kid": "https://vt/keys/anchor/v1abc", "kty": "EC-HSM", "crv": "P-256K",
                               "x": URL_SAFE_NO_PAD.encode(p.x().unwrap()), "y": URL_SAFE_NO_PAD.encode(p.y().unwrap())}})
            } else {
                json!({})
            };
            let _ = req.respond(tiny_http::Response::from_string(resp.to_string()));
        }
    });
    (url, addr)
}

#[test]
fn key_vault_signer_anchors_with_low_s() {
    need!("ANVIL_URL");
    let a = env("ANVIL_URL");
    let (kv, addr) = kv_stub();
    std::env::set_var("ATTESTIX_AZUREKV_ENDPOINT", &kv);
    std::env::set_var("ATTESTIX_AZURE_IMDS_ENDPOINT", &kv);
    rpc(&a, "anvil_setBalance", json!([addr, "0x56BC75E2D63100000"]));
    let cfg = json!({"type": "evm", "chain_id": 31337, "rpc_url": a, "signer": "azurekv://testvault/keys/anchor", "allow_private": true,
                     "confirmations": 0, "timeout_secs": 5});
    let log = Log::new();
    for _ in 0..4 {
        let rec = log.tick();
        let r = published(&publish_json("kv", &cfg, &rec, &mut MemJournal::default()));
        assert_eq!(r.proof["attester"], json!(addr));
        assert_eq!(
            verify(&r, &rec.leaf, &evm_trust(&a, &addr, json!({})), false).status,
            Status::Verified
        );
    }
    assert_eq!(tx_count(&a, &addr), 4);
}

// --- multi-anchor -------------------------------------------------------------------

#[test]
fn one_failure_never_blocks_another_and_old_receipts_outlive_config() {
    let log = Log::new();
    let (url, wkey, _) = witness();
    let rec = log.tick();
    let providers = [
        (
            "down",
            json!({"type": "witness", "url": "http://127.0.0.1:9/v1", "allow_private": true, "timeout_secs": 1}),
        ),
        (
            "bad",
            json!({"type": "evm", "chain_id": 31337, "signer": "nope"}),
        ),
        ("office", wcfg(&url)),
    ];
    let mut j = MemJournal::default();
    let outs: Vec<Value> = providers
        .iter()
        .map(|(n, c)| publish_json(n, c, &rec, &mut j))
        .collect();
    assert_eq!(
        outs.iter().map(|o| o["ok"] == true).collect::<Vec<_>>(),
        [false, false, true]
    );
    // 11: the provider is gone from every config; the receipt still verifies from trust alone.
    let r: Receipt = serde_json::from_value(outs[2]["receipt"].clone()).unwrap();
    drop(providers);
    let v = verify_text(
        &r.to_json(),
        &rec.leaf.hex(),
        &trust(json!({"witness": [{"vkey": wkey}]})),
        true,
    );
    assert_eq!(v.status, Status::Verified);
}

#[test]
fn receipt_parser_never_panics_or_verifies_on_fuzz() {
    let log = Log::new();
    let rec = log.tick();
    let base = Receipt::new("witness", "w", &rec, true, serde_json::Map::new()).to_json();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let t = Trust::default();
    for _ in 0..20_000 {
        let mut b = base.clone().into_bytes();
        for _ in 0..(1 + next() % 4) {
            let i = (next() as usize) % b.len();
            b[i] = (next() % 256) as u8;
        }
        let s = String::from_utf8_lossy(&b);
        let v = verify_text(&s, &rec.leaf.hex(), &t, true);
        assert_ne!(v.status, Status::Verified);
    }
}

// --- ERC-4337 (cargo feature erc4337) ---------------------------------------------------
//
// EntryPoint v0.7, SimpleAccount, the Alto bundler and the test ERC-7677 paymaster
// (tests/infra/aa_setup.sh). Receipts are plain evm contract-mode receipts whose
// attester is the smart account, so the generic evm verifier checks them.

#[cfg(feature = "erc4337")]
mod aa {
    use super::*;
    use attestix_anchor::erc4337::{ENTRY_POINT_V06, ENTRY_POINT_V07};
    use attestix_anchor::signer::keccak;

    /// A fresh owner key (no funds: the paymaster pays gas) and a random account salt.
    fn owner() -> (String, u64) {
        let seed = rand32();
        let path = tmp("owner");
        std::fs::write(&path, hex::encode(seed)).unwrap();
        (path, u64::from_le_bytes(seed[..8].try_into().unwrap()))
    }

    /// The account factory's env var for an EntryPoint version.
    fn factory_var(version: &str) -> &'static str {
        if version == "0.6" {
            "AA_FACTORY_V06"
        } else {
            "AA_FACTORY"
        }
    }

    fn account(key: &str, salt: u64) -> String {
        account_v(key, salt, "0.7")
    }

    fn account_v(key: &str, salt: u64, version: &str) -> String {
        let k = k256::ecdsa::SigningKey::from_slice(
            &hex::decode(std::fs::read_to_string(key).unwrap()).unwrap(),
        )
        .unwrap();
        let mut data = evm::selector("getAddress(address,uint256)").to_vec();
        data.extend([0u8; 12]);
        data.extend(address_of(k.verifying_key()));
        data.extend([0u8; 24]);
        data.extend(salt.to_be_bytes());
        let ret = rpc(
            &env("AA_RPC"),
            "eth_call",
            json!([{"to": env(factory_var(version)), "data": format!("0x{}", hex::encode(data))}, "latest"]),
        );
        format!("0x{}", &ret.as_str().unwrap()[26..])
    }

    fn cfg(key: &str, salt: u64, bundler: &str, paymaster: Option<&str>, extra: Value) -> Value {
        let mut c = json!({"type": "erc4337", "chain_id": 31337, "rpc_url": env("AA_RPC"), "bundler_url": bundler,
                           "signer": format!("keyfile:{key}"), "anchor_log": env("AA_ANCHOR_LOG"), "factory_v07": env("AA_FACTORY"),
                           "factory_v06": env("AA_FACTORY_V06"), "entry_point_version": "0.7",
                           "salt": salt, "allow_private": true, "confirmations": 0, "timeout_secs": 5, "receipt_wait_secs": 20});
        if let Some(p) = paymaster {
            c["paymaster_url"] = json!(p);
        }
        c.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        c
    }

    fn trust_json(account: &str) -> Value {
        json!({"log": [{"vkey": log_vkey()}], "evm": [{"chain_id": 31337, "rpc_url": env("AA_RPC"), "allow_private": true,
               "confirmations": 0, "attesters": [{"address": account}], "anchor_log": [env("AA_ANCHOR_LOG")]}]})
    }

    fn aa_trust(account: &str) -> Trust {
        Trust::parse(&trust_json(account).to_string()).unwrap()
    }

    /// UserOperationEvent logs of both EntryPoints for `account` (topic 2 is the sender).
    fn ops_of(account: &str) -> usize {
        ops_at(&[ENTRY_POINT_V07, ENTRY_POINT_V06], account)
    }

    fn ops_at(entry_points: &[&str], account: &str) -> usize {
        let topic = format!(
            "0x{}",
            hex::encode(keccak(
                b"UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"
            ))
        );
        let sender = format!("0x{:0>64}", account.trim_start_matches("0x"));
        rpc(
            &env("AA_RPC"),
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "toBlock": "latest", "address": entry_points,
                                                     "topics": [topic, null, sender]}]),
        )
        .as_array()
        .unwrap()
        .len()
    }

    fn code(account: &str) -> String {
        rpc(&env("AA_RPC"), "eth_getCode", json!([account, "latest"]))
            .as_str()
            .unwrap()
            .to_string()
    }

    fn texts(p: &Proxy) -> Vec<String> {
        p.seen
            .lock()
            .unwrap()
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect()
    }

    #[test]
    fn erc4337_v07_publish_verify_and_first_op_deploys_account() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL");
        publish_verify("0.7");
    }

    #[test]
    fn erc4337_v06_publish_verify_and_first_op_deploys_account() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL", "AA_FACTORY_V06");
        publish_verify("0.6");
    }

    fn publish_verify(version: &str) {
        let (key, salt) = owner();
        let acct = account_v(&key, salt, version);
        assert_eq!(code(&acct), "0x");
        // Bundler and paymaster URLs carry fake API keys in their paths; they must never leak.
        let (pb, pp) = (proxy(env("BUNDLER_URL")), proxy(env("PAYMASTER_URL")));
        let bundler = format!("{}/v1/SECRETBUNDLER", pb.url);
        let pm = format!("{}/SECRETPM", pp.url);
        let v = json!({"entry_point_version": version});
        let c = cfg(&key, salt, &bundler, Some(&pm), v.clone());
        let log = Log::new();
        let rec = log.tick();
        let jpath = tmp("aa-journal");
        let r = published(&publish_json(
            "base-aa",
            &c,
            &rec,
            &mut FileJournal::open(&jpath).unwrap(),
        ));
        assert_eq!(
            (
                r.provider.as_str(),
                r.status.as_str(),
                r.proof["mode"].as_str(),
                r.proof["attester"].as_str()
            ),
            ("evm", "final", Some("contract"), Some(acct.as_str()))
        );
        assert_ne!(code(&acct), "0x", "the first op deployed the account");
        let other = account_v(&key, salt.wrapping_add(1), version);
        conformance(&r, &aa_trust(&acct), &aa_trust(&other), false);
        // 11: kept for the run with the provider compiled out (removal test).
        let out = format!("{}.{version}", env("AA_RECEIPT"));
        std::fs::write(&out, r.to_json()).unwrap();
        std::fs::write(format!("{out}.trust.json"), trust_json(&acct).to_string()).unwrap();
        // The same root again reuses the journal: no second op.
        let again = published(&publish_json(
            "base-aa",
            &c,
            &rec,
            &mut FileJournal::open(&jpath).unwrap(),
        ));
        assert_eq!(again.proof["tx_hash"], r.proof["tx_hash"]);
        assert_eq!(ops_of(&acct), 1);
        // A second root: the account exists now, so no factory call.
        let rec2 = log.tick();
        let r2 = published(&publish_json(
            "base-aa",
            &c,
            &rec2,
            &mut MemJournal::default(),
        ));
        assert_eq!(
            verify(&r2, &rec2.leaf, &aa_trust(&acct), false).status,
            Status::Verified
        );
        assert_eq!(ops_of(&acct), 2);
        // 8: only the user operation (whose callData holds the checkpoint digest) goes out.
        let sent = [texts(&pb), texts(&pp)].concat();
        for b in &sent {
            no_secret(b, &[&rec.leaf.hex(), &rec2.leaf.hex(), ORIGIN, "SECRET"]);
        }
        let ops: Vec<&String> = sent
            .iter()
            .filter(|b| b.contains("eth_sendUserOperation"))
            .collect();
        assert_eq!(ops.len(), 2);
        // v0.7 names the factory; v0.6 packs it into initCode.
        let fv = env(factory_var(version)).to_ascii_lowercase();
        let fresh =
            |b: &str| b.contains("\"factory\"") || b.to_ascii_lowercase().contains(&fv[2..]);
        assert!(ops[0].contains(&hex::encode(rec.digest)) && fresh(ops[0]));
        assert!(!fresh(ops[1]));
        // 9: no URL or key in receipts, journal, description or errors.
        let key_hex = std::fs::read_to_string(&key).unwrap();
        let banned = [
            "SECRETBUNDLER",
            "SECRETPM",
            pb.url.as_str(),
            pp.url.as_str(),
            key_hex.as_str(),
            "http",
        ];
        for text in [r.to_json(), std::fs::read_to_string(&jpath).unwrap()] {
            no_secret(&text, &banned);
        }
        let d = build("base-aa", &c).unwrap().describe();
        no_secret(&serde_json::to_string(&d).unwrap(), &banned);
        let dead = publish_json(
            "base-aa",
            &cfg(
                &key,
                salt,
                "http://127.0.0.1:9/v1/SECRETBUNDLER",
                Some(&pm),
                v.clone(),
            ),
            &log.tick(),
            &mut MemJournal::default(),
        );
        assert_eq!(dead["error"], "retryable", "{dead}");
        no_secret(&dead.to_string(), &["SECRETBUNDLER", "127.0.0.1", &key_hex]);
        // Wrong chain id: the publisher refuses; a verifier on another chain's RPC is Unavailable.
        let wrong = cfg(
            &key,
            salt,
            &bundler,
            Some(&pm),
            json!({"chain_id": 1337, "entry_point_version": version}),
        );
        assert_eq!(
            publish_json("base-aa", &wrong, &log.tick(), &mut MemJournal::default())["error"],
            "permanent"
        );
        if let Ok(u) = std::env::var("ANVIL_URL_1337") {
            let mut t = trust_json(&acct);
            t["evm"][0]["rpc_url"] = json!(u);
            let v = verify(&r, &rec.leaf, &Trust::parse(&t.to_string()).unwrap(), false);
            assert_eq!(v.status, Status::Unavailable, "{}", v.detail);
        }
    }

    #[test]
    fn erc4337_v07_paymaster_allowlist_caps_and_budgets() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL");
        paymaster_caps("0.7");
    }

    #[test]
    fn erc4337_v06_paymaster_allowlist_caps_and_budgets() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL", "AA_FACTORY_V06");
        paymaster_caps("0.6");
    }

    fn paymaster_caps(version: &str) {
        let (key, salt) = owner();
        let acct = account_v(&key, salt, version);
        let ver = |mut x: Value| {
            x["entry_point_version"] = json!(version);
            x
        };
        let (b, pm) = (env("BUNDLER_URL"), env("PAYMASTER_URL"));
        let log = Log::new();
        // A call the paymaster does not allowlist (anchor() on another contract): refused, nothing sent.
        let off_list = cfg(
            &key,
            salt,
            &b,
            Some(&pm),
            ver(json!({"anchor_log": env("AA_FACTORY")})),
        );
        let out = publish_json("aa", &off_list, &log.tick(), &mut MemJournal::default());
        assert!(
            out["ok"] == false && out["detail"].as_str().unwrap().contains("not sponsored"),
            "{out}"
        );
        assert_eq!(ops_of(&acct), 0);
        // Paymaster caps: the second sponsorship under each policy is refused.
        let run = hex::encode(&rand32()[..4]);
        for (policy, what) in [("daily1", "daily cap"), ("global1", "global cap")] {
            let c = cfg(
                &key,
                salt,
                &b,
                Some(&format!("{pm}/{policy}/{run}")),
                ver(json!({})),
            );
            let first = published(&publish_json(
                "aa",
                &c,
                &log.tick(),
                &mut MemJournal::default(),
            ));
            assert_eq!(first.status, "final", "{policy}");
            let out = publish_json("aa", &c, &log.tick(), &mut MemJournal::default());
            assert!(out["detail"].as_str().unwrap_or("").contains(what), "{out}");
        }
        assert_eq!(ops_of(&acct), 2);
        // Local budgets, as for evm: anchors per day and worst-case fee per day.
        let mut j = MemJournal::default();
        let c = cfg(
            &key,
            salt,
            &b,
            Some(&pm),
            ver(json!({"max_anchors_per_day": 1})),
        );
        assert_eq!(
            published(&publish_json("aa", &c, &log.tick(), &mut j)).status,
            "final"
        );
        let out = publish_json("aa", &c, &log.tick(), &mut j);
        assert_eq!(out["error"], "budget_exceeded", "{out}");
        let tight = cfg(
            &key,
            salt,
            &b,
            Some(&pm),
            ver(json!({"max_fee_per_day_wei": "1000"})),
        );
        assert_eq!(
            publish_json("aa", &tight, &log.tick(), &mut MemJournal::default())["error"],
            "budget_exceeded"
        );
        assert_eq!(ops_of(&acct), 3);
    }

    #[test]
    fn erc4337_auto_picks_the_entry_point_the_bundler_offers() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL", "AA_FACTORY_V06");
        let (v6, v7) = (ENTRY_POINT_V06, ENTRY_POINT_V07);
        let log = Log::new();
        for (offered, want) in [
            (vec![v6], Some("0.6")),
            (vec![v7], Some("0.7")),
            (vec![v6, v7], Some("0.7")),
            (vec![], None),
        ] {
            let (key, salt) = owner();
            let pb = proxy(env("BUNDLER_URL"));
            *pb.entry_points.lock().unwrap() = Some(json!(offered));
            let auto = json!({"entry_point_version": "auto"});
            let c = cfg(&key, salt, &pb.url, Some(&env("PAYMASTER_URL")), auto);
            let out = publish_json("aa", &c, &log.tick(), &mut MemJournal::default());
            let Some(version) = want else {
                let d = out["detail"].as_str().unwrap_or("");
                assert!(
                    out["error"] == "permanent" && d.contains("neither"),
                    "{out}"
                );
                continue;
            };
            let acct = account_v(&key, salt, version);
            let ep = if version == "0.6" { v6 } else { v7 };
            assert_eq!(
                published(&out).proof["attester"],
                json!(acct),
                "{offered:?}"
            );
            assert_eq!(
                ops_at(&[ep], &acct),
                1,
                "{offered:?}: op on EntryPoint v{version}"
            );
        }
        // An explicit version the bundler does not offer is refused.
        let (key, salt) = owner();
        let pb = proxy(env("BUNDLER_URL"));
        *pb.entry_points.lock().unwrap() = Some(json!([v7]));
        let c = cfg(
            &key,
            salt,
            &pb.url,
            None,
            json!({"entry_point_version": "0.6"}),
        );
        let out = publish_json("aa", &c, &log.tick(), &mut MemJournal::default());
        assert!(out["detail"].as_str().unwrap().contains("v0.6"), "{out}");
    }

    #[test]
    fn erc4337_timeout_after_submit_sends_one_op() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL");
        let (key, salt) = owner();
        let acct = account(&key, salt);
        let pb = proxy(env("BUNDLER_URL"));
        let c = cfg(
            &key,
            salt,
            &pb.url,
            Some(&env("PAYMASTER_URL")),
            json!({"timeout_secs": 2}),
        );
        let log = Log::new();
        let rec = log.tick();
        let mut j = MemJournal::default();
        pb.stall_send.store(true, Ordering::SeqCst);
        let first = publish_json("aa", &c, &rec, &mut j);
        assert_eq!(first["error"], "unknown", "{first}");
        assert_eq!(j.entries.last().unwrap().state, State::Submitted);
        assert_eq!(
            published(&publish_json("aa", &c, &rec, &mut j)).status,
            "final"
        );
        assert_eq!(
            ops_of(&acct),
            1,
            "a timeout after submit must not make a second op"
        );
    }

    #[test]
    fn erc4337_crash_at_each_journal_state_resumes() {
        need!("AA_RPC", "BUNDLER_URL", "PAYMASTER_URL");
        for state in [
            State::Prepared,
            State::Submitted,
            State::Pending,
            State::Final,
        ] {
            let (key, salt) = owner();
            let acct = account(&key, salt);
            let confirmations = if state == State::Pending { 1000 } else { 0 };
            let c = cfg(
                &key,
                salt,
                &env("BUNDLER_URL"),
                Some(&env("PAYMASTER_URL")),
                json!({"confirmations": confirmations}),
            );
            let log = Log::new();
            let rec = log.tick();
            let mut crash = Crash::new(state);
            let first = publish_json("aa", &c, &rec, &mut crash);
            assert_eq!(first["ok"], false, "{state:?}: {first}");
            let mut out = publish_json("aa", &c, &rec, &mut crash.inner);
            if state == State::Pending {
                assert_eq!(out["status"], "pending", "{out}");
                let p = published(&out);
                let mut t = trust_json(&acct);
                t["evm"][0]["confirmations"] = json!(1000);
                let t = Trust::parse(&t.to_string()).unwrap();
                assert_eq!(verify(&p, &rec.leaf, &t, false).status, Status::Pending);
                rpc(&env("AA_RPC"), "anvil_mine", json!([1000]));
                out = publish_json("aa", &c, &rec, &mut crash.inner);
            }
            assert_eq!(published(&out).status, "final", "{state:?}");
            assert_eq!(ops_of(&acct), 1, "{state:?}: exactly one op");
        }
    }
}

/// Removal test: with the erc4337 feature compiled out, the provider is gone and a
/// receipt it produced earlier still verifies with the generic evm verifier.
#[cfg(not(feature = "erc4337"))]
#[test]
fn erc4337_receipt_verifies_with_the_provider_compiled_out() {
    need!("AA_RECEIPT");
    assert!(build("aa", &json!({"type": "erc4337"}))
        .err()
        .unwrap()
        .contains("unknown provider type"));
    for version in ["0.7", "0.6"] {
        let path = format!("{}.{version}", env("AA_RECEIPT"));
        let Ok(text) = std::fs::read_to_string(&path) else {
            eprintln!("skipped: no v{version} receipt from an erc4337 feature run");
            return;
        };
        let t = std::fs::read_to_string(format!("{path}.trust.json")).unwrap();
        let r = Receipt::parse(&text).unwrap();
        let v = verify_text(&text, &r.root, &Trust::parse(&t).unwrap(), false);
        assert_eq!(v.status, Status::Verified, "v{version}: {}", v.detail);
    }
}
