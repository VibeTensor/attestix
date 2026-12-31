//! Pre-action decision records and single-use approvals.
//!
//! A decision log is JSON Lines. Each record is signed by the operator (the
//! holder of the instance signing key) over its RFC 8785 bytes without `sig`,
//! and chained by `prev`, the SHA-256 of the previous record's RFC 8785 bytes
//! with `sig`. An `effect` record closes exactly one allowed `decision`; an
//! approval id may be used by one allowed decision only. A verifier needs
//! only the log and the operator's did:key.

use crate::chain::CLOCK_TOLERANCE;
use crate::strict::{self, get_int, get_str, only_keys};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

pub const RECORD_TYP: &str = "attestix-decision/v1";
pub const APPROVAL_TYP: &str = "attestix-approval+jwt";
pub const MAX_RECORD: usize = 64 * 1024;
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const COMMON: &[&str] = &[
    "typ",
    "kind",
    "seq",
    "prev",
    "id",
    "time",
    "signed_by",
    "sig",
    // Shared ledger: the newest tenant checkpoint the writer knew
    // ({"seq", "hash"}), so deleting it later shows as a gap.
    "cp",
];
const DECISION: &[&str] = &[
    "parties",
    "engine",
    "input_digest",
    "args_digest",
    "call_id",
    "result",
    "reason_code",
    "on_unknown",
    "revocation",
    "chain",
    "approval",
    "charges",
    "access_request",
    "mode",
    "request",
];
const EFFECT: &[&str] = &["decision_id", "call_id", "outcome", "result_digest"];

fn record(text: &[u8]) -> Result<Map<String, Value>, String> {
    match strict::parse(text, MAX_RECORD, 16, false)? {
        Value::Object(m) => Ok(m),
        _ => Err("record is not an object".into()),
    }
}

/// The bytes the operator signs: RFC 8785 of the record without `sig`.
pub fn signing_bytes(text: &[u8]) -> Result<Vec<u8>, String> {
    let mut m = record(text)?;
    m.remove("sig");
    strict::jcs(&Value::Object(m))
}

/// `prev` of the record that follows this one.
pub fn record_hash(text: &[u8]) -> Result<String, String> {
    Ok(strict::sha256_hex(&strict::jcs(&Value::Object(record(
        text,
    )?))?))
}

/// SHA-256 of the RFC 8785 bytes of JSON text (call arguments, requests).
pub fn digest(text: &[u8]) -> Result<String, String> {
    let v = strict::parse(text, 1024 * 1024, 64, true)?;
    Ok(strict::sha256_hex(&strict::jcs(&v)?))
}

struct Problem(u64, &'static str, String);

fn check_record(
    m: &Map<String, Value>,
    seq: u64,
    prev: &str,
    operators: &[String],
) -> Result<(), Problem> {
    let p = |code, r: String| Problem(seq, code, r);
    let kind = get_str(m, "kind").map_err(|e| p("malformed", e))?;
    let extra = match kind {
        "decision" => DECISION,
        "effect" => EFFECT,
        _ => return Err(p("malformed", format!("unknown kind {kind}"))),
    };
    let allowed: Vec<&str> = COMMON.iter().chain(extra).copied().collect();
    only_keys(m, &allowed).map_err(|e| p("malformed", e))?;
    if m.get("typ").and_then(Value::as_str) != Some(RECORD_TYP) {
        return Err(p("malformed", "typ".into()));
    }
    if let Some(cp) = m.get("cp") {
        let ok = cp.as_object().is_some_and(|c| {
            c.len() == 2
                && c.get("seq").and_then(Value::as_i64).is_some_and(|n| n >= 0)
                && c.get("hash")
                    .and_then(Value::as_str)
                    .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if !ok {
            return Err(p("malformed", "cp must be {seq, hash}".into()));
        }
    }
    if get_int(m, "seq").ok() != Some(seq as i64) {
        return Err(p("sequence_gap", format!("expected seq {seq}")));
    }
    if m.get("prev").and_then(Value::as_str) != Some(prev) {
        return Err(p(
            "chain_broken",
            "prev is not the previous record's hash".into(),
        ));
    }
    get_int(m, "time").map_err(|e| p("malformed", e))?;
    let signer = m
        .get("signed_by")
        .and_then(Value::as_object)
        .ok_or_else(|| p("malformed", "signed_by".into()))?;
    let did = get_str(signer, "did").map_err(|e| p("malformed", e))?;
    if signer.get("role").and_then(Value::as_str) != Some("operator") || signer.len() != 3 {
        return Err(p(
            "role_mismatch",
            "records are signed in the operator role".into(),
        ));
    }
    let pk = strict::did_key(did).map_err(|e| p("malformed", e))?;
    if signer.get("alg").and_then(Value::as_str) != Some(pk.alg()) {
        return Err(p(
            "alg_mismatch",
            "signed_by.alg does not match the key type".into(),
        ));
    }
    if !operators.iter().any(|o| o == did) {
        return Err(p(
            "untrusted_operator",
            format!("{did} is not a trusted operator"),
        ));
    }
    let sig = strict::b64(get_str(m, "sig").map_err(|e| p("malformed", e))?)
        .map_err(|e| p("malformed", e))?;
    let mut body = m.clone();
    body.remove("sig");
    let bytes = strict::jcs(&Value::Object(body)).map_err(|e| p("malformed", e))?;
    if !pk.verify(&bytes, &sig) {
        return Err(p(
            "bad_signature",
            "record signature does not verify".into(),
        ));
    }
    Ok(())
}

/// Verifies a whole decision log. `operators` are the did:keys the verifier
/// trusts to sign records.
pub fn verify_log(text: &str, operators: &[String]) -> Value {
    let mut prev = GENESIS.to_string();
    let (mut seq, mut decisions, mut effects) = (0u64, 0u64, 0u64);
    let mut ids = HashSet::new();
    let mut open = HashSet::new();
    let mut approvals = HashSet::new();
    let mut problem: Option<Problem> = None;
    for line in text.split('\n').filter(|l| !l.trim().is_empty()) {
        let step = (|| {
            let m = record(line.as_bytes()).map_err(|e| Problem(seq, "malformed", e))?;
            check_record(&m, seq, &prev, operators)?;
            let id = get_str(&m, "id").map_err(|e| Problem(seq, "malformed", e))?;
            if !ids.insert(id.to_owned()) {
                return Err(Problem(
                    seq,
                    "repeated_id",
                    format!("id {id} is used twice"),
                ));
            }
            if m["kind"] == "decision" {
                decisions += 1;
                // In record-only mode the call runs whatever the verdict, so its
                // effect may follow any decision.
                if m.get("mode").and_then(Value::as_str) == Some("record_only") {
                    open.insert(id.to_owned());
                }
                match m.get("result").and_then(Value::as_str) {
                    Some("allow") => {
                        open.insert(id.to_owned());
                        if let Some(a) = m.get("approval").and_then(|a| a.get("id")) {
                            if !approvals.insert(a.to_string()) {
                                return Err(Problem(
                                    seq,
                                    "approval_reused",
                                    "an approval was used twice".into(),
                                ));
                            }
                        }
                    }
                    Some("deny") | Some("ask") => {}
                    _ => return Err(Problem(seq, "malformed", "result".into())),
                }
            } else {
                effects += 1;
                let d = get_str(&m, "decision_id").map_err(|e| Problem(seq, "malformed", e))?;
                if !open.remove(d) {
                    return Err(Problem(seq, "effect_without_open_decision", d.to_string()));
                }
                if !matches!(
                    m.get("outcome").and_then(Value::as_str),
                    Some("committed" | "not_run" | "unknown")
                ) {
                    return Err(Problem(seq, "malformed", "outcome".into()));
                }
            }
            prev = strict::sha256_hex(
                &strict::jcs(&Value::Object(m)).map_err(|e| Problem(seq, "malformed", e))?,
            );
            Ok(())
        })();
        if let Err(e) = step {
            problem = Some(e);
            break;
        }
        seq += 1;
    }
    let mut pending: Vec<&String> = open.iter().collect();
    pending.sort();
    json!({
        "valid": problem.is_none(),
        "count": seq,
        "head": prev,
        "decisions": decisions,
        "effects": effects,
        "pending": pending,
        "problem": problem.map(|Problem(s, c, r)| json!({"seq": s, "code": c, "reason": r})),
    })
}

/// Verifies a single-use approval grant against the exact call it must cover.
/// `binding` is `{"sub", "act", "res", "args"}` of the call being evaluated.
/// Single use is the caller's job (an atomic consume in its ledger).
pub fn verify_approval(token: &str, approvers: &[String], binding: &str, now: i64) -> Value {
    let out =
        |code: &str, reason: &str| json!({"valid": false, "reason_code": code, "reason": reason});
    let j = match strict::jws(token, APPROVAL_TYP, 8192) {
        Ok(j) => j,
        Err(e) => return out("malformed", &e),
    };
    let c = &j.claims;
    let shape = (|| {
        only_keys(c, &["iss", "jti", "iat", "exp", "rol", "bnd"])?;
        let iss = get_str(c, "iss")?;
        strict::did_key(iss)?;
        let jti = get_str(c, "jti")?;
        if !(8..=128).contains(&jti.len()) {
            return Err("jti must be 8 to 128 bytes".to_string());
        }
        Ok((
            iss.to_owned(),
            jti.to_owned(),
            get_int(c, "iat")?,
            get_int(c, "exp")?,
        ))
    })();
    let (iss, jti, iat, exp) = match shape {
        Ok(s) => s,
        Err(e) => return out("malformed", &e),
    };
    if c.get("rol").and_then(Value::as_str) != Some("principal") {
        return out(
            "role_mismatch",
            "approvals are signed in the principal role",
        );
    }
    if !approvers.contains(&iss) {
        return out(
            "untrusted_approver",
            "approver is not trusted for this call",
        );
    }
    if !j.verify(&iss).unwrap_or(false) {
        return out("bad_signature", "approval signature does not verify");
    }
    if iat > now + CLOCK_TOLERANCE {
        return out("not_yet_valid", "approval is not yet valid");
    }
    if exp <= now {
        return out("expired", "approval has expired");
    }
    let want = match strict::parse(binding.as_bytes(), 8192, 4, false) {
        Ok(w) => w,
        Err(e) => return out("malformed", &e),
    };
    let got = c.get("bnd").cloned().unwrap_or(Value::Null);
    if got != want {
        let code = if got.get("args") != want.get("args") {
            "arguments_changed"
        } else {
            "binding_mismatch"
        };
        return out(code, "approval covers a different call");
    }
    json!({"valid": true, "reason_code": null, "id": jti, "approver": iss, "approved_until": exp})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::tests::{key, sign};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    fn signed(sk: &SigningKey, mut r: Value) -> String {
        r.as_object_mut().unwrap().remove("sig");
        let sig = sk.sign(&strict::jcs(&r).unwrap()).to_bytes();
        r["sig"] = json!(URL_SAFE_NO_PAD.encode(sig));
        r.to_string()
    }

    fn log(sk: &SigningKey, did: &str, kinds: &[(&str, &str)]) -> String {
        let mut prev = GENESIS.to_string();
        let mut out = Vec::new();
        for (i, (kind, x)) in kinds.iter().enumerate() {
            let mut r = json!({"typ": RECORD_TYP, "kind": kind, "seq": i, "prev": prev,
                "id": format!("rec-{i}"), "time": 1_800_000_000 + i as i64,
                "signed_by": {"did": did, "role": "operator", "alg": "EdDSA"}});
            if *kind == "decision" {
                r["result"] = json!("allow");
                r["approval"] = json!({"id": x});
            } else {
                r["decision_id"] = json!(x);
                r["outcome"] = json!("committed");
            }
            let line = signed(sk, r);
            prev = record_hash(line.as_bytes()).unwrap();
            out.push(line);
        }
        out.join("\n")
    }

    #[test]
    fn log_verifies_and_detects_tampering() {
        let (sk, did) = key(5);
        let text = log(
            &sk,
            &did,
            &[
                ("decision", "ap-1"),
                ("effect", "rec-0"),
                ("decision", "ap-2"),
            ],
        );
        let v = verify_log(&text, &[did.clone()]);
        assert_eq!(v["valid"], true, "{v}");
        assert_eq!(v["pending"], json!(["rec-2"]));
        assert_eq!(
            verify_log(&text, &[key(6).1])["problem"]["code"],
            "untrusted_operator"
        );
        let cut: Vec<&str> = text.lines().collect();
        let dropped = format!("{}\n{}", cut[0], cut[2]);
        assert_eq!(
            verify_log(&dropped, &[did.clone()])["problem"]["code"],
            "sequence_gap"
        );
        let edited = text.replacen("committed", "not_run", 1);
        assert_eq!(
            verify_log(&edited, &[did.clone()])["problem"]["code"],
            "bad_signature"
        );
    }

    #[test]
    fn approval_reuse_and_double_effect_are_refused() {
        let (sk, did) = key(5);
        let text = log(&sk, &did, &[("decision", "ap-1"), ("decision", "ap-1")]);
        assert_eq!(
            verify_log(&text, &[did.clone()])["problem"]["code"],
            "approval_reused"
        );
        let text = log(
            &sk,
            &did,
            &[
                ("decision", "ap-1"),
                ("effect", "rec-0"),
                ("effect", "rec-0"),
            ],
        );
        assert_eq!(
            verify_log(&text, &[did])["problem"]["code"],
            "effect_without_open_decision"
        );
    }

    #[test]
    fn approval_is_bound_to_the_exact_call() {
        let (sk, did) = key(8);
        let bnd = json!({"sub": "agent-c", "act": "pay", "res": "tool:pay", "args": "sha256:aa"});
        let t = sign(
            &sk,
            APPROVAL_TYP,
            &json!({"iss": did, "jti": "approval-1", "iat": 100,
            "exp": 200, "rol": "principal", "bnd": bnd}),
        );
        let ok = verify_approval(&t, &[did.clone()], &bnd.to_string(), 150);
        assert_eq!(ok["valid"], true, "{ok}");
        let mut changed = bnd.clone();
        changed["args"] = json!("sha256:bb");
        let r = verify_approval(&t, &[did.clone()], &changed.to_string(), 150);
        assert_eq!(r["reason_code"], "arguments_changed");
        assert_eq!(
            verify_approval(&t, &[did.clone()], &bnd.to_string(), 200)["reason_code"],
            "expired"
        );
        assert_eq!(
            verify_approval(&t, &[key(9).1], &bnd.to_string(), 150)["reason_code"],
            "untrusted_approver"
        );
    }

    #[test]
    fn digest_is_rfc8785_and_refuses_ambiguous_input() {
        assert_eq!(
            digest(br#"{"b":1,"a":[1.0,"x"]}"#),
            digest(br#"{ "a":[1,"x"],"b":1 }"#)
        );
        assert!(digest(br#"{"a":1,"a":1}"#).is_err());
        assert!(digest(b"9007199254740993").is_err());
        assert!(digest(b"123456789012345678901234567890").is_err());
    }

    #[test]
    fn fuzz_log_and_approval_parsers_never_panic() {
        let (sk, did) = key(5);
        let text = log(&sk, &did, &[("decision", "ap-1"), ("effect", "rec-0")]);
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..5_000 {
            let mut b = text.clone().into_bytes();
            for _ in 0..rng.gen_range(1..4) {
                let at = rng.gen_range(0..b.len());
                let pool = b"{}[]\",:0123-\\ae\n";
                b[at] = pool[rng.gen_range(0..pool.len())];
            }
            if let Ok(s) = String::from_utf8(b) {
                let v = verify_log(&s, &[did.clone()]);
                if s != text {
                    assert_eq!(v["valid"], false, "mutation verified: {s}");
                }
                let _ = verify_approval(&s, &[did.clone()], "{}", 0);
            }
        }
    }
}
