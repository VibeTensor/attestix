//! Multi-hop delegation chains (`attestix-dlg+jwt`, delegation v2).
//!
//! Each hop is a compact JWS signed by the delegator's own did:key, not by an
//! Attestix server. A chain is shipped once as a flat list, root first, hops
//! joined by `~`; each hop names its parent by `prv`, the SHA-256 of the
//! parent hop's ASCII, so size grows linearly with depth (no parent is
//! re-embedded). The root hop is signed by the principal and every later hop
//! by the audience of the hop before it, so a verifier needs only the root
//! principal's key.
//!
//! Each hop carries its current actor as RFC 8693 `act` (`{"sub": aud}`); the
//! verifier returns the whole nested actor chain (newest actor outermost).
//! Hops also carry structured capabilities in the AuthZEN shape
//! (`{"action": {"name"}, "resource"?: {"type", "id"}}`, no resource meaning
//! any resource for that action) and an optional signed constraint set `cst`
//! (argument limits for every capability of the hop); both may only narrow
//! from hop to hop. `check_call` compares a structured tool call with every
//! hop's constraints before the call runs.

use crate::strict::{self, get_int, get_str, only_keys};
use serde_json::{json, Map, Value};

pub const TYP: &str = "attestix-dlg+jwt";
pub const REV_TYP: &str = "attestix-rev+jwt";
pub const MAX_HOPS: usize = 64;
pub const MAX_HOP: usize = 16 * 1024;
pub const MAX_TOKEN: usize = MAX_HOPS * (MAX_HOP + 1);
pub const CLOCK_TOLERANCE: i64 = 60;
const CLAIMS: &[&str] = &[
    "iss", "aud", "sub", "act", "jti", "iat", "nbf", "exp", "att", "cst", "prv", "rol",
];
const CST: &[&str] = &["max_amount", "payees", "not_after", "purpose", "budget"];

#[derive(Debug)]
pub struct Fail {
    pub code: &'static str,
    pub reason: String,
    pub hop: Option<usize>,
}

fn fail<T>(code: &'static str, reason: impl Into<String>, hop: Option<usize>) -> Result<T, Fail> {
    Err(Fail {
        code,
        reason: reason.into(),
        hop,
    })
}

pub struct Hop {
    pub jti: String,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub rol: String,
    pub att: Vec<Value>,
    pub cst: Option<Map<String, Value>>,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub act: Value,
    jws: strict::Jws,
}

fn id_like(s: &str) -> bool {
    (8..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn strings(v: Option<&Value>, what: &str, max: usize) -> Result<Vec<String>, String> {
    let arr = v
        .and_then(Value::as_array)
        .ok_or(format!("{what} must be a list"))?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or(format!("{what} must hold non-empty strings"))?;
        if out.iter().any(|o| o == s) {
            return Err(format!("{what} repeats {s}"));
        }
        out.push(s.to_owned());
    }
    if out.is_empty() || out.len() > max {
        return Err(format!("{what} must hold 1 to {max} entries"));
    }
    Ok(out)
}

/// AuthZEN-shaped capabilities, unique, 1 to 64 of them.
fn capabilities(v: Option<&Value>) -> Result<Vec<Value>, String> {
    let arr = v.and_then(Value::as_array).ok_or("att must be a list")?;
    let name_ok = |s: Option<&str>| s.is_some_and(|s| (1..=256).contains(&s.len()));
    for cap in arr {
        let m = cap.as_object().ok_or("a capability must be an object")?;
        only_keys(m, &["action", "resource"])?;
        let a = m
            .get("action")
            .and_then(Value::as_object)
            .ok_or("capability action must be an object")?;
        only_keys(a, &["name"])?;
        if !name_ok(a.get("name").and_then(Value::as_str)) {
            return Err("capability action.name must be a string of 1 to 256 bytes".into());
        }
        if let Some(r) = m.get("resource") {
            let r = r
                .as_object()
                .ok_or("capability resource must be an object")?;
            only_keys(r, &["type", "id"])?;
            if !name_ok(r.get("type").and_then(Value::as_str))
                || !name_ok(r.get("id").and_then(Value::as_str))
            {
                return Err("capability resource needs type and id strings".into());
            }
        }
    }
    if arr.is_empty() || arr.len() > 64 {
        return Err("att must hold 1 to 64 capabilities".into());
    }
    if arr.iter().enumerate().any(|(i, c)| arr[..i].contains(c)) {
        return Err("att repeats a capability".into());
    }
    Ok(arr.clone())
}

/// A capability is covered by a parent one with the same action and either no
/// resource (any) or the same resource.
fn covers(parent: &Value, child: &Value) -> bool {
    parent["action"] == child["action"]
        && parent
            .get("resource")
            .map_or(true, |r| Some(r) == child.get("resource"))
}

fn act_ok(v: &Value) -> Result<(), String> {
    let m = v.as_object().ok_or("act must be an object")?;
    only_keys(m, &["sub"])?;
    strict::did_key(get_str(m, "sub")?)?;
    Ok(())
}

fn money(v: &Value, extra: &[&str]) -> Result<(i64, String), String> {
    let m = v.as_object().ok_or("an amount must be an object")?;
    let mut keys = vec!["value", "currency"];
    keys.extend_from_slice(extra);
    only_keys(m, &keys)?;
    let cur = get_str(m, "currency")?;
    if cur.len() != 3 || !cur.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("currency must be three upper-case letters".into());
    }
    Ok((get_int(m, "value")?, cur.to_owned()))
}

/// A well-formed constraint set, or why not. Unknown members are refused: a
/// member a verifier cannot check must never be ignored.
pub fn constraints(v: &Value) -> Result<Map<String, Value>, (&'static str, String)> {
    let bad = |r: String| ("malformed", r);
    let m = v.as_object().ok_or(bad("cst must be an object".into()))?;
    if let Some(k) = m.keys().find(|k| !CST.contains(&k.as_str())) {
        return Err(("unknown_constraint", format!("unknown constraint {k}")));
    }
    if let Some(a) = m.get("max_amount") {
        money(a, &[]).map_err(bad)?;
    }
    if let Some(b) = m.get("budget") {
        money(b, &["id"]).map_err(bad)?;
        let id = b.get("id").and_then(Value::as_str).unwrap_or("");
        if !(1..=128).contains(&id.len()) {
            return Err(bad("budget.id must be a string of 1 to 128 bytes".into()));
        }
    }
    if m.contains_key("payees") {
        strings(m.get("payees"), "payees", 256).map_err(bad)?;
    }
    if m.contains_key("not_after") {
        get_int(m, "not_after").map_err(bad)?;
    }
    if let Some(p) = m.get("purpose") {
        if !p.as_str().is_some_and(|s| (1..=256).contains(&s.len())) {
            return Err(bad("purpose must be a string of 1 to 256 bytes".into()));
        }
    }
    Ok(m.clone())
}

/// Whether `child` narrows `parent`, member by member. A child may add members
/// but never drop one (dropping a limit widens it).
pub fn narrows(
    parent: Option<&Map<String, Value>>,
    child: Option<&Map<String, Value>>,
) -> Result<(), (&'static str, String)> {
    let Some(p) = parent else { return Ok(()) };
    let empty = Map::new();
    let c = child.unwrap_or(&empty);
    for (k, pv) in p {
        let Some(cv) = c.get(k) else {
            return Err(("constraint_dropped", format!("{k} was dropped")));
        };
        let ok = match k.as_str() {
            "max_amount" | "budget" => {
                let (pa, pc) = money(pv, &["id"]).map_err(|e| ("malformed", e))?;
                let (ca, cc) = money(cv, &["id"]).map_err(|e| ("malformed", e))?;
                pc == cc && ca <= pa
            }
            "payees" => {
                let pp = pv.as_array().cloned().unwrap_or_default();
                cv.as_array()
                    .is_some_and(|cp| cp.iter().all(|x| pp.contains(x)))
            }
            "not_after" => cv.as_i64() <= pv.as_i64() && cv.as_i64().is_some(),
            _ => cv == pv,
        };
        if !ok {
            return Err((
                "constraint_widened",
                format!("{k} is wider than the parent's"),
            ));
        }
    }
    Ok(())
}

fn hop(token: &str) -> Result<(Hop, Option<String>), (&'static str, String)> {
    let bad = |r: String| ("malformed", r);
    let j = strict::jws(token, TYP, MAX_HOP).map_err(bad)?;
    let c = &j.claims;
    only_keys(c, CLAIMS).map_err(bad)?;
    for k in ["iss", "aud", "sub"] {
        strict::did_key(get_str(c, k).map_err(bad)?).map_err(|e| bad(format!("{k}: {e}")))?;
    }
    let jti = get_str(c, "jti").map_err(bad)?;
    if !id_like(jti) {
        return Err(bad("jti must be 8 to 128 base64url characters".into()));
    }
    let rol = get_str(c, "rol").map_err(bad)?;
    if rol != "principal" && rol != "agent" {
        return Err(bad("rol must be principal or agent".into()));
    }
    let (iat, nbf, exp) = (
        get_int(c, "iat").map_err(bad)?,
        get_int(c, "nbf").map_err(bad)?,
        get_int(c, "exp").map_err(bad)?,
    );
    if exp <= nbf {
        return Err(bad("exp must be after nbf".into()));
    }
    let att = capabilities(c.get("att")).map_err(bad)?;
    let act = c.get("act").cloned().ok_or(bad("act is required".into()))?;
    act_ok(&act).map_err(bad)?;
    let cst = c.get("cst").map(constraints).transpose()?;
    let parent = match c.get("prv") {
        None => None,
        Some(Value::String(d))
            if d.len() == 71
                && d.starts_with("sha256:")
                && d[7..]
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Some(d.clone())
        }
        _ => {
            return Err(bad(
                "prv must be sha256: and 64 lower-case hex digits".into()
            ))
        }
    };
    Ok((
        Hop {
            jti: jti.into(),
            iss: get_str(c, "iss").unwrap().into(),
            aud: get_str(c, "aud").unwrap().into(),
            sub: get_str(c, "sub").unwrap().into(),
            rol: rol.into(),
            att,
            cst,
            iat,
            nbf,
            exp,
            act,
            jws: j,
        },
        parent,
    ))
}

pub struct Verified {
    /// Root first.
    pub hops: Vec<Hop>,
    pub revocation_checked: bool,
    pub ignored_revocations: usize,
}

/// Verifies the whole chain offline. `roots` is the verifier's trust file
/// (principal did:keys), `revocations` signed revocation statements (None:
/// not requested), `now` Unix seconds.
pub fn verify(
    token: &str,
    roots: &[String],
    revocations: Option<&[String]>,
    now: i64,
    expected_audience: Option<&str>,
) -> Result<Verified, Fail> {
    if token.len() > MAX_TOKEN {
        return fail("malformed", "chain larger than the size cap", None);
    }
    let parts: Vec<&str> = token.split('~').collect();
    if parts.len() > MAX_HOPS {
        return fail("too_deep", format!("more than {MAX_HOPS} hops"), None);
    }
    let mut hops = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let (h, prv) = hop(part).map_err(|(code, reason)| Fail {
            code,
            reason,
            hop: None,
        })?;
        // Each hop names its parent by digest; the root names none.
        let want = (i > 0).then(|| strict::sha256_hex(parts[i - 1].as_bytes()));
        if prv != want {
            return fail(
                "parent_mismatch",
                "prv is not the digest of the hop before it",
                Some(i),
            );
        }
        hops.push(h);
    }
    let n = hops.len();
    for (i, h) in hops.iter().enumerate() {
        if hops[..i].iter().any(|o| o.jti == h.jti) {
            return fail("repeated_jti", "a jti appears twice in the chain", Some(i));
        }
        if !h.jws.verify(&h.iss).unwrap_or(false) {
            return fail("bad_signature", "hop is not signed by its iss", Some(i));
        }
    }
    for (i, h) in hops.iter().enumerate() {
        let at = Some(i);
        if i == 0 {
            if h.iss != h.sub {
                return fail("principal_mismatch", "root hop iss must be its sub", at);
            }
            if !roots.contains(&h.iss) {
                return fail(
                    "untrusted_root",
                    "root principal is not in the trust file",
                    at,
                );
            }
            if h.rol != "principal" {
                return fail(
                    "role_mismatch",
                    "root hop must be signed in the principal role",
                    at,
                );
            }
            if h.act != json!({"sub": h.aud}) {
                return fail("actor_chain_mismatch", "act does not match the chain", at);
            }
        } else {
            let p = &hops[i - 1];
            if h.iss != p.aud {
                return fail(
                    "broken_link",
                    "hop is not signed by the parent's audience",
                    at,
                );
            }
            if h.sub != p.sub {
                return fail("principal_changed", "sub differs from the parent's", at);
            }
            if h.rol != "agent" {
                return fail(
                    "role_mismatch",
                    "a later hop must be signed in the agent role",
                    at,
                );
            }
            if h.act != json!({"sub": h.aud}) {
                return fail("actor_chain_mismatch", "act does not match the chain", at);
            }
            if !h.att.iter().all(|a| p.att.iter().any(|pa| covers(pa, a))) {
                return fail("capability_widened", "att is wider than the parent's", at);
            }
            if let Err((code, reason)) = narrows(p.cst.as_ref(), h.cst.as_ref()) {
                return fail(code, reason, at);
            }
            if h.iat < p.iat || h.nbf < p.nbf || h.exp > p.exp {
                return fail("validity_widened", "hop is valid outside its parent", at);
            }
        }
        if h.nbf > now + CLOCK_TOLERANCE || h.iat > now + CLOCK_TOLERANCE {
            return fail("not_yet_valid", "hop is not yet valid", at);
        }
        if h.exp <= now {
            return fail("expired", "hop has expired", at);
        }
    }
    if let Some(want) = expected_audience {
        if hops[n - 1].aud != want {
            return fail(
                "audience_mismatch",
                "chain was issued to a different agent",
                None,
            );
        }
    }
    let mut ignored = 0;
    let mut revoked: Option<usize> = None;
    for r in revocations.unwrap_or(&[]) {
        match revocation(r) {
            Some((iss, jti)) => match hops.iter().position(|h| h.jti == jti) {
                // Only the delegator of that hop or of a hop above it may revoke it.
                Some(k) if hops[..=k].iter().any(|h| h.iss == iss) => {
                    revoked = Some(revoked.map_or(k, |r| r.min(k)));
                }
                Some(_) => ignored += 1,
                None => {}
            },
            None => ignored += 1,
        }
    }
    if let Some(k) = revoked {
        return fail("revoked", "a hop of the chain is revoked", Some(k));
    }
    Ok(Verified {
        hops,
        revocation_checked: revocations.is_some(),
        ignored_revocations: ignored,
    })
}

/// (signer, revoked jti) of a well-formed, correctly signed revocation.
fn revocation(token: &str) -> Option<(String, String)> {
    let j = strict::jws(token, REV_TYP, 4096).ok()?;
    only_keys(&j.claims, &["iss", "rev", "iat"]).ok()?;
    get_int(&j.claims, "iat").ok()?;
    let iss = get_str(&j.claims, "iss").ok()?;
    let rev = get_str(&j.claims, "rev").ok()?;
    j.verify(iss)
        .ok()?
        .then(|| (iss.to_owned(), rev.to_owned()))
}

/// Checks a structured call (`amount`, `payee`, `purpose`) against every hop's
/// constraints. Returns the budgets the call must be charged to; the caller
/// holds the spend ledger and must refuse the call if any would be exceeded.
/// `request` is the AuthZEN `{"action": {"name"}, "resource": {"type", "id"}}`
/// of the call; every hop must grant it (narrowing makes the leaf the tightest,
/// but each hop is checked).
pub fn check_call(
    v: &Verified,
    request: &Value,
    call: &Value,
    now: i64,
) -> Result<Vec<Value>, Fail> {
    let want =
        json!({"action": {"name": request["action"]["name"]}, "resource": request["resource"]});
    if !want["action"]["name"].is_string()
        || !want["resource"]["type"].is_string()
        || !want["resource"]["id"].is_string()
    {
        return fail(
            "malformed_call",
            "request needs action.name, resource.type and resource.id",
            None,
        );
    }
    if !v
        .hops
        .iter()
        .all(|h| h.att.iter().any(|a| covers(a, &want)))
    {
        return fail(
            "capability_missing",
            "the chain does not grant this action",
            None,
        );
    }
    let bad = |r: String| Fail {
        code: "malformed_call",
        reason: r,
        hop: None,
    };
    let c = call
        .as_object()
        .ok_or_else(|| bad("call must be an object".into()))?;
    only_keys(c, &["amount", "payee", "purpose"]).map_err(bad)?;
    let amount = c
        .get("amount")
        .map(|a| money(a, &[]))
        .transpose()
        .map_err(bad)?;
    let mut budgets = Vec::new();
    for (i, h) in v.hops.iter().enumerate() {
        let Some(cst) = &h.cst else { continue };
        let at = Some(i);
        for key in ["max_amount", "budget"] {
            let Some(limit) = cst.get(key) else { continue };
            let (lim, cur) = money(limit, &["id"]).map_err(bad)?;
            let Some((val, ccur)) = &amount else {
                return fail("constraint_field_missing", "the call has no amount", at);
            };
            if *ccur != cur {
                return fail("currency_mismatch", format!("{key} is in {cur}"), at);
            }
            if key == "max_amount" && *val > lim {
                return fail("over_limit", "amount is above max_amount", at);
            }
            if key == "budget" {
                budgets
                    .push(json!({"jti": h.jti, "id": limit["id"], "value": lim, "currency": cur}));
            }
        }
        if let Some(Value::Array(payees)) = cst.get("payees") {
            match c.get("payee") {
                None => return fail("constraint_field_missing", "the call has no payee", at),
                Some(p) if !payees.contains(p) => {
                    return fail("payee_not_allowed", "payee is not in payees", at)
                }
                _ => {}
            }
        }
        if let Some(na) = cst.get("not_after").and_then(Value::as_i64) {
            if now > na {
                return fail("constraint_expired", "not_after has passed", at);
            }
        }
        if let Some(p) = cst.get("purpose") {
            match c.get("purpose") {
                None => return fail("constraint_field_missing", "the call has no purpose", at),
                Some(cp) if cp != p => return fail("purpose_mismatch", "purpose differs", at),
                _ => {}
            }
        }
    }
    Ok(budgets)
}

fn failure_json(f: &Fail) -> Value {
    json!({"valid": false, "reason_code": f.code, "reason": f.reason, "hop": f.hop})
}

fn verified_json(v: &Verified) -> Value {
    let leaf = v.hops.last().unwrap();
    json!({
        "valid": true,
        "reason_code": null,
        "root_principal": v.hops[0].iss,
        "audience": leaf.aud,
        "lineage": v.hops.iter().map(|h| h.jti.clone()).collect::<Vec<_>>(),
        "act": v.hops.iter().fold(Value::Null, |inner, h| if inner.is_null() {
            json!({"sub": h.aud})
        } else {
            json!({"sub": h.aud, "act": inner})
        }),
        "capabilities": leaf.att,
        "constraints": leaf.cst,
        "expires_at": leaf.exp,
        "hops": v.hops.iter().map(|h| json!({
            "jti": h.jti, "iss": h.iss, "aud": h.aud, "role": h.rol,
            "att": h.att, "cst": h.cst, "iat": h.iat, "nbf": h.nbf, "exp": h.exp,
        })).collect::<Vec<_>>(),
        "revocation": {
            "status": if v.revocation_checked { "checked" } else { "not_requested" },
            "ignored_statements": v.ignored_revocations,
        },
    })
}

/// JSON result of `verify`, for the bindings and other SDKs' vectors.
pub fn verify_json(
    token: &str,
    roots: &[String],
    revocations: Option<&[String]>,
    now: i64,
    expected_audience: Option<&str>,
) -> Value {
    match verify(token, roots, revocations, now, expected_audience) {
        Ok(v) => verified_json(&v),
        Err(f) => failure_json(&f),
    }
}

/// `verify_json` plus the verdict of `check_call` under `call`.
pub fn check_call_json(
    token: &str,
    roots: &[String],
    revocations: Option<&[String]>,
    now: i64,
    expected_audience: Option<&str>,
    request: &str,
    call: &str,
) -> Value {
    let v = match verify(token, roots, revocations, now, expected_audience) {
        Ok(v) => v,
        Err(f) => {
            let mut out = failure_json(&f);
            out["call"] = json!({"allowed": false, "reason_code": "chain_invalid"});
            return out;
        }
    };
    let mut out = verified_json(&v);
    let parse = |t: &str| {
        strict::parse(t.as_bytes(), 64 * 1024, 4, false).map_err(|e| Fail {
            code: "malformed_call",
            reason: e,
            hop: None,
        })
    };
    let verdict = parse(request)
        .and_then(|r| parse(call).map(|c| (r, c)))
        .and_then(|(r, c)| check_call(&v, &r, &c, now));
    out["call"] = match verdict {
        Ok(budgets) => json!({"allowed": true, "reason_code": null, "budgets": budgets}),
        Err(f) => {
            json!({"allowed": false, "reason_code": f.code, "reason": f.reason, "hop": f.hop})
        }
    };
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    pub fn key(seed: u8) -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let mut raw = vec![0xed, 0x01];
        raw.extend_from_slice(&sk.verifying_key().to_bytes());
        (sk, format!("did:key:z{}", bs58::encode(raw).into_string()))
    }

    pub fn sign(sk: &SigningKey, typ: &str, claims: &Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "typ": typ}).to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let s = sk.sign(format!("{h}.{p}").as_bytes()).to_bytes();
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(s))
    }

    const NOW: i64 = 1_800_000_000;

    /// Builds a chain over `cst` per hop (root first); key seeds 1, 2, 3, ...
    fn chain(csts: &[Option<Value>]) -> (String, String) {
        let (_, root) = key(1);
        let mut hops: Vec<String> = Vec::new();
        for (i, c) in csts.iter().enumerate() {
            let (sk, iss) = key(i as u8 + 1);
            let (_, aud) = key(i as u8 + 2);
            let mut claims = json!({
                "iss": iss, "aud": aud, "sub": root, "act": {"sub": aud}, "jti": format!("hop-{i:04}-xyz"),
                "iat": NOW - 100 + i as i64, "nbf": NOW - 100 + i as i64, "exp": NOW + 1000 - i as i64,
                "att": [{"action": {"name": "pay"}}], "rol": if i == 0 { "principal" } else { "agent" },
            });
            if let Some(p) = hops.last() {
                claims["prv"] = json!(strict::sha256_hex(p.as_bytes()));
            }
            if let Some(c) = c {
                claims["cst"] = c.clone();
            }
            hops.push(sign(&sk, TYP, &claims));
        }
        (hops.join("~"), root)
    }

    fn money_cst(v: i64) -> Value {
        json!({"max_amount": {"value": v, "currency": "USD"}})
    }

    #[test]
    fn three_hop_chain_verifies_with_only_the_root_key() {
        let (t, root) = chain(&[
            Some(money_cst(100)),
            Some(money_cst(50)),
            Some(money_cst(10)),
        ]);
        let v = verify(&t, &[root.clone()], Some(&[]), NOW, None).unwrap();
        assert_eq!(v.hops.len(), 3);
        assert_eq!(v.hops[0].iss, root);
        assert_eq!(
            verify(&t, &[key(9).1], None, NOW, None).err().unwrap().code,
            "untrusted_root"
        );
    }

    #[test]
    fn widened_or_dropped_constraint_is_refused_at_its_hop() {
        let (t, root) = chain(&[Some(money_cst(100)), Some(money_cst(150))]);
        let f = verify(&t, &[root], None, NOW, None).err().unwrap();
        assert_eq!((f.code, f.hop), ("constraint_widened", Some(1)));
        let (t, root) = chain(&[Some(money_cst(100)), None]);
        assert_eq!(
            verify(&t, &[root], None, NOW, None).err().unwrap().code,
            "constraint_dropped"
        );
    }

    #[test]
    fn revoking_a_hop_revokes_its_children_only_by_an_upstream_signer() {
        let (t, root) = chain(&[None, None, None]);
        let (sk2, did2) = key(2);
        let rev = sign(
            &sk2,
            REV_TYP,
            &json!({"iss": did2, "rev": "hop-0001-xyz", "iat": NOW}),
        );
        let f = verify(&t, &[root.clone()], Some(&[rev]), NOW, None)
            .err()
            .unwrap();
        assert_eq!((f.code, f.hop), ("revoked", Some(1)));
        // The leaf agent (key 4) cannot revoke an upstream hop.
        let (sk4, did4) = key(4);
        let rev = sign(
            &sk4,
            REV_TYP,
            &json!({"iss": did4, "rev": "hop-0001-xyz", "iat": NOW}),
        );
        let v = verify(&t, &[root], Some(&[rev]), NOW, None).unwrap();
        assert_eq!(v.ignored_revocations, 1);
    }

    #[test]
    fn call_over_limit_or_wrong_payee_is_refused() {
        let cst = json!({"max_amount": {"value": 100, "currency": "USD"}, "payees": ["acct:a"]});
        let (t, root) = chain(&[Some(cst.clone()), Some(cst)]);
        let v = verify(&t, &[root], None, NOW, None).unwrap();
        let ok = json!({"amount": {"value": 100, "currency": "USD"}, "payee": "acct:a"});
        let pay = json!({"action": {"name": "pay"}, "resource": {"type": "tool", "id": "bank"}});
        let refund =
            json!({"action": {"name": "refund"}, "resource": {"type": "tool", "id": "bank"}});
        assert!(check_call(&v, &pay, &ok, NOW).is_ok());
        let over = json!({"amount": {"value": 101, "currency": "USD"}, "payee": "acct:a"});
        assert_eq!(
            check_call(&v, &pay, &over, NOW).err().unwrap().code,
            "over_limit"
        );
        let other = json!({"amount": {"value": 1, "currency": "USD"}, "payee": "acct:b"});
        assert_eq!(
            check_call(&v, &pay, &other, NOW).err().unwrap().code,
            "payee_not_allowed"
        );
        let eur = json!({"amount": {"value": 1, "currency": "EUR"}, "payee": "acct:a"});
        assert_eq!(
            check_call(&v, &pay, &eur, NOW).err().unwrap().code,
            "currency_mismatch"
        );
        assert_eq!(
            check_call(&v, &refund, &ok, NOW).err().unwrap().code,
            "capability_missing"
        );
        assert_eq!(
            check_call(&v, &pay, &json!({}), NOW).err().unwrap().code,
            "constraint_field_missing"
        );
    }

    #[test]
    fn tampered_or_foreign_hops_are_refused() {
        let (t, root) = chain(&[None, None]);
        let (head, leaf) = t.rsplit_once('~').unwrap();
        let mut parts: Vec<String> = leaf.split('.').map(String::from).collect();
        let mut claims: Value = serde_json::from_slice(&strict::b64(&parts[1]).unwrap()).unwrap();
        claims["att"] = json!([{"action": {"name": "pay"}}, {"action": {"name": "refund"}}]);
        parts[1] = URL_SAFE_NO_PAD.encode(claims.to_string());
        let forged = format!("{head}~{}", parts.join("."));
        let f = verify(&forged, &[root], None, NOW, None).err().unwrap();
        assert_eq!(f.code, "bad_signature");
        assert_eq!(
            verify("a.b", &[], None, NOW, None).err().unwrap().code,
            "malformed"
        );
    }

    #[test]
    fn removed_reordered_or_spliced_hops_break_the_parent_digest() {
        let (t, root) = chain(&[None, None, None]);
        let h: Vec<&str> = t.split('~').collect();
        let roots = [root];
        let cut = format!("{}~{}", h[0], h[2]);
        assert_eq!(
            verify(&cut, &roots, None, NOW, None).err().unwrap().code,
            "parent_mismatch"
        );
        let swapped = format!("{}~{}~{}", h[0], h[2], h[1]);
        assert_eq!(
            verify(&swapped, &roots, None, NOW, None)
                .err()
                .unwrap()
                .code,
            "parent_mismatch"
        );
        assert_eq!(
            verify(h[1], &roots, None, NOW, None).err().unwrap().code,
            "parent_mismatch"
        );
        assert!(verify(&format!("{}~{}", h[0], h[1]), &roots, None, NOW, None).is_ok());
    }

    #[test]
    fn chain_size_grows_linearly_and_the_act_view_is_nested() {
        let size = |n: usize| chain(&vec![Some(money_cst(5)); n]).0.len();
        let (s1, s5, s20, s50) = (size(1), size(5), size(20), size(50));
        // Every hop adds about the same number of bytes (within 2 percent).
        let per_hop = (s50 - s20) as f64 / 30.0;
        assert!(
            ((s20 - s5) as f64 / 15.0 - per_hop).abs() / per_hop < 0.02,
            "{s1} {s5} {s20} {s50}"
        );
        // Linear bound: each later hop is the root's size plus its prv digest and separator.
        assert!(s50 <= s1 + 49 * (s1 + 128), "{s50} vs {s1}");
        let (t, root) = chain(&[None, None, None]);
        let v = verify_json(&t, &[root], None, NOW, None);
        assert_eq!(v["act"]["sub"], v["hops"][2]["aud"]);
        assert_eq!(v["act"]["act"]["act"]["sub"], v["hops"][0]["aud"]);
    }

    #[test]
    fn a_p256_agent_can_sign_a_hop_under_an_ed25519_principal() {
        use p256::ecdsa::signature::Signer as _;
        let (root_sk, root) = key(1);
        let p_sk = p256::ecdsa::SigningKey::from_slice(&[3u8; 32]).unwrap();
        let mut raw = vec![0x80, 0x24];
        raw.extend_from_slice(p_sk.verifying_key().to_encoded_point(true).as_bytes());
        let agent = format!("did:key:z{}", bs58::encode(raw).into_string());
        let (_, leaf) = key(9);
        let att = json!([{"action": {"name": "pay"}}]);
        let t1 = sign(
            &root_sk,
            TYP,
            &json!({"iss": root, "aud": agent, "sub": root, "act": {"sub": agent},
            "jti": "root-hop-1", "iat": NOW, "nbf": NOW, "exp": NOW + 60, "att": att, "rol": "principal"}),
        );
        let claims = json!({"iss": agent, "aud": leaf, "sub": root, "act": {"sub": leaf},
            "jti": "p256-hop-2", "iat": NOW, "nbf": NOW, "exp": NOW + 60, "att": att, "rol": "agent",
            "prv": strict::sha256_hex(t1.as_bytes())});
        let es = |alg: &str| {
            let h = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "typ": TYP}).to_string());
            let p = URL_SAFE_NO_PAD.encode(claims.to_string());
            let sig: p256::ecdsa::Signature = p_sk.sign(format!("{h}.{p}").as_bytes());
            format!(
                "{t1}~{h}.{p}.{}",
                URL_SAFE_NO_PAD.encode(sig.normalize_s().unwrap_or(sig).to_bytes())
            )
        };
        assert!(verify(&es("ES256"), &[root.clone()], None, NOW, None).is_ok());
        // An alg that does not match the key type is refused.
        assert_eq!(
            verify(&es("EdDSA"), &[root], None, NOW, None)
                .err()
                .unwrap()
                .code,
            "bad_signature"
        );
    }

    /// The shared cross-SDK vectors (also run by Python and spec/delegation/v2/verify.mjs).
    #[test]
    fn shared_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../spec/delegation/v2/chains.json"
        );
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let strs = |v: &Value| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect()
        };
        for v in doc["vectors"].as_array().unwrap() {
            let revs = (!v["revocations"].is_null()).then(|| strs(&v["revocations"]));
            let (token, roots, now) = (
                v["token"].as_str().unwrap(),
                strs(&v["roots"]),
                v["now"].as_i64().unwrap(),
            );
            let aud = v["expected_audience"].as_str();
            let out = if v["request"].is_null() {
                verify_json(token, &roots, revs.as_deref(), now, aud)
            } else {
                check_call_json(
                    token,
                    &roots,
                    revs.as_deref(),
                    now,
                    aud,
                    &v["request"].to_string(),
                    &v["call"].to_string(),
                )
            };
            let e = &v["expect"];
            assert_eq!(out["valid"], e["valid"], "{}: {out}", v["name"]);
            assert_eq!(out["reason_code"], e["reason_code"], "{}: {out}", v["name"]);
            if e.get("hop").is_some() {
                assert_eq!(out["hop"], e["hop"], "{}", v["name"]);
            }
            if e.get("call_allowed").is_some() {
                assert_eq!(out["call"]["allowed"], e["call_allowed"], "{}", v["name"]);
                assert_eq!(
                    out["call"]["reason_code"], e["call_reason"],
                    "{}",
                    v["name"]
                );
            }
        }
    }

    #[test]
    fn capabilities_are_structured_and_narrow_by_resource() {
        let any = json!([{"action": {"name": "pay"}}]);
        let bank = json!([{"action": {"name": "pay"}, "resource": {"type": "tool", "id": "bank"}}]);
        assert!(capabilities(Some(&json!(["pay"]))).is_err());
        assert!(capabilities(Some(&json!([{"action": {"name": "pay"}, "extra": 1}]))).is_err());
        assert!(covers(&any[0], &bank[0]));
        assert!(!covers(&bank[0], &any[0]));
        let other =
            json!({"action": {"name": "pay"}, "resource": {"type": "tool", "id": "crypto"}});
        assert!(!covers(&bank[0], &other));
    }

    fn random_cst(rng: &mut StdRng) -> Map<String, Value> {
        let mut m = Map::new();
        if rng.gen_bool(0.6) {
            m.insert(
                "max_amount".into(),
                json!({"value": rng.gen_range(0..1000), "currency": "USD"}),
            );
        }
        if rng.gen_bool(0.5) {
            let payees: Vec<String> = (0..rng.gen_range(1..4)).map(|i| format!("p{i}")).collect();
            m.insert("payees".into(), json!(payees));
        }
        if rng.gen_bool(0.4) {
            m.insert("not_after".into(), json!(rng.gen_range(0..100)));
        }
        if rng.gen_bool(0.3) {
            m.insert("purpose".into(), json!(["a", "b"][rng.gen_range(0..2)]));
        }
        m
    }

    /// Reference model: narrowing is per-member set inclusion.
    fn model_narrows(p: &Map<String, Value>, c: &Map<String, Value>) -> bool {
        p.iter().all(|(k, pv)| match c.get(k) {
            None => false,
            Some(cv) => match k.as_str() {
                "max_amount" => cv["value"].as_i64() <= pv["value"].as_i64(),
                "payees" => cv
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|x| pv.as_array().unwrap().contains(x)),
                "not_after" => cv.as_i64() <= pv.as_i64(),
                _ => cv == pv,
            },
        })
    }

    #[test]
    fn property_narrowing_matches_the_set_model() {
        let mut rng = StdRng::seed_from_u64(20261229);
        for _ in 0..20_000 {
            let (p, c) = (random_cst(&mut rng), random_cst(&mut rng));
            assert_eq!(
                narrows(Some(&p), Some(&c)).is_ok(),
                model_narrows(&p, &c),
                "{p:?} {c:?}"
            );
            // Reflexive, and transitive through any middle set.
            assert!(narrows(Some(&p), Some(&p)).is_ok());
            let m = random_cst(&mut rng);
            if narrows(Some(&p), Some(&m)).is_ok() && narrows(Some(&m), Some(&c)).is_ok() {
                assert!(narrows(Some(&p), Some(&c)).is_ok());
            }
        }
    }

    #[test]
    fn property_a_chain_verifies_iff_every_hop_narrows() {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..300 {
            let n = rng.gen_range(1..6);
            let csts: Vec<Map<String, Value>> = (0..n).map(|_| random_cst(&mut rng)).collect();
            let first_bad = (1..n).find(|&i| !model_narrows(&csts[i - 1], &csts[i]));
            let vals: Vec<Option<Value>> = csts
                .iter()
                .map(|m| Some(Value::Object(m.clone())))
                .collect();
            let (t, root) = chain(&vals);
            match (verify(&t, &[root], None, NOW, None), first_bad) {
                (Ok(_), None) => {}
                (Err(f), Some(i)) => assert_eq!(f.hop, Some(i)),
                (r, b) => panic!("verdict {:?} but model says first bad hop {b:?}", r.err()),
            }
        }
    }

    #[test]
    fn fuzz_random_bytes_never_panic_or_verify() {
        let mut rng = StdRng::seed_from_u64(99);
        let (t, root) = chain(&[Some(money_cst(5)), Some(money_cst(5))]);
        let roots = [root];
        for i in 0..20_000 {
            let mut b = t.clone().into_bytes();
            for _ in 0..rng.gen_range(1..4) {
                let at = rng.gen_range(0..b.len());
                b[at] = if i % 2 == 0 {
                    rng.gen()
                } else {
                    b"A_-.{}\"0"[rng.gen_range(0..8)]
                };
            }
            if let Ok(s) = String::from_utf8(b) {
                if s != t {
                    assert!(verify(&s, &roots, None, NOW, None).is_err());
                }
                let _ = check_call_json(
                    &s,
                    &roots,
                    None,
                    NOW,
                    None,
                    r#"{"action":{"name":"pay"},"resource":{"type":"t","id":"x"}}"#,
                    "{}",
                );
            }
        }
    }
}
