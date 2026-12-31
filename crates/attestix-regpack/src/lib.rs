//! Attestix regulation packs (`attestix-regpack/v1`): schema validation, the
//! canonical bytes a pack signature covers, and DSSE signature checks.
//!
//! A pack is data: a versioned JSON file that maps the items of one
//! regulation, standard or guidance document to the Attestix records that
//! support evidence for them. This crate decides only whether a pack file is
//! well formed and whether its signature verifies. Gap analysis, reports and
//! OSCAL output read the validated pack in Python.
//!
//! Rules beyond shape: the file is plain ASCII, has no duplicate keys and no
//! floats (so its canonical bytes are the same in Rust and Python), every
//! citation names a source declared in the pack, a citation marked verified
//! points at a verified source, and our own text never says "compliant".

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

pub const SCHEMA: &str = "attestix-regpack/v1";
/// DSSE payloadType of a signed pack. The payload is [`canonical`] bytes.
pub const PAYLOAD_TYPE: &str = "application/vnd.attestix.regpack+json";
/// Attestix record collections a pack may name in `evidence` and `checks`.
pub const RECORD_TYPES: &[&str] = &[
    "profile",
    "provenance",
    "audit_log",
    "assessments",
    "declarations",
    "risk_management",
    "post_market_monitoring_plan",
    "incident_procedure",
    "serious_incidents",
    "identity",
    "delegations",
    "credentials",
];
const KINDS: &[&str] = &["regulation", "standard", "framework", "guidance"];
const BINDING: &[&str] = &["binding", "voluntary", "supervisory_guidance"];
const VERIFICATION: &[&str] = &["verified", "unverified"];
/// Fields holding our own words, where "compliant" is refused.
const OWN_WORDS: &[&str] = &[
    "notice",
    "scope_note",
    "obligation",
    "attestix_cannot",
    "lawyer_note",
    "in_force_note",
];

// ---------------------------------------------------------------------------
// Strict parse: serde_json keeps the last of two equal keys; a pack must not
// have any, because the two readers could then disagree on its content.
// ---------------------------------------------------------------------------

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Err(E::custom("floats are not allowed in a pack"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let Strict(v) = map.next_value()?;
            if out.insert(k.clone(), v).is_some() {
                return Err(de::Error::custom(format!("duplicate key {k:?}")));
            }
        }
        Ok(Value::Object(out))
    }
}

/// Parse with duplicate keys and floats refused, ASCII only.
pub fn parse(pack_json: &str) -> Result<Value, String> {
    if let Some(pos) = pack_json.bytes().position(|b| b >= 0x80) {
        return Err(format!(
            "pack must be plain ASCII (non-ASCII byte at offset {pos})"
        ));
    }
    let mut de = serde_json::Deserializer::from_str(pack_json);
    let Strict(v) =
        Strict::deserialize(&mut de).map_err(|e| format!("pack is not valid JSON: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing data after the pack: {e}"))?;
    Ok(v)
}

/// Canonical bytes: keys sorted, no whitespace. Equal to Attestix
/// `canonicalize_json` for packs (ASCII, integers only).
pub fn canonical(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => attestix_core::canonical::push_str(out, s),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(x, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            // Sort here: another crate in the workspace may turn on
            // serde_json's preserve_order, which changes Map iteration.
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                attestix_core::canonical::push_str(out, k);
                out.push(b':');
                write_canonical(&m[k.as_str()], out);
            }
            out.push(b'}');
        }
    }
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// Schema checks. Every problem is collected, so one run lists them all.
// ---------------------------------------------------------------------------

struct Ctx {
    errors: Vec<String>,
}

impl Ctx {
    fn err(&mut self, at: &str, msg: impl fmt::Display) {
        self.errors.push(format!("{at}: {msg}"));
    }

    fn keys(&mut self, at: &str, m: &Map<String, Value>, required: &[&str], optional: &[&str]) {
        for k in required {
            if !m.contains_key(*k) {
                self.err(at, format!("missing required field {k:?}"));
            }
        }
        for k in m.keys() {
            if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
                self.err(at, format!("unknown field {k:?}"));
            }
        }
    }

    fn text<'a>(&mut self, at: &str, m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
        match m.get(k) {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => {
                if OWN_WORDS.contains(&k) && says_compliant(s) {
                    self.err(
                        at,
                        format!("{k} says \"compliant\"; write \"supports evidence for\""),
                    );
                }
                Some(s)
            }
            Some(_) => {
                self.err(at, format!("{k} must be a non-empty string"));
                None
            }
        }
    }

    fn one_of(&mut self, at: &str, m: &Map<String, Value>, k: &str, allowed: &[&str]) {
        if let Some(s) = self.text(at, m, k) {
            if !allowed.contains(&s) {
                self.err(at, format!("{k} must be one of {allowed:?}, got {s:?}"));
            }
        }
    }

    fn date(&mut self, at: &str, m: &Map<String, Value>, k: &str) {
        if let Some(s) = self.text(at, m, k) {
            if !is_date(s) {
                self.err(at, format!("{k} must be a YYYY-MM-DD date, got {s:?}"));
            }
        }
    }

    fn url(&mut self, at: &str, m: &Map<String, Value>, k: &str) {
        if let Some(s) = self.text(at, m, k) {
            if !s.starts_with("https://") || s.contains(char::is_whitespace) {
                self.err(at, format!("{k} must be an https URL, got {s:?}"));
            }
        }
    }

    fn boolean(&mut self, at: &str, m: &Map<String, Value>, k: &str) -> Option<bool> {
        match m.get(k) {
            None => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => {
                self.err(at, format!("{k} must be true or false"));
                None
            }
        }
    }

    fn object<'a>(
        &mut self,
        at: &str,
        v: Option<&'a Value>,
        k: &str,
    ) -> Option<&'a Map<String, Value>> {
        match v {
            None => None,
            Some(Value::Object(m)) => Some(m),
            Some(_) => {
                self.err(at, format!("{k} must be an object"));
                None
            }
        }
    }

    fn array<'a>(&mut self, at: &str, v: Option<&'a Value>, k: &str) -> &'a [Value] {
        match v {
            None => &[],
            Some(Value::Array(a)) => a,
            Some(_) => {
                self.err(at, format!("{k} must be an array"));
                &[]
            }
        }
    }

    fn strings(&mut self, at: &str, m: &Map<String, Value>, k: &str) -> Vec<String> {
        let mut out = Vec::new();
        for v in self.array(at, m.get(k), k) {
            match v.as_str() {
                Some(s) if !s.trim().is_empty() => out.push(s.to_owned()),
                _ => self.err(at, format!("{k} must hold non-empty strings")),
            }
        }
        out
    }
}

fn says_compliant(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.match_indices("compliant").any(|(i, _)| {
        // "non-compliant" describes a failure, not a claim; allow it.
        !lower[..i].ends_with("non-")
    })
}

fn is_slug(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'.' || *c == b'_'
        })
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().ok();
    matches!((num(0..4), num(5..7), num(8..10)), (Some(y), Some(m), Some(d)) if y >= 1990 && (1..=12).contains(&m) && (1..=31).contains(&d))
}

fn is_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
}

/// Facts about a valid pack.
#[derive(Debug, PartialEq)]
pub struct Summary {
    pub id: String,
    pub version: String,
    pub items: usize,
    pub digest: String,
}

/// Validate a pack file. Returns the summary, or every problem found.
pub fn validate(pack_json: &str) -> Result<Summary, Vec<String>> {
    let v = parse(pack_json).map_err(|e| vec![e])?;
    let mut c = Ctx { errors: Vec::new() };
    let Some(top) = v.as_object() else {
        return Err(vec!["pack must be a JSON object".into()]);
    };
    c.keys(
        "pack",
        top,
        &[
            "schema",
            "id",
            "version",
            "title",
            "kind",
            "binding",
            "jurisdiction",
            "last_reviewed",
            "notice",
            "roles",
            "sources",
            "items",
        ],
        &[
            "scope_note",
            "copyright",
            "risk_classes",
            "conditions",
            "groups",
            "tables",
            "legacy",
        ],
    );
    if top.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        c.err("pack", format!("schema must be {SCHEMA:?}"));
    }
    let id = c.text("pack", top, "id").unwrap_or("").to_owned();
    if !id.is_empty() && !is_slug(&id) {
        c.err("pack", format!("id {id:?} must be a lowercase slug"));
    }
    let version = c.text("pack", top, "version").unwrap_or("").to_owned();
    if !version.is_empty() && !is_semver(&version) {
        c.err(
            "pack",
            format!("version {version:?} must be MAJOR.MINOR.PATCH"),
        );
    }
    for k in ["title", "jurisdiction", "notice", "scope_note", "copyright"] {
        c.text("pack", top, k);
    }
    c.one_of("pack", top, "kind", KINDS);
    c.one_of("pack", top, "binding", BINDING);
    c.date("pack", top, "last_reviewed");

    let slug_keys = |c: &mut Ctx, k: &str| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Some(m) = c.object("pack", top.get(k), k) {
            if k != "tables" && k != "legacy" && m.is_empty() {
                c.err("pack", format!("{k} must not be empty"));
            }
            for (name, desc) in m {
                if !is_slug(name) {
                    c.err("pack", format!("{k} key {name:?} must be a slug"));
                }
                if !desc.as_str().is_some_and(|s| !s.trim().is_empty()) {
                    c.err(
                        "pack",
                        format!("{k}.{name} must be a non-empty description"),
                    );
                }
                out.insert(name.clone());
            }
        }
        out
    };
    let roles = slug_keys(&mut c, "roles");
    let conditions = slug_keys(&mut c, "conditions");
    c.object("pack", top.get("tables"), "tables");
    c.object("pack", top.get("legacy"), "legacy");
    let risk_classes: BTreeSet<String> =
        c.strings("pack", top, "risk_classes").into_iter().collect();

    let mut groups = BTreeSet::new();
    for (i, g) in c
        .array("pack", top.get("groups"), "groups")
        .iter()
        .enumerate()
    {
        let at = format!("groups[{i}]");
        let Some(g) = c.object(&at, Some(g), "group") else {
            continue;
        };
        c.keys(&at, g, &["id", "title"], &[]);
        c.text(&at, g, "title");
        if let Some(gid) = c.text(&at, g, "id") {
            if !groups.insert(gid.to_owned()) {
                c.err(&at, format!("duplicate group id {gid:?}"));
            }
        }
    }

    // Sources: id -> verified?
    let mut sources = std::collections::BTreeMap::new();
    let src_list = c.array("pack", top.get("sources"), "sources");
    if src_list.is_empty() {
        c.err("pack", "sources must list at least one source");
    }
    for (i, s) in src_list.iter().enumerate() {
        let at = format!("sources[{i}]");
        let Some(s) = c.object(&at, Some(s), "source") else {
            continue;
        };
        c.keys(
            &at,
            s,
            &["id", "title", "publisher", "url", "verification"],
            &[
                "retrieved",
                "sha256",
                "version_date",
                "note",
                "verification_method",
            ],
        );
        for k in ["title", "publisher", "note", "verification_method"] {
            c.text(&at, s, k);
        }
        c.url(&at, s, "url");
        c.one_of(&at, s, "verification", VERIFICATION);
        c.date(&at, s, "version_date");
        c.date(&at, s, "retrieved");
        if let Some(h) = c.text(&at, s, "sha256") {
            if h.len() != 64
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                c.err(&at, "sha256 must be 64 lowercase hex digits");
            }
        }
        let verified = s.get("verification").and_then(Value::as_str) == Some("verified");
        if verified {
            for k in ["retrieved", "verification_method"] {
                if !s.contains_key(k) {
                    c.err(&at, format!("a verified source needs {k:?}"));
                }
            }
        } else if !s.contains_key("note") {
            c.err(
                &at,
                "an unverified source needs a note saying what is missing",
            );
        }
        if let Some(sid) = c.text(&at, s, "id") {
            if sources.insert(sid.to_owned(), verified).is_some() {
                c.err(&at, format!("duplicate source id {sid:?}"));
            }
        }
    }

    let items = c.array("pack", top.get("items"), "items");
    if items.is_empty() {
        c.err("pack", "items must list at least one item");
    }
    let mut seen = BTreeSet::new();
    for (i, it) in items.iter().enumerate() {
        let Some(it) = c.object(&format!("items[{i}]"), Some(it), "item") else {
            continue;
        };
        let iid = it.get("id").and_then(Value::as_str).unwrap_or("");
        let at = format!("items[{i}] {iid}");
        c.keys(
            &at,
            it,
            &[
                "id",
                "title",
                "citation",
                "obligation",
                "evidence",
                "attestix_cannot",
                "applicability",
                "lawyer_review",
            ],
            &["group", "checks", "lawyer_note", "legacy", "related"],
        );
        if !is_slug(iid) {
            c.err(&at, "id must be a lowercase slug");
        } else if !seen.insert(iid.to_owned()) {
            c.err(&at, "duplicate item id");
        }
        for k in ["title", "obligation", "attestix_cannot", "lawyer_note"] {
            c.text(&at, it, k);
        }
        if let Some(g) = c.text(&at, it, "group") {
            if !groups.contains(g) {
                c.err(&at, format!("group {g:?} is not declared in groups"));
            }
        }
        c.strings(&at, it, "related");
        if c.boolean(&at, it, "lawyer_review") == Some(true) && !it.contains_key("lawyer_note") {
            c.err(
                &at,
                "lawyer_review is true, so lawyer_note must say what to review",
            );
        }
        if let Some(l) = c.object(&at, it.get("legacy"), "legacy") {
            c.keys(&at, l, &[], &["status"]);
            c.text(&at, l, "status");
        }

        if let Some(cit) = c.object(&at, it.get("citation"), "citation") {
            let cat = format!("{at} citation");
            c.keys(
                &cat,
                cit,
                &["source", "ref", "verified"],
                &["title", "url", "note"],
            );
            c.text(&cat, cit, "ref");
            c.text(&cat, cit, "title");
            c.text(&cat, cit, "note");
            c.url(&cat, cit, "url");
            let verified = c.boolean(&cat, cit, "verified");
            match c.text(&cat, cit, "source") {
                Some(src) => match sources.get(src) {
                    None => c.err(&cat, format!("source {src:?} is not declared in sources")),
                    Some(false) if verified == Some(true) => c.err(
                        &cat,
                        format!("marked verified but source {src:?} is unverified"),
                    ),
                    _ => {}
                },
                None => {}
            }
            if verified == Some(false) && !cit.contains_key("note") {
                c.err(&cat, "an unverified citation needs a note");
            }
        }

        for (j, e) in c
            .array(&at, it.get("evidence"), "evidence")
            .iter()
            .enumerate()
        {
            let eat = format!("{at} evidence[{j}]");
            let Some(e) = c.object(&eat, Some(e), "evidence") else {
                continue;
            };
            c.keys(&eat, e, &["record", "fields"], &[]);
            record_type(&mut c, &eat, e);
            c.strings(&eat, e, "fields");
        }
        for (j, k) in c.array(&at, it.get("checks"), "checks").iter().enumerate() {
            let kat = format!("{at} checks[{j}]");
            let Some(k) = c.object(&kat, Some(k), "check") else {
                continue;
            };
            c.keys(&kat, k, &["record"], &["field", "where"]);
            record_type(&mut c, &kat, k);
            c.text(&kat, k, "field");
            if let Some(w) = c.object(&kat, k.get("where"), "where") {
                if w.is_empty() || !w.values().all(|x| x.is_string() || x.is_boolean()) {
                    c.err(&kat, "where must map field names to strings or booleans");
                }
            }
        }

        if let Some(a) = c.object(&at, it.get("applicability"), "applicability") {
            let aat = format!("{at} applicability");
            c.keys(
                &aat,
                a,
                &["roles", "in_force"],
                &["risk_classes", "conditions", "in_force_note"],
            );
            c.date(&aat, a, "in_force");
            c.text(&aat, a, "in_force_note");
            let r = c.strings(&aat, a, "roles");
            if r.is_empty() {
                c.err(&aat, "roles must name at least one role");
            }
            for x in r {
                if !roles.contains(&x) {
                    c.err(&aat, format!("role {x:?} is not declared in roles"));
                }
            }
            for x in c.strings(&aat, a, "risk_classes") {
                if !risk_classes.contains(&x) {
                    c.err(
                        &aat,
                        format!("risk class {x:?} is not declared in risk_classes"),
                    );
                }
            }
            for x in c.strings(&aat, a, "conditions") {
                if !conditions.contains(&x) {
                    c.err(
                        &aat,
                        format!("condition {x:?} is not declared in conditions"),
                    );
                }
            }
        }
    }

    // Our own words anywhere else in the file (tables, legacy) are not scanned:
    // they hold labels from the cited texts.
    if c.errors.is_empty() {
        Ok(Summary {
            id,
            version,
            items: items.len(),
            digest: sha256_hex(&canonical(&v)),
        })
    } else {
        Err(c.errors)
    }
}

fn record_type(c: &mut Ctx, at: &str, m: &Map<String, Value>) {
    if let Some(r) = c.text(at, m, "record") {
        if !RECORD_TYPES.contains(&r) {
            c.err(
                at,
                format!("record {r:?} is not an Attestix record type {RECORD_TYPES:?}"),
            );
        }
    }
}

/// Canonical bytes of a valid pack: the DSSE payload a signer signs.
pub fn signing_payload(pack_json: &str) -> Result<Vec<u8>, String> {
    validate(pack_json).map_err(|e| e.join("\n"))?;
    Ok(canonical(&parse(pack_json)?))
}

/// Check a DSSE envelope over a pack. Returns the pack digest when a
/// signature verifies under `public_key` and the payload is this pack.
pub fn verify(pack_json: &str, envelope_json: &str, public_key: &[u8]) -> Result<String, String> {
    let payload = signing_payload(pack_json)?;
    let (ptype, signed) = attestix_core::verify::dsse_verify(envelope_json, public_key)?;
    if ptype != PAYLOAD_TYPE {
        return Err(format!(
            "envelope payloadType is {ptype:?}, expected {PAYLOAD_TYPE:?}"
        ));
    }
    if signed != payload {
        return Err(
            "signature is for different pack content (the pack was changed after signing)".into(),
        );
    }
    Ok(sha256_hex(&payload))
}

#[cfg(feature = "python")]
pub mod python {
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    /// Validate a pack. Returns `(id, version, item count, sha256 of canonical bytes)`;
    /// raises ValueError listing every problem, one per line.
    #[pyfunction]
    fn validate(pack_json: &str) -> PyResult<(String, String, usize, String)> {
        let s = crate::validate(pack_json).map_err(|e| PyValueError::new_err(e.join("\n")))?;
        Ok((s.id, s.version, s.items, s.digest))
    }

    /// Canonical bytes of a valid pack (the DSSE payload to sign).
    #[pyfunction]
    fn signing_payload<'py>(py: Python<'py>, pack_json: &str) -> PyResult<Bound<'py, PyBytes>> {
        let b = crate::signing_payload(pack_json).map_err(PyValueError::new_err)?;
        Ok(PyBytes::new(py, &b))
    }

    /// Verify a DSSE envelope over a pack under a raw Ed25519 public key.
    /// Returns the pack digest; raises ValueError when it does not verify.
    #[pyfunction]
    fn verify(pack_json: &str, envelope_json: &str, public_key: &[u8]) -> PyResult<String> {
        crate::verify(pack_json, envelope_json, public_key).map_err(PyValueError::new_err)
    }

    /// Adds this crate's functions to `m` (the `attestix_core` wheel calls it).
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(validate, m)?)?;
        m.add_function(wrap_pyfunction!(signing_payload, m)?)?;
        m.add_function(wrap_pyfunction!(verify, m)?)?;
        m.add("SCHEMA", crate::SCHEMA)?;
        m.add("PAYLOAD_TYPE", crate::PAYLOAD_TYPE)?;
        m.add("RECORD_TYPES", crate::RECORD_TYPES.to_vec())?;
        m.add("__version__", env!("CARGO_PKG_VERSION"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn pack() -> Value {
        json!({
            "schema": SCHEMA, "id": "test-pack", "version": "1.0.0", "title": "Test",
            "kind": "regulation", "binding": "binding", "jurisdiction": "EU",
            "last_reviewed": "2026-12-29", "notice": "Supports evidence for review only.",
            "roles": {"provider": "Provider"},
            "risk_classes": ["high"],
            "conditions": {"personal-data": "Processes personal data"},
            "sources": [
                {"id": "reg", "title": "Reg", "publisher": "EU", "url": "https://eur-lex.europa.eu/x",
                 "verification": "verified", "retrieved": "2026-12-29", "verification_method": "article titles matched"},
                {"id": "sec", "title": "Secondary", "publisher": "X", "url": "https://example.org/x",
                 "verification": "unverified", "note": "official copy not reachable"}
            ],
            "items": [{
                "id": "art-9", "title": "Risk management", "obligation": "Keep a risk process.",
                "citation": {"source": "reg", "ref": "Article 9", "verified": true},
                "evidence": [{"record": "risk_management", "fields": ["known_risks"]}],
                "checks": [{"record": "risk_management"}],
                "attestix_cannot": "Judge whether the risks are complete.",
                "applicability": {"roles": ["provider"], "risk_classes": ["high"], "in_force": "2027-12-02"},
                "lawyer_review": false
            }]
        })
    }

    fn errs(v: &Value) -> Vec<String> {
        validate(&v.to_string()).err().unwrap_or_default()
    }

    #[test]
    fn valid_pack_passes_and_digest_is_stable() {
        let a = validate(&pack().to_string()).unwrap();
        assert_eq!(a.id, "test-pack");
        assert_eq!(a.items, 1);
        // Same content, different key order and whitespace: same digest.
        let pretty = serde_json::to_string_pretty(&pack()).unwrap();
        assert_eq!(validate(&pretty).unwrap().digest, a.digest);
    }

    #[test]
    fn rejects_shape_problems() {
        let mut v = pack();
        v["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("attestix_cannot");
        assert!(errs(&v)[0].contains("attestix_cannot"));

        let mut v = pack();
        v["items"][0]["citation"]["source"] = json!("nowhere");
        assert!(errs(&v)
            .iter()
            .any(|e| e.contains("not declared in sources")));

        let mut v = pack();
        v["items"][0]["citation"]["source"] = json!("sec");
        assert!(errs(&v).iter().any(|e| e.contains("unverified")));

        let mut v = pack();
        v["items"][0]["checks"][0]["record"] = json!("spreadsheet");
        assert!(errs(&v)
            .iter()
            .any(|e| e.contains("not an Attestix record type")));

        let mut v = pack();
        v["items"][0]["applicability"]["roles"] = json!(["importer"]);
        assert!(errs(&v).iter().any(|e| e.contains("not declared in roles")));

        let mut v = pack();
        v["items"][0]["lawyer_review"] = json!(true);
        assert!(errs(&v).iter().any(|e| e.contains("lawyer_note")));

        let mut v = pack();
        let first = v["items"][0].clone();
        v["items"].as_array_mut().unwrap().push(first);
        assert!(errs(&v).iter().any(|e| e.contains("duplicate item id")));

        let mut v = pack();
        v["surprise"] = json!(1);
        assert!(errs(&v).iter().any(|e| e.contains("unknown field")));
    }

    #[test]
    fn refuses_compliant_wording_in_our_text() {
        let mut v = pack();
        v["items"][0]["obligation"] = json!("Makes the system compliant.");
        assert!(errs(&v).iter().any(|e| e.contains("supports evidence for")));
        v["items"][0]["obligation"] = json!("Lists non-compliant items.");
        assert!(errs(&v).is_empty());
        // Official titles may use the word.
        v["items"][0]["citation"]["title"] = json!("Compliant AI systems which present a risk");
        assert!(errs(&v).is_empty());
    }

    #[test]
    fn refuses_non_ascii_duplicates_and_floats() {
        let s = pack().to_string();
        assert!(validate(&s.replacen("Test", "T\u{e9}st", 1)).unwrap_err()[0].contains("ASCII"));
        assert!(
            validate(&s.replacen("{", "{\"id\":\"x\",", 1)).unwrap_err()[0]
                .contains("duplicate key")
        );
        assert!(validate(&s.replacen("{", "{\"n\":1.5,", 1)).unwrap_err()[0].contains("floats"));
    }

    fn envelope(sk: &SigningKey, ptype: &str, payload: &[u8]) -> String {
        let sig = sk
            .sign(&attestix_core::verify::pae(ptype, payload))
            .to_bytes();
        json!({"payloadType": ptype, "payload": STANDARD.encode(payload),
               "signatures": [{"keyid": "k", "sig": STANDARD.encode(sig)}]})
        .to_string()
    }

    #[test]
    fn signature_round_trip_and_tamper() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let p = pack().to_string();
        let env = envelope(&sk, PAYLOAD_TYPE, &signing_payload(&p).unwrap());
        let digest = verify(&p, &env, &pk).unwrap();
        assert_eq!(digest, validate(&p).unwrap().digest);

        // Reformatting does not break the signature; changing content does.
        let pretty = serde_json::to_string_pretty(&pack()).unwrap();
        assert!(verify(&pretty, &env, &pk).is_ok());
        let mut changed = pack();
        changed["items"][0]["obligation"] = json!("Something else.");
        assert!(verify(&changed.to_string(), &env, &pk)
            .unwrap_err()
            .contains("changed after signing"));

        let other = SigningKey::generate(&mut rand::rngs::OsRng)
            .verifying_key()
            .to_bytes();
        assert!(verify(&p, &env, &other).is_err());
        let wrong_type = envelope(&sk, "application/json", &signing_payload(&p).unwrap());
        assert!(verify(&p, &wrong_type, &pk)
            .unwrap_err()
            .contains("payloadType"));
    }
}
