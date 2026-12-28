//! Public deployment checkpoint, anchor receipts and strict parsing.
//!
//! The checkpoint is the only data any provider sees. A receipt carries it
//! and a provider proof; it never carries its own trust (keys, attesters, roots
//! come from the verifier's trust file).

use std::collections::BTreeSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

pub const RECEIPT_TYPE: &str = "attestix.anchor-receipt/v1";
pub const MAX_INPUT: usize = 256 * 1024;
pub const MAX_STRING: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root(pub [u8; 32]);

impl Root {
    pub fn from_hex(s: &str) -> Result<Root, String> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("root must be 64 lowercase hex characters".into());
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).map_err(|_| "root is not hex".to_string())?;
        Ok(Root(out))
    }

    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// What a provider may see: the deployment log's signed C2SP checkpoint, and
/// the tick roots it covers (salted, so they reveal nothing). Per-agent
/// checkpoints stay private inside each tick.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicCheckpoint {
    pub note: String,
    /// The tick root this publish is for, and its index in the deployment log.
    pub leaf: Root,
    pub index: u64,
    pub leaves: Vec<[u8; 32]>,
    pub parsed_size: u64,
    pub digest: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointIn {
    checkpoint: String,
    index: u64,
    leaves: Vec<String>,
}

impl PublicCheckpoint {
    /// From `{"checkpoint": note, "index": n, "leaves": [hex...]}`; the note
    /// must cover exactly these leaves.
    pub fn parse(text: &str) -> Result<PublicCheckpoint, String> {
        check_strict(text)?;
        let c: CheckpointIn =
            serde_json::from_str(text).map_err(|e| format!("checkpoint: {}", clean(&e)))?;
        let leaves = c
            .leaves
            .iter()
            .map(|l| Root::from_hex(l).map(|r| r.0))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(c.checkpoint, c.index, leaves)
    }

    pub fn new(
        note: String,
        index: u64,
        leaves: Vec<[u8; 32]>,
    ) -> Result<PublicCheckpoint, String> {
        let (_, p) = crate::note::parse(&note).map_err(|(_, m)| m)?;
        if p.size != leaves.len() as u64 || p.root != crate::note::root_of(&leaves) {
            return Err("checkpoint does not cover the given leaves".into());
        }
        let leaf = Root(
            *leaves
                .get(index as usize)
                .ok_or("index is outside the log")?,
        );
        Ok(PublicCheckpoint {
            note,
            leaf,
            index,
            parsed_size: p.size,
            digest: p.digest(),
            leaves,
        })
    }

    /// Hex of the anchored value, SHA-256 of the checkpoint body; journal key.
    pub fn key(&self) -> String {
        hex::encode(self.digest)
    }

    pub fn inclusion(&self) -> Inclusion {
        let proof =
            crate::note::inclusion_proof(&self.leaves, self.index as usize).unwrap_or_default();
        Inclusion {
            index: self.index,
            proof: proof.iter().map(hex::encode).collect(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Inclusion {
    pub index: u64,
    pub proof: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    #[serde(rename = "type")]
    pub receipt_type: String,
    pub provider: String,
    pub provider_version: u32,
    pub instance: String,
    pub root: String,
    pub hash_alg: String,
    /// The signed deployment checkpoint and the tick root's inclusion proof.
    /// None only for legacy EAS anchors, which predate the deployment log.
    pub checkpoint: Option<String>,
    pub inclusion: Option<Inclusion>,
    pub status: String,
    pub created: String,
    pub proof: Map<String, Value>,
}

impl Receipt {
    pub fn new(
        provider: &str,
        instance: &str,
        cp: &PublicCheckpoint,
        final_: bool,
        proof: Map<String, Value>,
    ) -> Receipt {
        Receipt {
            receipt_type: RECEIPT_TYPE.into(),
            provider: provider.into(),
            provider_version: 1,
            instance: instance.into(),
            root: cp.leaf.hex(),
            hash_alg: "sha-256".into(),
            checkpoint: Some(cp.note.clone()),
            inclusion: Some(cp.inclusion()),
            status: if final_ { "final" } else { "pending" }.into(),
            created: rfc3339(now()),
            proof,
        }
    }

    /// Strict parse: size limits, no duplicate keys, no unknown fields or major versions.
    pub fn parse(text: &str) -> Result<Receipt, String> {
        check_strict(text)?;
        let r: Receipt =
            serde_json::from_str(text).map_err(|e| format!("receipt: {}", clean(&e)))?;
        if r.receipt_type != RECEIPT_TYPE {
            return Err(format!("receipt type must be {RECEIPT_TYPE}"));
        }
        if r.provider_version != 1 {
            return Err(format!(
                "unsupported provider_version {}",
                r.provider_version
            ));
        }
        if r.hash_alg != "sha-256" {
            return Err("hash_alg must be sha-256".into());
        }
        if r.status != "final" && r.status != "pending" {
            return Err("status must be final or pending".into());
        }
        Root::from_hex(&r.root)?;
        if r.checkpoint.is_some() != r.inclusion.is_some() {
            return Err("checkpoint and inclusion come together".into());
        }
        if let Some(inc) = &r.inclusion {
            if inc.proof.len() > 64 || inc.proof.iter().any(|h| Root::from_hex(h).is_err()) {
                return Err("inclusion proof must be at most 64 hashes of 32 bytes".into());
            }
        }
        Ok(r)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("receipt serialises")
    }

    pub fn proof_str(&self, key: &str) -> Result<&str, String> {
        self.proof
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("proof.{key} missing"))
    }

    pub fn proof_u64(&self, key: &str) -> Result<u64, String> {
        self.proof
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("proof.{key} missing"))
    }
}

/// serde errors can quote input values (an RPC URL, say); keep only the shape.
pub fn clean(e: &serde_json::Error) -> String {
    let m = e.to_string();
    if m.starts_with("unknown field")
        || m.starts_with("missing field")
        || m.starts_with("duplicate field")
    {
        m.split(", expected").next().unwrap_or("").to_string()
    } else {
        format!("malformed JSON at line {} column {}", e.line(), e.column())
    }
}

// --- strict JSON -------------------------------------------------------------

struct NoDup;

impl<'de> DeserializeSeed<'de> for NoDup {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(NoDup)
    }
}

impl<'de> Visitor<'de> for NoDup {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<(), E> {
        if s.len() > MAX_STRING {
            return Err(E::custom("string field too large"));
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while a.next_element_seed(NoDup)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<(), A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(k) = m.next_key::<String>()? {
            if k.len() > 256 {
                return Err(A::Error::custom("key too large"));
            }
            if !seen.insert(k.clone()) {
                return Err(A::Error::custom(format!("duplicate key {k}")));
            }
            m.next_value_seed(NoDup)?;
        }
        Ok(())
    }
}

/// Reject oversized input, oversized strings and duplicate object keys.
pub fn check_strict(text: &str) -> Result<(), String> {
    if text.len() > MAX_INPUT {
        return Err("input too large".into());
    }
    let mut de = serde_json::Deserializer::from_str(text);
    NoDup.deserialize(&mut de).map_err(|e| {
        let m = e.to_string();
        if m.starts_with("duplicate key") || m.contains("too large") {
            m.split(" at line").next().unwrap_or("").to_string()
        } else {
            "malformed JSON".to_string()
        }
    })?;
    de.end().map_err(|_| "trailing data after JSON".to_string())
}

// --- time --------------------------------------------------------------------

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

pub fn rfc3339(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

/// RFC 3339 with an explicit offset (`Z` or `+HH:MM`), or a bare date (midnight UTC).
pub fn parse_time(s: &str) -> Result<i64, String> {
    let err = || format!("not an RFC 3339 time with offset: {:.40}", s);
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Result<i64, String> {
        let t = s.get(r).ok_or_else(err)?;
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse().map_err(|_| err())
        } else {
            Err(err())
        }
    };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(err());
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return Err(err());
    }
    let day = days_from_civil(y, mo, d) * 86_400;
    if b.len() == 10 {
        return Ok(day);
    }
    if b.len() < 16 || !(b[10] == b'T' || b[10] == b't' || b[10] == b' ') || b[13] != b':' {
        return Err(err());
    }
    let (h, mi) = (num(11..13)?, num(14..16)?);
    let mut i = 16;
    let mut sec = 0;
    if b.get(i) == Some(&b':') {
        sec = num(17..19)?;
        i = 19;
        if b.get(i) == Some(&b'.') {
            i += 1;
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
    }
    if h > 23 || mi > 59 || sec > 60 {
        return Err(err());
    }
    let off = match b.get(i) {
        Some(b'Z') | Some(b'z') if b.len() == i + 1 => 0,
        Some(&c @ (b'+' | b'-')) if b.len() == i + 6 && b[i + 3] == b':' => {
            let o = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
            if c == b'+' {
                o
            } else {
                -o
            }
        }
        _ => return Err(err()),
    };
    Ok(day + h * 3600 + mi * 60 + sec - off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trips() {
        for t in [0, 1_735_000_000, 1_798_416_000, 4_102_444_800] {
            assert_eq!(parse_time(&rfc3339(t)).unwrap(), t);
        }
        assert_eq!(
            parse_time("2026-12-28T00:06:00+00:00").unwrap(),
            parse_time("2026-12-28T00:06:00Z").unwrap()
        );
        assert_eq!(
            parse_time("2026-12-28T05:36:00.123+05:30").unwrap(),
            parse_time("2026-12-28T00:06:00Z").unwrap()
        );
        assert_eq!(
            parse_time("2026-12-28").unwrap(),
            parse_time("2026-12-28T00:00:00Z").unwrap()
        );
        for bad in [
            "2026-12-28T00:06:00",
            "2026-13-01",
            "x",
            "2026-12-28T25:00Z",
            "",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn strict_parser_rejects_duplicates_and_oversize() {
        assert!(check_strict(r#"{"a":1,"b":{"c":[1,{"d":2}]}}"#).is_ok());
        assert!(check_strict(r#"{"a":1,"a":2}"#)
            .unwrap_err()
            .contains("duplicate key a"));
        assert!(check_strict(r#"{"x":{"a":1,"a":2}}"#).is_err());
        assert!(check_strict(&format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_STRING + 1))).is_err());
        assert!(check_strict(&" ".repeat(MAX_INPUT + 1)).is_err());
        assert!(check_strict(r#"{"a":1} {"#).is_err());
    }
}
