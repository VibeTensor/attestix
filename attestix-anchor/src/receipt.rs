//! Public tick record, anchor receipts and strict parsing.
//!
//! The record is the only data any provider sees. A receipt carries the record
//! and a provider proof; it never carries its own trust (keys, attesters, roots
//! come from the verifier's trust file).

use std::collections::BTreeSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Value};

pub const RECEIPT_TYPE: &str = "attestix.anchor-receipt/v1";
pub const RECORD_TYPE: &str = "attestix.anchor/v1";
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cosignature {
    pub did: String,
    pub signature: String,
}

/// The public tick record (`attestix.anchor/v1`). Nothing else leaves the host.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PublicRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub root: String,
    pub time: String,
    pub signer: String,
    pub signature: String,
    #[serde(default)]
    pub witnesses: Vec<Cosignature>,
}

impl PublicRecord {
    pub fn parse(text: &str) -> Result<PublicRecord, String> {
        check_strict(text)?;
        let r: PublicRecord =
            serde_json::from_str(text).map_err(|e| format!("record: {}", clean(&e)))?;
        r.check()?;
        Ok(r)
    }

    pub fn check(&self) -> Result<(), String> {
        if self.record_type != RECORD_TYPE {
            return Err(format!("record type must be {RECORD_TYPE}"));
        }
        Root::from_hex(&self.root)?;
        parse_time(&self.time)?;
        Ok(())
    }

    pub fn root(&self) -> Result<Root, String> {
        Root::from_hex(&self.root)
    }

    /// The signed part, exactly as `attestix.audit.privacy.anchor_tick` signs it.
    pub fn body(&self) -> Value {
        json!({"type": self.record_type, "root": self.root, "time": self.time, "signer": self.signer})
    }

    pub fn signature_valid(&self) -> bool {
        verify_json(&self.signer, &self.body(), &self.signature)
    }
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
    /// None only for legacy EAS anchors, which predate tick records.
    pub record: Option<PublicRecord>,
    pub status: String,
    pub created: String,
    pub proof: Map<String, Value>,
}

impl Receipt {
    pub fn new(
        provider: &str,
        instance: &str,
        record: &PublicRecord,
        final_: bool,
        proof: Map<String, Value>,
    ) -> Receipt {
        Receipt {
            receipt_type: RECEIPT_TYPE.into(),
            provider: provider.into(),
            provider_version: 1,
            instance: instance.into(),
            root: record.root.clone(),
            hash_alg: "sha-256".into(),
            record: Some(record.clone()),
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
        if let Some(rec) = &r.record {
            rec.check()?;
            if rec.root != r.root {
                return Err("receipt root does not match its record".into());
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

// --- signatures (Attestix canonical JSON, Ed25519, base64url) ----------------

/// Sorted keys, no whitespace, raw UTF-8: `auth.crypto.canonicalize_json` for ASCII content.
pub fn canonical(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).expect("value serialises")
}

pub fn did_key_ed25519(did: &str) -> Result<[u8; 32], String> {
    let rest = did
        .strip_prefix("did:key:z")
        .ok_or("not an Ed25519 did:key")?;
    let b = bs58::decode(rest)
        .into_vec()
        .map_err(|_| "did:key is not base58")?;
    if b.len() != 34 || b[0] != 0xed || b[1] != 0x01 {
        return Err("not an Ed25519 did:key".into());
    }
    Ok(b[2..].try_into().unwrap())
}

pub fn ed25519_did_key(pk: &[u8; 32]) -> String {
    let mut b = vec![0xed, 0x01];
    b.extend_from_slice(pk);
    format!("did:key:z{}", bs58::encode(b).into_string())
}

pub fn sign_json(key: &SigningKey, body: &Value) -> String {
    URL_SAFE.encode(key.sign(&canonical(body)).to_bytes())
}

pub fn verify_json(did: &str, body: &Value, sig_b64: &str) -> bool {
    let Ok(pk) = did_key_ed25519(did) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(sig) = URL_SAFE.decode(sig_b64) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig) else {
        return false;
    };
    vk.verify(&canonical(body), &sig).is_ok()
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

    #[test]
    fn did_key_round_trips() {
        let pk = [7u8; 32];
        assert_eq!(did_key_ed25519(&ed25519_did_key(&pk)).unwrap(), pk);
        assert!(did_key_ed25519("did:key:zQ3s").is_err());
        assert!(did_key_ed25519("did:web:x").is_err());
    }
}
