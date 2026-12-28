//! Attestix portable anchoring (optional; the default provider is `none`).
//!
//! Only the public tick record (`type, root, time, signer, signature,
//! witnesses`) reaches a provider. Receipts verify from the receipt and the
//! verifier's own trust file: never the writer's keys, config, RPC or vendor.
//! Python bindings are built by maturin with `--features python`.

pub mod evm;
pub mod journal;
pub mod net;
pub mod provider;
pub mod receipt;
pub mod rfc3161;
pub mod signer;
pub mod trust;
pub mod witness;

use serde_json::{json, Map, Value};

use journal::Journal;
use provider::*;
use receipt::{PublicRecord, Receipt, Root};
use trust::Trust;

/// Provider `none`: anchoring off. Its receipt verifies as "not anchored", never Verified.
pub struct NonePublisher {
    name: String,
}

impl AnchorPublisher for NonePublisher {
    fn describe(&self) -> Description {
        Description {
            provider: "none".into(),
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
        Ok(Outcome::Final(Receipt::new(
            "none",
            &self.name,
            record,
            true,
            Map::new(),
        )))
    }
}

pub const BUILTIN: &[&str] = &["none", "witness", "rfc3161", "evm"];

/// Build one provider from its config table (`type` plus options; no secrets).
pub fn build(name: &str, table: &Value) -> Result<Box<dyn AnchorPublisher>, String> {
    let mut rest = table
        .as_object()
        .cloned()
        .ok_or("provider config must be a table")?;
    let kind = rest
        .remove("type")
        .and_then(|t| t.as_str().map(str::to_string))
        .ok_or("provider config has no type")?;
    let rest = Value::Object(rest);
    let cfg_err =
        |e: serde_json::Error| format!("provider {name:.40} ({kind}): {}", receipt::clean(&e));
    match kind.as_str() {
        "none" if rest.as_object().unwrap().is_empty() => {
            Ok(Box::new(NonePublisher { name: name.into() }))
        }
        "none" => Err("provider type none takes no options".into()),
        "witness" => Ok(Box::new(witness::WitnessPublisher::new(
            name,
            serde_json::from_value(rest).map_err(cfg_err)?,
        )?)),
        "rfc3161" => Ok(Box::new(rfc3161::TsaPublisher::new(
            name,
            serde_json::from_value(rest).map_err(cfg_err)?,
        )?)),
        "evm" => Ok(Box::new(evm::EvmPublisher::new(
            name,
            serde_json::from_value(rest).map_err(cfg_err)?,
        )?)),
        other => Err(format!("unknown provider type {other:.40}")),
    }
}

/// Verify one receipt for `root` against the verifier's trust. Never fails open.
pub fn verify(r: &Receipt, root: &Root, trust: &Trust, offline: bool) -> Verification {
    if r.root != root.hex() {
        return Verification::of(
            r,
            Mode::Offline,
            Status::Invalid,
            "receipt is for a different root",
        );
    }
    // Proofs bind the root; the instance signature binds the rest of the record.
    if r.record.as_ref().is_some_and(|rec| !rec.signature_valid()) {
        return Verification::of(
            r,
            Mode::Offline,
            Status::Invalid,
            "record signature does not verify",
        );
    }
    match r.provider.as_str() {
        "none" => Verification::of(r, Mode::Offline, Status::Unsupported, "not anchored"),
        "witness" => witness::verify(r, trust),
        "rfc3161" => rfc3161::verify(r, trust),
        "evm" | "legacy_eas" => evm::verify(r, trust, offline),
        _ => Verification::of(
            r,
            Mode::Offline,
            Status::Unsupported,
            "no verifier for this provider",
        ),
    }
}

/// Strict parse then verify; a receipt that does not parse is Invalid.
pub fn verify_text(receipt: &str, root_hex: &str, trust: &Trust, offline: bool) -> Verification {
    let unparsed = |m: String| Verification {
        provider: "unknown".into(),
        instance: "unknown".into(),
        status: Status::Invalid,
        proven_time: None,
        time_source: None,
        mode: Mode::Offline,
        detail: m,
    };
    let root = match Root::from_hex(root_hex) {
        Ok(r) => r,
        Err(e) => return unparsed(e),
    };
    match Receipt::parse(receipt) {
        Ok(r) => verify(&r, &root, trust, offline),
        Err(e) => unparsed(e),
    }
}

/// Publish to one configured provider. Errors are reported, never raised, so one
/// failing provider never blocks another.
pub fn publish_json(
    name: &str,
    table: &Value,
    record: &PublicRecord,
    journal: &mut dyn Journal,
) -> Value {
    let kind = table
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(40)
        .collect::<String>();
    let result = build(name, table)
        .map_err(AnchorError::Permanent)
        .and_then(|p| p.publish(record, journal));
    outcome_json(name, &kind, result)
}

pub fn refresh_json(
    name: &str,
    table: &Value,
    receipt: &Receipt,
    journal: &mut dyn Journal,
) -> Value {
    let kind = table
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(40)
        .collect::<String>();
    let result = build(name, table)
        .map_err(AnchorError::Permanent)
        .and_then(|p| p.refresh(receipt, journal));
    outcome_json(name, &kind, result)
}

fn outcome_json(name: &str, kind: &str, r: Result<Outcome, AnchorError>) -> Value {
    match r {
        Ok(o) => {
            json!({"ok": true, "instance": name, "provider": kind, "status": o.receipt().status, "receipt": o.receipt()})
        }
        Err(e) => {
            json!({"ok": false, "instance": name, "provider": kind, "error": e.kind(), "detail": e.message()})
        }
    }
}

#[cfg(feature = "python")]
mod python {
    use super::{build, evm, journal, publish_json, read_seed, receipt, refresh_json, trust, verify_text, witness};
    use super::{Mode, PublicRecord, Receipt, Status, Trust, Value, Verification, BUILTIN};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    fn val(e: String) -> PyErr {
        PyValueError::new_err(e)
    }

    fn json_arg(s: &str, what: &str) -> PyResult<Value> {
        receipt::check_strict(s).map_err(|e| val(format!("{what}: {e}")))?;
        serde_json::from_str(s).map_err(|_| val(format!("{what} is not JSON")))
    }

    /// Publish `record_json` to one provider; returns a JSON result (receipt or error).
    #[pyfunction]
    fn publish(
        py: Python<'_>,
        name: &str,
        provider_json: &str,
        record_json: &str,
        journal_path: &str,
    ) -> PyResult<String> {
        let table = json_arg(provider_json, "provider config")?;
        let record = PublicRecord::parse(record_json).map_err(val)?;
        py.allow_threads(|| {
            let mut j = journal::FileJournal::open(journal_path).map_err(val)?;
            Ok(publish_json(name, &table, &record, &mut j).to_string())
        })
    }

    #[pyfunction]
    fn refresh(
        py: Python<'_>,
        name: &str,
        provider_json: &str,
        receipt_json: &str,
        journal_path: &str,
    ) -> PyResult<String> {
        let table = json_arg(provider_json, "provider config")?;
        let r = Receipt::parse(receipt_json).map_err(val)?;
        py.allow_threads(|| {
            let mut j = journal::FileJournal::open(journal_path).map_err(val)?;
            Ok(refresh_json(name, &table, &r, &mut j).to_string())
        })
    }

    /// Verify a receipt for `root_hex` with the verifier's trust (JSON). Returns a JSON Verification.
    #[pyfunction]
    #[pyo3(signature = (receipt_json, root_hex, trust_json, offline=false))]
    fn verify(
        py: Python<'_>,
        receipt_json: &str,
        root_hex: &str,
        trust_json: &str,
        offline: bool,
    ) -> PyResult<String> {
        let trust = Trust::parse(trust_json).map_err(val)?;
        Ok(py.allow_threads(|| {
            serde_json::to_string(&verify_text(receipt_json, root_hex, &trust, offline)).unwrap()
        }))
    }

    #[pyfunction]
    fn evaluate(verifications_json: &str, policy_json: &str) -> PyResult<String> {
        let vs: Vec<Value> = serde_json::from_str(verifications_json)
            .map_err(|_| val("verifications must be a JSON list".into()))?;
        let status = |s: &str| match s {
            "verified" => Status::Verified,
            "pending" => Status::Pending,
            "invalid" => Status::Invalid,
            "untrusted" => Status::Untrusted,
            "unavailable" => Status::Unavailable,
            _ => Status::Unsupported,
        };
        let vs: Vec<Verification> = vs
            .iter()
            .map(|v| Verification {
                provider: v["provider"].as_str().unwrap_or("").into(),
                instance: v["instance"].as_str().unwrap_or("").into(),
                status: status(v["status"].as_str().unwrap_or("")),
                proven_time: None,
                time_source: None,
                mode: Mode::Offline,
                detail: v["detail"].as_str().unwrap_or("").into(),
            })
            .collect();
        let p: trust::Policy = serde_json::from_str(policy_json)
            .map_err(|e| val(format!("verify policy: {}", receipt::clean(&e))))?;
        Ok(serde_json::to_string(&trust::evaluate(&vs, &p)).unwrap())
    }

    #[pyfunction]
    fn describe(name: &str, provider_json: &str) -> PyResult<String> {
        let p = build(name, &json_arg(provider_json, "provider config")?).map_err(val)?;
        Ok(serde_json::to_string(&p.describe()).unwrap())
    }

    #[pyfunction]
    fn legacy_receipt(entry_json: &str) -> PyResult<String> {
        Ok(evm::legacy_receipt(&json_arg(entry_json, "anchor entry")?)
            .map_err(val)?
            .to_json())
    }

    #[pyfunction]
    fn journal_status(journal_path: &str) -> PyResult<String> {
        let j = journal::FileJournal::open(journal_path).map_err(val)?;
        Ok(journal::summary(&j, receipt::now()).to_string())
    }

    /// The EAS schema uid of the legacy Attestix schema (resolver 0, revocable).
    #[pyfunction]
    fn legacy_schema_uid() -> String {
        format!(
            "0x{}",
            hex::encode(evm::eas_schema_uid(evm::LEGACY_SCHEMA, &[0u8; 20], true))
        )
    }

    /// Run a witness service in this process (tests and small deployments).
    /// Returns the bound address. The key file holds a 32-byte hex seed.
    #[pyfunction]
    fn witness_serve(
        addr: &str,
        key_path: &str,
        allow: Vec<String>,
        log_path: &str,
    ) -> PyResult<(String, String)> {
        let svc = std::sync::Arc::new(
            witness::WitnessService::new(read_seed(key_path).map_err(val)?, allow, log_path)
                .map_err(val)?,
        );
        let did = svc.did().to_string();
        Ok((svc.spawn(addr).map_err(val)?, did))
    }

    #[pymodule]
    fn attestix_anchor(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(publish, m)?)?;
        m.add_function(wrap_pyfunction!(refresh, m)?)?;
        m.add_function(wrap_pyfunction!(verify, m)?)?;
        m.add_function(wrap_pyfunction!(evaluate, m)?)?;
        m.add_function(wrap_pyfunction!(describe, m)?)?;
        m.add_function(wrap_pyfunction!(legacy_receipt, m)?)?;
        m.add_function(wrap_pyfunction!(journal_status, m)?)?;
        m.add_function(wrap_pyfunction!(legacy_schema_uid, m)?)?;
        m.add_function(wrap_pyfunction!(witness_serve, m)?)?;
        m.add("BUILTIN", BUILTIN.to_vec())?;
        Ok(())
    }
}

/// A witness key file: 64 hex characters (the Ed25519 seed). Never printed.
pub fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let text =
        std::fs::read_to_string(path).map_err(|_| "cannot read witness key file".to_string())?;
    let mut seed = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut seed)
        .map_err(|_| "witness key file must hold 64 hex characters".to_string())?;
    Ok(seed)
}
