//! Attestix portable anchoring (optional; the default provider is `none`).
//!
//! Only the deployment log's signed C2SP checkpoint (origin, size, root over
//! salted tick roots) reaches a provider. Receipts verify from the receipt and the
//! verifier's own trust file: never the writer's keys, config, RPC or vendor.
//! Python bindings are built by maturin with `--features python`.

#[cfg(feature = "erc4337")]
pub mod erc4337;
pub mod evm;
pub mod journal;
pub mod net;
pub mod note;
pub mod provider;
pub mod receipt;
pub mod rfc3161;
pub mod signer;
pub mod trust;
pub mod witness;

use serde_json::{json, Map, Value};

use journal::Journal;
use provider::*;
use receipt::{PublicCheckpoint, Receipt, Root};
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
        cp: &PublicCheckpoint,
        _journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        Ok(Outcome::Final(Receipt::new(
            "none",
            &self.name,
            cp,
            true,
            Map::new(),
        )))
    }
}

pub const BUILTIN: &[&str] = &[
    "none",
    "witness",
    "rfc3161",
    "evm",
    #[cfg(feature = "erc4337")]
    "erc4337",
];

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
        #[cfg(feature = "erc4337")]
        "erc4337" => Ok(Box::new(erc4337::Erc4337Publisher::new(
            name,
            serde_json::from_value(rest).map_err(cfg_err)?,
        )?)),
        other => Err(format!("unknown provider type {other:.40}")),
    }
}

/// Verify one receipt for `root` against the verifier's trust. Never fails open.
pub fn verify(r: &Receipt, root: &Root, trust: &Trust, offline: bool) -> Verification {
    let v = |s, d: &str| Verification::of(r, Mode::Offline, s, d);
    if r.root != root.hex() {
        return v(Status::Invalid, "receipt is for a different root");
    }
    if r.provider == "none" {
        return v(Status::Unsupported, "not anchored");
    }
    // The tick root must be in the deployment checkpoint, signed by a trusted
    // log key; providers then attest to SHA-256 of that checkpoint body.
    let (digest, note_text) = match (&r.checkpoint, &r.inclusion, r.provider.as_str()) {
        (None, None, "legacy_eas") => (root.0, String::new()),
        (Some(cp), Some(inc), p) if p != "legacy_eas" => {
            let logs: Vec<String> = trust.log.iter().map(|l| l.vkey.clone()).collect();
            let parsed = match note::check(cp, &logs) {
                Ok(p) => p,
                Err((s, m)) => return v(s, &m),
            };
            let proof: Result<Vec<[u8; 32]>, _> = inc
                .proof
                .iter()
                .map(|h| Root::from_hex(h).map(|r| r.0))
                .collect();
            if !proof
                .is_ok_and(|p| note::included(&root.0, inc.index, parsed.size, &parsed.root, &p))
            {
                return v(
                    Status::Invalid,
                    "tick root is not in the checkpointed deployment log",
                );
            }
            // The witness checks its cosignature lines against the full signed note.
            (parsed.digest(), cp.clone())
        }
        _ => {
            return v(
                Status::Invalid,
                "receipt has no checkpoint and inclusion proof",
            )
        }
    };
    match r.provider.as_str() {
        "witness" => witness::verify(r, &note_text, trust),
        "rfc3161" => rfc3161::verify(r, &digest, trust),
        "evm" | "legacy_eas" => evm::verify(r, &digest, trust, offline),
        _ => v(Status::Unsupported, "no verifier for this provider"),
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
    cp: &PublicCheckpoint,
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
        .and_then(|p| p.publish(cp, journal));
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
pub mod python {
    use super::{
        build, evm, journal, note, publish_json, read_seed, receipt, refresh_json, trust,
        verify_text, witness,
    };
    use super::{
        Mode, PublicCheckpoint, Receipt, Root, Status, Trust, Value, Verification, BUILTIN,
    };
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    fn val(e: String) -> PyErr {
        PyValueError::new_err(e)
    }

    fn json_arg(s: &str, what: &str) -> PyResult<Value> {
        receipt::check_strict(s).map_err(|e| val(format!("{what}: {e}")))?;
        serde_json::from_str(s).map_err(|_| val(format!("{what} is not JSON")))
    }

    /// Publish a checkpoint (`{"checkpoint", "index", "leaves"}` JSON) to one
    /// provider; returns a JSON result (receipt or error).
    #[pyfunction]
    fn publish(
        py: Python<'_>,
        name: &str,
        provider_json: &str,
        checkpoint_json: &str,
        journal_path: &str,
    ) -> PyResult<String> {
        let table = json_arg(provider_json, "provider config")?;
        let cp = PublicCheckpoint::parse(checkpoint_json).map_err(val)?;
        py.detach(|| {
            let mut j = journal::FileJournal::open(journal_path).map_err(val)?;
            Ok(publish_json(name, &table, &cp, &mut j).to_string())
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
        py.detach(|| {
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
        Ok(py.detach(|| {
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
        name: &str,
        log_vkeys: Vec<String>,
        state_path: &str,
        log_path: &str,
    ) -> PyResult<(String, String)> {
        let svc = std::sync::Arc::new(
            witness::WitnessService::new(
                read_seed(key_path).map_err(val)?,
                name,
                log_vkeys,
                state_path,
                log_path,
            )
            .map_err(val)?,
        );
        let vkey = svc.vkey();
        Ok((svc.spawn(addr).map_err(val)?, vkey))
    }

    /// Unsigned C2SP checkpoint body for the deployment log over these tick roots.
    #[pyfunction]
    fn checkpoint_body<'py>(
        py: Python<'py>,
        origin: &str,
        leaves: Vec<String>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let ls = leaves
            .iter()
            .map(|l| Root::from_hex(l).map(|r| r.0))
            .collect::<Result<Vec<_>, _>>()
            .map_err(val)?;
        Ok(PyBytes::new(
            py,
            &note::body(origin, ls.len() as u64, note::root_of(&ls)).map_err(val)?,
        ))
    }

    /// The signed note, given the log key's Ed25519 signature over the body.
    #[pyfunction]
    fn checkpoint_note(body: &[u8], public_key: &[u8], signature: &[u8]) -> PyResult<String> {
        let pk: [u8; 32] = public_key
            .try_into()
            .map_err(|_| val("public key must be 32 bytes".into()))?;
        note::signed(body, &pk, signature).map_err(val)
    }

    /// C2SP verifier key of the log (`origin+id+key`), for trust files and witnesses.
    #[pyfunction]
    fn log_vkey(origin: &str, public_key: &[u8]) -> PyResult<String> {
        let pk: [u8; 32] = public_key
            .try_into()
            .map_err(|_| val("public key must be 32 bytes".into()))?;
        Ok(note::vkey(origin, note::ALG_ED25519, &pk))
    }

    /// `{"origin", "size", "root"}` of a checkpoint note (no signature check).
    #[pyfunction]
    fn checkpoint_info(checkpoint: &str) -> PyResult<String> {
        let (_, p) = note::parse(checkpoint).map_err(|(_, m)| val(m))?;
        Ok(
            serde_json::json!({"origin": p.origin, "size": p.size, "root": hex::encode(p.root)})
                .to_string(),
        )
    }

    /// Adds this crate's functions to `m` (the `attestix_core` wheel calls it).
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(publish, m)?)?;
        m.add_function(wrap_pyfunction!(refresh, m)?)?;
        m.add_function(wrap_pyfunction!(verify, m)?)?;
        m.add_function(wrap_pyfunction!(evaluate, m)?)?;
        m.add_function(wrap_pyfunction!(describe, m)?)?;
        m.add_function(wrap_pyfunction!(legacy_receipt, m)?)?;
        m.add_function(wrap_pyfunction!(journal_status, m)?)?;
        m.add_function(wrap_pyfunction!(legacy_schema_uid, m)?)?;
        m.add_function(wrap_pyfunction!(witness_serve, m)?)?;
        m.add_function(wrap_pyfunction!(checkpoint_body, m)?)?;
        m.add_function(wrap_pyfunction!(checkpoint_note, m)?)?;
        m.add_function(wrap_pyfunction!(log_vkey, m)?)?;
        m.add_function(wrap_pyfunction!(checkpoint_info, m)?)?;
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
