//! Convert an Attestix records document (`attestix-records/v1`, written by
//! `attestix.services.evidence_export.collect_records`) into evidence
//! documents in OSCAL 1.2 and CycloneDX 1.7 format.
//!
//! The output records what Attestix holds for one agent. Every finding is an
//! evidence check computed from the records; none is a determination of legal
//! conformity or of control effectiveness.

mod cyclonedx;
pub mod objectives;
pub mod oscal;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Input schema tag the converter accepts.
pub const RECORDS_SCHEMA: &str = "attestix-records/v1";
/// File name the OSCAL back-matter uses for the records document.
pub const RECORDS_FILE: &str = "attestix-records.json";
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
const NAMESPACE: uuid::Uuid = uuid::uuid!("6f1c2f9e-6a3e-4b8e-9a51-1f0b6d3c2a10");

/// Stable UUIDv5 so the same records always give the same documents.
pub(crate) fn u5(name: &str) -> String {
    uuid::Uuid::new_v5(&NAMESPACE, name.as_bytes()).to_string()
}

pub(crate) fn sha256_hex(data: &str) -> String {
    Sha256::digest(data.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Parsed and checked records document.
pub(crate) struct Records<'a> {
    pub doc: Value,
    pub raw: &'a str,
    pub agent_id: String,
    pub generated_at: String,
}

fn parse(raw: &str) -> Result<Records<'_>, String> {
    let doc: Value =
        serde_json::from_str(raw).map_err(|e| format!("records are not valid JSON: {e}"))?;
    if doc.get("schema").and_then(Value::as_str) != Some(RECORDS_SCHEMA) {
        return Err(format!("records must declare schema {RECORDS_SCHEMA:?}"));
    }
    let agent_id = doc
        .pointer("/agent/agent_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("records have no agent.agent_id")?
        .to_string();
    let generated_at = doc
        .get("generated_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("records have no generated_at timestamp")?
        .to_string();
    Ok(Records {
        doc,
        raw,
        agent_id,
        generated_at,
    })
}

/// OSCAL documents as a JSON object `{file name: document}`: catalog,
/// profile, SSP, assessment plan, assessment results and mapping. The files
/// import each other by relative href, so write them to one directory next to
/// [`RECORDS_FILE`] holding `records_json` byte for byte.
pub fn to_oscal(records_json: &str) -> Result<String, String> {
    let r = parse(records_json)?;
    Ok(Value::Object(oscal::documents(&r)).to_string())
}

/// One CycloneDX 1.7 BOM (ML-BOM components plus a CDXA declaration).
pub fn to_cyclonedx(records_json: &str) -> Result<String, String> {
    let r = parse(records_json)?;
    Ok(cyclonedx::bom(&r).to_string())
}

#[cfg(feature = "python")]
pub mod python {
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    /// Return the OSCAL documents as a JSON string `{file name: document}`.
    #[pyfunction]
    fn to_oscal(records_json: &str) -> PyResult<String> {
        crate::to_oscal(records_json).map_err(PyValueError::new_err)
    }

    /// Return the CycloneDX 1.7 BOM as a JSON string.
    #[pyfunction]
    fn to_cyclonedx(records_json: &str) -> PyResult<String> {
        crate::to_cyclonedx(records_json).map_err(PyValueError::new_err)
    }

    /// Adds this crate's functions to `m` (the `attestix_core` wheel calls it).
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(to_oscal, m)?)?;
        m.add_function(wrap_pyfunction!(to_cyclonedx, m)?)?;
        m.add("__version__", crate::VERSION)?;
        m.add("RECORDS_SCHEMA", crate::RECORDS_SCHEMA)?;
        m.add("RECORDS_FILE", crate::RECORDS_FILE)?;
        Ok(())
    }
}
