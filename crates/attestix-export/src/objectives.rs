//! Attestix evidence objectives and the checks that decide them.
//!
//! The objectives are our own words. `related` cites other documents by
//! article or control number and title only. Every outcome is computed from
//! the records, never hard-coded, so a change in the records changes it.

use serde_json::Value;

pub struct Objective {
    pub id: &'static str,
    pub title: &'static str,
    pub statement: &'static str,
    pub related: &'static [&'static str],
    /// JSON pointers into the records document that the check reads.
    pub evidence: &'static [&'static str],
}

pub struct Outcome {
    pub satisfied: bool,
    pub reason: String,
}

const LOG_FIELDS: &[&str] = &[
    "timestamp",
    "input_summary",
    "output_summary",
    "decision_rationale",
    "prev_hash",
    "chain_hash",
    "signature",
];

pub const OBJECTIVES: &[Objective] = &[
    Objective {
        id: "atx-id-1",
        title: "Signed agent identity record",
        statement: "The agent has an identity record signed by the issuing instance, and the signature verifies.",
        related: &["NIST SP 800-53 Rev 5 IA-4 Identifier Management", "ISO/IEC 27001:2022 Annex A 5.16 Identity management"],
        evidence: &["/agent", "/identity_verify"],
    },
    Objective {
        id: "atx-del-1",
        title: "Scoped, time-bound delegation",
        statement: "Capabilities delegated to the agent are listed, expire, and are not revoked.",
        related: &["NIST SP 800-53 Rev 5 AC-6 Least Privilege", "ISO/IEC 27001:2022 Annex A 5.18 Access rights"],
        evidence: &["/delegations"],
    },
    Objective {
        id: "atx-log-1",
        title: "Content of each action record",
        statement: "Each logged agent action carries time, input summary, output summary, rationale and a chain link.",
        related: &["EU AI Act Art 12 Record-keeping", "NIST SP 800-53 Rev 5 AU-3 Content of Audit Records"],
        evidence: &["/audit_log"],
    },
    Objective {
        id: "atx-log-2",
        title: "Integrity of the action log",
        statement: "Entries are hash-chained and signed, and the chain verifies.",
        related: &["NIST SP 800-53 Rev 5 AU-9 Protection of Audit Information", "NIST SP 800-53 Rev 5 AU-10 Non-repudiation"],
        evidence: &["/audit_log", "/audit_verify"],
    },
    Objective {
        id: "atx-log-3",
        title: "Removal of the newest entries is detectable",
        statement: "An external checkpoint covers the last chain hash, so dropping the newest entries is detected.",
        related: &["NIST SP 800-53 Rev 5 AU-9 Protection of Audit Information"],
        evidence: &["/audit_verify", "/checkpoints"],
    },
    Objective {
        id: "atx-log-4",
        title: "Human override recorded per decision",
        statement: "A human override of an agent output is recorded on the signed, chained entry.",
        related: &["EU AI Act Art 14 Human oversight"],
        evidence: &["/audit_log"],
    },
    Objective {
        id: "atx-log-5",
        title: "Log retention period is set",
        statement: "A retention period for the action log is configured and recorded with the records.",
        related: &["EU AI Act Art 19 Automatically generated logs", "NIST SP 800-53 Rev 5 AU-11 Audit Record Retention"],
        evidence: &["/log_retention"],
    },
    Objective {
        id: "atx-log-6",
        title: "Action log is in the export bundle",
        statement: "The portability bundle written by `attestix export` carries the action log.",
        related: &["EU AI Act Art 19 Automatically generated logs"],
        evidence: &["/bundle_collections"],
    },
    Objective {
        id: "atx-data-1",
        title: "Training-data provenance and governance record",
        statement: "Source, personal-data flag and governance measures of the training data are recorded and signed.",
        related: &["EU AI Act Art 10 Data and data governance"],
        evidence: &["/training_data"],
    },
    Objective {
        id: "atx-ml-1",
        title: "Model lineage and metrics record",
        statement: "Base model and evaluation metrics are recorded and signed.",
        related: &["EU AI Act Art 11 Technical documentation", "NIST AI RMF MEASURE 2.1"],
        evidence: &["/model_lineage"],
    },
    Objective {
        id: "atx-rm-1",
        title: "Risk-management record",
        statement: "The provider's risk-management system record can be stored and is present.",
        related: &["EU AI Act Art 9 Risk management system"],
        evidence: &["/status"],
    },
    Objective {
        id: "atx-pmm-1",
        title: "Post-market monitoring plan record",
        statement: "A post-market monitoring plan record can be stored and is present.",
        related: &["EU AI Act Art 72 Post-market monitoring"],
        evidence: &["/status"],
    },
    Objective {
        id: "atx-inc-1",
        title: "Serious-incident record",
        statement: "A serious-incident record and reporting process can be stored and is present.",
        related: &["EU AI Act Art 73 Reporting of serious incidents"],
        evidence: &["/status"],
    },
    Objective {
        id: "atx-asm-1",
        title: "Provider assessment recorded, legal conformity not claimed",
        statement: "The provider's own assessment record is stored and states that legal conformity is not assessed.",
        related: &["EU AI Act Art 43 Conformity assessment"],
        evidence: &["/assessments"],
    },
    Objective {
        id: "atx-cred-1",
        title: "Evidence credentials verify with the issuer key",
        statement: "Every credential issued to the agent verifies offline for a reviewer who trusts the issuer's public key.",
        related: &["W3C Verifiable Credentials"],
        evidence: &["/credentials", "/credential_verify"],
    },
];

fn list<'a>(r: &'a Value, key: &str) -> &'a [Value] {
    r.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn flag(v: &Value, ptr: &str) -> bool {
    v.pointer(ptr).and_then(Value::as_bool).unwrap_or(false)
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Non-empty value: not null, not "", not [], not {}.
fn present(v: &Value, key: &str) -> bool {
    match v.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(_) => true,
    }
}

fn status_missing(r: &Value, item: &str) -> Outcome {
    match r.pointer("/status/missing").and_then(Value::as_array) {
        None => Outcome {
            satisfied: false,
            reason: "no compliance status record".into(),
        },
        Some(m) => {
            let names: Vec<&str> = m.iter().filter_map(Value::as_str).collect();
            Outcome {
                satisfied: !names.contains(&item),
                reason: format!("status.missing={names:?}"),
            }
        }
    }
}

/// Decide one objective from the records document.
pub fn evaluate(id: &str, r: &Value) -> Outcome {
    let logs = list(r, "audit_log");
    let agent_id = r
        .pointer("/agent/agent_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (satisfied, reason) = match id {
        "atx-id-1" => {
            let ok = flag(r, "/identity_verify/valid");
            (ok, format!("verify_identity valid={ok}"))
        }
        "atx-del-1" => {
            let mine: Vec<&Value> = list(r, "delegations")
                .iter()
                .filter(|d| text(d, "audience") == agent_id)
                .collect();
            let ok = mine.iter().any(|d| {
                present(d, "capabilities") && present(d, "expires_at") && !flag(d, "/revoked")
            });
            (ok, format!(
                "{} delegation record(s) to this agent; tokens are not stored, so signatures are not re-checked at export",
                mine.len()
            ))
        }
        "atx-log-1" => {
            let ok = !logs.is_empty()
                && logs
                    .iter()
                    .all(|e| LOG_FIELDS.iter().all(|k| present(e, k)));
            (
                ok,
                format!("{} entries checked for fields {LOG_FIELDS:?}", logs.len()),
            )
        }
        "atx-log-2" => {
            let linked = logs
                .windows(2)
                .all(|w| w[1].get("prev_hash") == w[0].get("chain_hash"));
            let valid = flag(r, "/audit_verify/valid");
            let problems = r
                .pointer("/audit_verify/problems")
                .cloned()
                .unwrap_or(Value::Null);
            (!logs.is_empty() && valid && linked,
             format!("verify_audit_trail valid={valid}; entries link by prev_hash={linked}; problems={problems}"))
        }
        "atx-log-3" => {
            let last = r
                .pointer("/audit_verify/last_chain_hash")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ok = !last.is_empty()
                && list(r, "checkpoints")
                    .iter()
                    .any(|c| text(c, "chain_hash") == last);
            (
                ok,
                if ok {
                    "an external checkpoint covers last_chain_hash".to_string()
                } else {
                    "no external checkpoint of last_chain_hash; a log with its newest entries removed still verifies".to_string()
                },
            )
        }
        "atx-log-4" => {
            let n = logs.iter().filter(|e| flag(e, "/human_override")).count();
            (n > 0, format!("entries with human_override=true: {n}"))
        }
        "atx-log-5" => {
            let ok = present(r, "log_retention");
            (
                ok,
                if ok {
                    format!("log_retention={}", r["log_retention"])
                } else {
                    "no log retention setting in the records".to_string()
                },
            )
        }
        "atx-log-6" => {
            let cols: Vec<&str> = list(r, "bundle_collections")
                .iter()
                .filter_map(Value::as_str)
                .collect();
            (
                cols.contains(&"provenance"),
                format!("bundle collections={cols:?}; the action log lives in provenance"),
            )
        }
        "atx-data-1" => {
            let td = list(r, "training_data");
            let ok = td.iter().any(|t| {
                present(t, "source_url")
                    && present(t, "data_governance_measures")
                    && t.get("contains_personal_data")
                        .is_some_and(Value::is_boolean)
            });
            (ok, format!("{} training-data record(s)", td.len()))
        }
        "atx-ml-1" => {
            let ml = list(r, "model_lineage");
            let ok = ml
                .iter()
                .any(|m| present(m, "base_model") && present(m, "evaluation_metrics"));
            (ok, format!("{} model-lineage record(s)", ml.len()))
        }
        "atx-rm-1" => return status_missing(r, "risk_management_system"),
        "atx-pmm-1" => return status_missing(r, "post_market_monitoring"),
        "atx-inc-1" => return status_missing(r, "serious_incident_reporting"),
        "atx-asm-1" => match list(r, "assessments").last() {
            None => (false, "no assessment record".to_string()),
            Some(a) => (
                text(a, "legal_conformity") == "not_assessed" && present(a, "assessment_id"),
                format!(
                    "assessment_type={} result={} legal_conformity={}",
                    text(a, "assessment_type"),
                    text(a, "result"),
                    text(a, "legal_conformity")
                ),
            ),
        },
        "atx-cred-1" => {
            let v = list(r, "credential_verify");
            let ok = !v.is_empty() && v.iter().all(|c| flag(c, "/valid"));
            (ok, format!(
                "{} credential(s) checked with verify_credential_external; revocation is a local flag, not a public status list",
                v.len()
            ))
        }
        other => (false, format!("unknown objective {other}")),
    };
    Outcome { satisfied, reason }
}

/// Every objective with its outcome, in catalog order.
pub fn evaluate_all(r: &Value) -> Vec<(&'static Objective, Outcome)> {
    OBJECTIVES.iter().map(|o| (o, evaluate(o.id, r))).collect()
}
