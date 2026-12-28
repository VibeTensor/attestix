//! Converter tests over `testdata/records.json`, a records document from a
//! real Attestix run (see tests/unit/test_evidence_export.py::make_agent).

use attestix_export::objectives::OBJECTIVES;
use attestix_export::oscal::{AIRMF_MAP, SP53_MAP};
use attestix_export::{to_cyclonedx, to_oscal, RECORDS_SCHEMA};
use serde_json::{json, Value};
use std::collections::HashMap;

const RECORDS: &str = include_str!("../testdata/records.json");

fn records() -> Value {
    serde_json::from_str(RECORDS).unwrap()
}

fn oscal(v: &Value) -> Value {
    serde_json::from_str(&to_oscal(&v.to_string()).unwrap()).unwrap()
}

fn states(v: &Value) -> HashMap<String, String> {
    let docs = oscal(v);
    docs["attestix-assessment-results.json"]["assessment-results"]["results"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["target"]["target-id"].as_str().unwrap().to_string(),
                f["target"]["status"]["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn emits_six_linked_oscal_documents() {
    let docs = oscal(&records());
    let roots: Vec<(&str, &str, Option<&str>)> = vec![
        ("attestix-evidence-catalog.json", "catalog", None),
        (
            "attestix-profile.json",
            "profile",
            Some("/profile/imports/0/href"),
        ),
        (
            "attestix-ssp.json",
            "system-security-plan",
            Some("/system-security-plan/import-profile/href"),
        ),
        (
            "attestix-assessment-plan.json",
            "assessment-plan",
            Some("/assessment-plan/import-ssp/href"),
        ),
        (
            "attestix-assessment-results.json",
            "assessment-results",
            Some("/assessment-results/import-ap/href"),
        ),
        (
            "attestix-mapping-airmf-sp80053.json",
            "mapping-collection",
            None,
        ),
    ];
    assert_eq!(docs.as_object().unwrap().len(), 6);
    for (file, root, href) in roots {
        let d = &docs[file][root];
        assert_eq!(d["metadata"]["oscal-version"], "1.2.3", "{file}");
        if let Some(p) = href {
            let target = d.pointer(&p[root.len() + 1..]).unwrap().as_str().unwrap();
            assert!(
                docs.get(target.trim_start_matches("./")).is_some(),
                "{file} imports {target}"
            );
        }
    }
}

#[test]
fn fixture_findings_match_known_attestix_gaps() {
    let s = states(&records());
    assert_eq!(s.len(), OBJECTIVES.len());
    for id in [
        "atx-id-1",
        "atx-del-1",
        "atx-log-1",
        "atx-log-2",
        "atx-log-4",
        "atx-data-1",
        "atx-ml-1",
        "atx-asm-1",
        "atx-cred-1",
    ] {
        assert_eq!(s[id], "satisfied", "{id}");
    }
    for id in [
        "atx-log-3",
        "atx-log-5",
        "atx-log-6",
        "atx-rm-1",
        "atx-pmm-1",
        "atx-inc-1",
    ] {
        assert_eq!(s[id], "not-satisfied", "{id}");
    }
}

#[test]
fn findings_follow_the_records() {
    let mut r = records();
    let last = r["audit_verify"]["last_chain_hash"].clone();
    r["checkpoints"] = json!([{"chain_hash": last}]);
    r["log_retention"] = json!({"days": 183});
    r["bundle_collections"]
        .as_array_mut()
        .unwrap()
        .push(json!("provenance"));
    r["status"]["missing"] = json!([]);
    let s = states(&r);
    for id in [
        "atx-log-3",
        "atx-log-5",
        "atx-log-6",
        "atx-rm-1",
        "atx-pmm-1",
        "atx-inc-1",
    ] {
        assert_eq!(s[id], "satisfied", "{id}");
    }

    let mut r = records();
    for e in r["audit_log"].as_array_mut().unwrap() {
        e["human_override"] = json!(false);
    }
    r["audit_verify"]["valid"] = json!(false);
    r["identity_verify"]["valid"] = json!(false);
    r["credential_verify"][0]["valid"] = json!(false);
    r["delegations"][0]["revoked"] = json!(true);
    r["assessments"][0]["legal_conformity"] = json!("conformant");
    r["training_data"] = json!([]);
    r["model_lineage"] = json!([]);
    r["audit_log"][0]["decision_rationale"] = json!("");
    let s = states(&r);
    for id in [
        "atx-log-4",
        "atx-log-2",
        "atx-id-1",
        "atx-cred-1",
        "atx-del-1",
        "atx-asm-1",
        "atx-data-1",
        "atx-ml-1",
        "atx-log-1",
    ] {
        assert_eq!(s[id], "not-satisfied", "{id}");
    }
}

#[test]
fn broken_chain_link_fails_integrity() {
    let mut r = records();
    r["audit_log"][1]["prev_hash"] = json!("00");
    assert_eq!(states(&r)["atx-log-2"], "not-satisfied");
}

#[test]
fn absent_records_are_not_satisfied() {
    let r = json!({"schema": RECORDS_SCHEMA, "generated_at": "2026-12-28T00:00:00+00:00",
                   "agent": {"agent_id": "attestix:x"}});
    let s = states(&r);
    assert!(s.values().all(|v| v == "not-satisfied"), "{s:?}");
    let bom: Value = serde_json::from_str(&to_cyclonedx(&r.to_string()).unwrap()).unwrap();
    assert_eq!(bom["components"].as_array().unwrap().len(), 1);
}

#[test]
fn back_matter_hashes_the_exact_input() {
    let docs = oscal(&records());
    let h = &docs["attestix-assessment-results.json"]["assessment-results"]["back-matter"]
        ["resources"][0]["rlinks"][0]["hashes"][0];
    assert_eq!(h["algorithm"], "SHA-256");
    let input = records().to_string();
    let docs2: Value = serde_json::from_str(&to_oscal(&input).unwrap()).unwrap();
    let h2 = &docs2["attestix-assessment-results.json"]["assessment-results"]["back-matter"]
        ["resources"][0]["rlinks"][0]["hashes"][0]["value"];
    use sha2::Digest;
    let want: String = sha2::Sha256::digest(input.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(h2.as_str().unwrap(), want);
}

#[test]
fn output_is_deterministic() {
    assert_eq!(to_oscal(RECORDS).unwrap(), to_oscal(RECORDS).unwrap());
    assert_eq!(
        to_cyclonedx(RECORDS).unwrap(),
        to_cyclonedx(RECORDS).unwrap()
    );
}

#[test]
fn mapping_sources_are_our_objectives_and_relations_are_intersects_with() {
    let ids: Vec<&str> = OBJECTIVES.iter().map(|o| o.id).collect();
    for (src, _) in AIRMF_MAP.iter().chain(SP53_MAP) {
        assert!(ids.contains(src), "{src}");
    }
    let docs = oscal(&records());
    let mc = &docs["attestix-mapping-airmf-sp80053.json"]["mapping-collection"];
    let maps: Vec<&Value> = mc["mappings"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|m| m["maps"].as_array().unwrap())
        .collect();
    assert_eq!(maps.len(), 23);
    assert!(maps.iter().all(|m| m["relationship"] == "intersects-with"));
    assert_eq!(mc["provenance"]["status"], "draft");
}

#[test]
fn cyclonedx_bom_carries_ml_components_and_declaration() {
    let bom: Value = serde_json::from_str(&to_cyclonedx(RECORDS).unwrap()).unwrap();
    assert_eq!(bom["specVersion"], "1.7");
    let types: Vec<&str> = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert!(
        types.contains(&"machine-learning-model")
            && types.contains(&"data")
            && types.contains(&"library")
    );
    let claims = bom["declarations"]["claims"].as_array().unwrap();
    assert_eq!(claims.len(), OBJECTIVES.len());
    let refuted = claims
        .iter()
        .filter(|c| !c["counterEvidence"].as_array().unwrap().is_empty())
        .count();
    assert_eq!(refuted, 6);
    assert_eq!(
        bom["declarations"]["attestations"][0]["map"]
            .as_array()
            .unwrap()
            .len(),
        OBJECTIVES.len()
    );
    assert_eq!(bom["dependencies"][0]["ref"], "agent");
}

#[test]
fn no_conformity_claims_in_generated_text() {
    // Records may contain the word; only the text we generate is checked.
    let r = json!({"schema": RECORDS_SCHEMA, "generated_at": "t", "agent": {"agent_id": "a"}});
    for out in [
        to_oscal(&r.to_string()).unwrap(),
        to_cyclonedx(&r.to_string()).unwrap(),
    ] {
        let lower = out.to_lowercase();
        for word in ["compliant", "certified", "conforms to"] {
            assert!(!lower.contains(word), "{word}");
        }
    }
}

#[test]
fn rejects_bad_input() {
    assert!(to_oscal("not json").unwrap_err().contains("not valid JSON"));
    assert!(to_oscal("{}").unwrap_err().contains("schema"));
    let no_agent = json!({"schema": RECORDS_SCHEMA, "generated_at": "t"}).to_string();
    assert!(to_cyclonedx(&no_agent).unwrap_err().contains("agent_id"));
    let no_ts = json!({"schema": RECORDS_SCHEMA, "agent": {"agent_id": "a"}}).to_string();
    assert!(to_oscal(&no_ts).unwrap_err().contains("generated_at"));
}

#[test]
fn unknown_objective_is_not_satisfied() {
    let o = attestix_export::objectives::evaluate("atx-none", &records());
    assert!(!o.satisfied && o.reason.contains("unknown"));
}
