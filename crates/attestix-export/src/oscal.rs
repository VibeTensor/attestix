//! OSCAL 1.2 documents: our evidence-objective catalog, a profile, a minimal
//! SSP, an assessment plan, assessment results and a mapping-collection to the
//! official NIST AI RMF 1.0 and SP 800-53 Rev 5 OSCAL catalogs. The import
//! chain (AR -> AP -> SSP -> profile -> catalog) resolves by relative href so
//! oscal-cli can validate the whole set.

use serde_json::{json, Map, Value};

use crate::objectives::{evaluate_all, OBJECTIVES};
use crate::{sha256_hex, u5, Records, RECORDS_FILE, VERSION};

pub const OSCAL_VERSION: &str = "1.2.3";
pub const CATALOG_FILE: &str = "attestix-evidence-catalog.json";
pub const PROFILE_FILE: &str = "attestix-profile.json";
pub const SSP_FILE: &str = "attestix-ssp.json";
pub const AP_FILE: &str = "attestix-assessment-plan.json";
pub const AR_FILE: &str = "attestix-assessment-results.json";
pub const MAPPING_FILE: &str = "attestix-mapping-airmf-sp80053.json";

// Pinned to the oscal-content commit whose catalogs the mapping ids were checked against.
pub const AIRMF_CATALOG_URL: &str = "https://raw.githubusercontent.com/usnistgov/oscal-content/5006f18c8047643eaa70e35dd0d20a58bcc41856/nist.gov/AI100-1/ver1/json/NIST_AI-RMF_v1_catalog.json";
pub const SP53_CATALOG_URL: &str = "https://raw.githubusercontent.com/usnistgov/oscal-content/5006f18c8047643eaa70e35dd0d20a58bcc41856/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json";

/// Our objective -> NIST AI RMF 1.0 subcategory ids (draft, human, intersects-with).
pub const AIRMF_MAP: &[(&str, &[&str])] = &[
    ("atx-id-1", &["GOVERN_1.6"]),
    ("atx-del-1", &["GOVERN_2.1"]),
    ("atx-log-1", &["MEASURE_2.8"]),
    ("atx-log-2", &["MEASURE_2.8"]),
    ("atx-log-4", &["MAP_3.5", "MANAGE_4.1"]),
    ("atx-data-1", &["MAP_4.1"]),
    ("atx-ml-1", &["MEASURE_2.1"]),
    ("atx-rm-1", &["GOVERN_1.4", "MEASURE_3.1"]),
    ("atx-pmm-1", &["MANAGE_4.1"]),
    ("atx-inc-1", &["MANAGE_4.3"]),
];

/// Our objective -> NIST SP 800-53 Rev 5 control ids.
pub const SP53_MAP: &[(&str, &[&str])] = &[
    ("atx-id-1", &["ia-4"]),
    ("atx-del-1", &["ac-6"]),
    ("atx-log-1", &["au-3", "au-12"]),
    ("atx-log-2", &["au-9", "au-10"]),
    ("atx-log-3", &["au-9"]),
    ("atx-log-5", &["au-11"]),
    ("atx-rm-1", &["ra-3"]),
    ("atx-inc-1", &["ir-6"]),
    ("atx-asm-1", &["ca-2"]),
];

const NOT_CONFORMITY: &str =
    "Evidence check only; it is not a determination of legal conformity or of control effectiveness.";

fn meta(title: &str, ts: &str) -> Value {
    json!({"title": title, "last-modified": ts, "version": VERSION, "oscal-version": OSCAL_VERSION})
}

fn control_selection() -> Value {
    json!({"control-selections": [{"include-controls":
        OBJECTIVES.iter().map(|o| json!({"control-id": o.id})).collect::<Vec<_>>()}]})
}

fn catalog(ts: &str) -> Value {
    let controls: Vec<Value> = OBJECTIVES
        .iter()
        .map(|o| {
            let mut parts = vec![json!({"id": format!("{}_smt", o.id), "name": "statement", "prose": o.statement})];
            parts.extend(o.related.iter().enumerate().map(|(i, r)| {
                json!({"id": format!("{}_ref{}", o.id, i + 1), "name": "guidance", "prose": format!("Related: {r}")})
            }));
            json!({"id": o.id, "title": o.title,
                   "props": [{"name": "label", "value": o.id.to_uppercase()}], "parts": parts})
        })
        .collect();
    let mut m = meta("Attestix agent-evidence objectives", ts);
    m["remarks"] = json!(
        "Evidence objectives written by VibeTensor. Not a regulation, standard or control catalog \
        of any other body. Related references give article or control numbers and titles only."
    );
    json!({"catalog": {"uuid": u5(&format!("catalog:{VERSION}")), "metadata": m,
        "groups": [{"id": "atx", "title": "Agent evidence objectives", "controls": controls}]}})
}

fn profile(ts: &str) -> Value {
    json!({"profile": {"uuid": u5(&format!("profile:{VERSION}")),
        "metadata": meta("Profile: all Attestix agent-evidence objectives", ts),
        "imports": [{"href": format!("./{CATALOG_FILE}"), "include-all": {}}]}})
}

fn mapping(ts: &str) -> Value {
    let one = |name: &str, table: &[(&str, &[&str])], url: &str| {
        let maps: Vec<Value> = table
            .iter()
            .flat_map(|(src, tgts)| tgts.iter().map(move |t| (*src, *t)))
            .map(|(src, t)| {
                json!({"uuid": u5(&format!("{name}:{src}:{t}")), "relationship": "intersects-with",
                    "sources": [{"type": "control", "id-ref": src}],
                    "targets": [{"type": "control", "id-ref": t}],
                    "remarks": "Attestix evidence for the source objective can feed a review of the target. \
                                It does not implement or satisfy the target."})
            })
            .collect();
        json!({"uuid": u5(name), "source-resource": {"type": "catalog", "href": format!("./{CATALOG_FILE}")},
               "target-resource": {"type": "catalog", "href": url}, "maps": maps})
    };
    let mut m = meta(
        "Draft mapping: Attestix evidence objectives to NIST AI RMF 1.0 and SP 800-53 Rev 5",
        ts,
    );
    m["version"] = json!(format!("{VERSION}-draft"));
    json!({"mapping-collection": {"uuid": u5(&format!("mapping-collection:{VERSION}")), "metadata": m,
        "provenance": {"method": "human", "matching-rationale": "semantic", "status": "draft",
            "mapping-description": "Crosswalk written by VibeTensor. Not reviewed by NIST or any assessor."},
        "mappings": [one("airmf", AIRMF_MAP, AIRMF_CATALOG_URL), one("sp53", SP53_MAP, SP53_CATALOG_URL)]}})
}

pub(crate) fn documents(r: &Records) -> Map<String, Value> {
    let (doc, ts, agent_id) = (&r.doc, r.generated_at.as_str(), r.agent_id.as_str());
    let run = |kind: &str| u5(&format!("{kind}:{agent_id}:{ts}"));
    let name = doc
        .pointer("/agent/display_name")
        .and_then(Value::as_str)
        .unwrap_or(agent_id);
    let version = doc
        .get("attestix_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let comp_uuid = u5(&format!("component:attestix:{version}"));
    let outcomes = evaluate_all(doc);
    let res_uuid = run("resource:records");

    let ssp = json!({"system-security-plan": {
        "uuid": run("ssp"),
        "metadata": meta(&format!("System plan (minimal): {name}"), ts),
        "import-profile": {"href": format!("./{PROFILE_FILE}")},
        "system-characteristics": {
            "system-ids": [{"identifier-type": "https://ietf.org/rfc/rfc4122", "id": u5(&format!("system:{agent_id}"))}],
            "system-name": name,
            "description": format!("AI agent {agent_id} as recorded by Attestix. {}",
                doc.pointer("/agent/description").and_then(Value::as_str).unwrap_or("")).trim().to_string(),
            "system-information": {"information-types": [{
                "uuid": u5(&format!("info-type:{agent_id}")), "title": "Agent action records",
                "description": "Inputs, outputs and rationale summaries that Attestix records for this agent."}]},
            "status": {"state": "other", "remarks": "Lifecycle state is not recorded by Attestix."},
            "authorization-boundary": {"description": format!("The agent {agent_id} and its Attestix evidence store.")}},
        "system-implementation": {"components": [
            {"uuid": u5(&format!("component:this-system:{agent_id}")), "type": "this-system", "title": name,
             "description": "The AI agent under review.", "status": {"state": "other", "remarks": "Not recorded."}},
            {"uuid": comp_uuid, "type": "software", "title": format!("Attestix {version}"),
             "description": "Open-source evidence layer for AI agents (PyPI attestix).",
             "props": [{"name": "version", "value": version}], "status": {"state": "operational"}}]},
        "control-implementation": {
            "description": "Which evidence objectives Attestix records for this agent. Recording evidence is not \
                            the same as meeting the related legal duty.",
            "implemented-requirements": outcomes.iter().map(|(o, out)| json!({
                "uuid": run(&format!("ir:{}", o.id)), "control-id": o.id,
                "by-components": [{"component-uuid": comp_uuid, "uuid": run(&format!("bc:{}", o.id)),
                    "description": format!("{}{}", if out.satisfied { "Recorded by Attestix: " }
                                                   else { "Not recorded by Attestix: " }, out.reason),
                    "implementation-status": {"state": if out.satisfied { "implemented" } else { "planned" }}}]
            })).collect::<Vec<_>>()}}});

    let plan = json!({"assessment-plan": {
        "uuid": run("ap"),
        "metadata": meta(&format!("Assessment plan: Attestix evidence for {name}"), ts),
        "import-ssp": {"href": format!("./{SSP_FILE}")},
        "reviewed-controls": control_selection()}});

    let mut observations = Vec::new();
    let mut findings = Vec::new();
    for (o, out) in &outcomes {
        let obs = run(&format!("obs:{}", o.id));
        observations.push(json!({
            "uuid": obs, "title": format!("Attestix records checked for {}", o.id),
            "description": format!("Machine check of Attestix records: {}", out.reason),
            "methods": ["TEST"], "types": ["control-objective"],
            "subjects": [{"subject-uuid": comp_uuid, "type": "component"}],
            "relevant-evidence": o.evidence.iter().map(|p| json!({
                "href": format!("#{res_uuid}"), "description": format!("{RECORDS_FILE} {p}")})).collect::<Vec<_>>(),
            "collected": ts}));
        findings.push(json!({
            "uuid": run(&format!("fnd:{}", o.id)), "title": o.title, "description": o.statement,
            "target": {"type": "objective-id", "target-id": o.id, "status": {
                "state": if out.satisfied { "satisfied" } else { "not-satisfied" },
                "reason": if out.satisfied { "pass" } else { "fail" }}},
            "related-observations": [{"observation-uuid": obs}],
            "remarks": format!("Related: {}. {NOT_CONFORMITY}", o.related.join("; "))}));
    }
    let results = json!({"assessment-results": {
        "uuid": run("ar"),
        "metadata": meta(&format!("Assessment results: Attestix evidence for {name}"), ts),
        "import-ap": {"href": format!("./{AP_FILE}")},
        "results": [{"uuid": run("result"), "title": "Automated evidence check of Attestix records",
            "description": format!("Attestix {version} records for agent {agent_id}. Observations are machine \
                                    checks over the records file in back-matter. {NOT_CONFORMITY}"),
            "start": ts, "end": ts, "reviewed-controls": control_selection(),
            "observations": observations, "findings": findings}],
        "back-matter": {"resources": [{"uuid": res_uuid, "title": RECORDS_FILE,
            "rlinks": [{"href": format!("./{RECORDS_FILE}"),
                        "hashes": [{"algorithm": "SHA-256", "value": sha256_hex(r.raw)}]}]}]}}});

    let mut out = Map::new();
    out.insert(CATALOG_FILE.into(), catalog(ts));
    out.insert(PROFILE_FILE.into(), profile(ts));
    out.insert(SSP_FILE.into(), ssp);
    out.insert(AP_FILE.into(), plan);
    out.insert(AR_FILE.into(), results);
    out.insert(MAPPING_FILE.into(), mapping(ts));
    out
}
