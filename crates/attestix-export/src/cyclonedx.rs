//! CycloneDX 1.7 BOM: the agent, its models and datasets (ML-BOM) and the
//! Attestix library as components, plus a CDXA declaration whose claims carry
//! the same evidence checks as the OSCAL findings.

use serde_json::{json, Value};

use crate::objectives::{evaluate_all, OBJECTIVES};
use crate::{sha256_hex, u5, Records, RECORDS_FILE, VERSION};

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub(crate) fn bom(r: &Records) -> Value {
    let (doc, ts, agent_id) = (&r.doc, r.generated_at.as_str(), r.agent_id.as_str());
    let agent = &doc["agent"];
    let name = agent
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or(agent_id);
    let version = doc
        .get("attestix_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let profile = doc.get("profile").unwrap_or(&Value::Null);
    let supplier = Some(s(profile, "provider_name"))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| s(agent, "issuer_name"));

    let mut components = Vec::new();
    let mut model_refs = Vec::new();
    let mut data_refs = Vec::new();
    for (i, td) in list(doc, "training_data").iter().enumerate() {
        let r = format!("dataset-{}", i + 1);
        components.push(json!({"type": "data", "bom-ref": r, "name": s(td, "dataset_name"),
            "version": s(td, "dataset_version"),
            "data": [{"type": "dataset", "name": s(td, "dataset_name"),
                "classification": if td.get("contains_personal_data") == Some(&Value::Bool(true)) { "personal" }
                                  else { "non-personal" },
                "description": s(td, "data_governance_measures"),
                "contents": {"url": s(td, "source_url")}}]}));
        data_refs.push(r);
    }
    for (i, ml) in list(doc, "model_lineage").iter().enumerate() {
        let r = format!("model-{}", i + 1);
        let metrics: Vec<Value> = ml
            .get("evaluation_metrics")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| json!({"type": k, "value": v.to_string()}))
                    .collect()
            })
            .unwrap_or_default();
        components.push(json!({"type": "machine-learning-model", "bom-ref": r,
            "name": format!("{name} model {}", i + 1),
            "description": format!("Fine-tuned from {} ({}).", s(ml, "base_model"), s(ml, "fine_tuning_method")),
            "pedigree": {"ancestors": [{"type": "machine-learning-model", "bom-ref": format!("{r}-base"),
                "name": s(ml, "base_model"), "supplier": {"name": s(ml, "base_model_provider")}}]},
            "modelCard": {
                "modelParameters": {"datasets": data_refs.iter().map(|d| json!({"ref": d})).collect::<Vec<_>>()},
                "quantitativeAnalysis": {"performanceMetrics": metrics}}}));
        model_refs.push(r);
    }
    components.push(json!({"type": "library", "bom-ref": "attestix", "name": "attestix", "version": version,
        "purl": format!("pkg:pypi/attestix@{version}"), "licenses": [{"license": {"id": "Apache-2.0"}}]}));

    let mut deps = vec![json!({"ref": "agent",
        "dependsOn": model_refs.iter().cloned().chain(["attestix".to_string()]).collect::<Vec<_>>()})];
    deps.extend(
        model_refs
            .iter()
            .map(|m| json!({"ref": m, "dependsOn": data_refs})),
    );
    deps.extend(data_refs.iter().map(|d| json!({"ref": d, "dependsOn": []})));
    deps.push(json!({"ref": "attestix", "dependsOn": []}));

    let (mut claims, mut evidence, mut amap) = (Vec::new(), Vec::new(), Vec::new());
    for (o, out) in evaluate_all(doc) {
        let ev = format!("ev-{}", o.id);
        evidence.push(json!({"bom-ref": ev, "propertyName": "attestix:evidence-records",
            "description": format!("{}. {}", o.title, out.reason),
            "data": o.evidence.iter().map(|p| json!({"name": format!("{RECORDS_FILE} {p}"),
                                                       "classification": "internal"})).collect::<Vec<_>>(),
            "created": ts, "author": {"name": "attestix-export"}}));
        claims.push(json!({"bom-ref": format!("claim-{}", o.id), "target": "agent", "predicate": o.statement,
            "evidence": if out.satisfied { vec![ev.clone()] } else { vec![] },
            "counterEvidence": if out.satisfied { vec![] } else { vec![ev.clone()] },
            "reasoning": out.reason}));
        amap.push(json!({"requirement": format!("req-{}", o.id), "claims": [format!("claim-{}", o.id)],
            "conformance": {"score": if out.satisfied { 1 } else { 0 },
                "rationale": if out.satisfied { "Evidence present in the Attestix records.".to_string() }
                             else { format!("Not present in the Attestix records: {}", out.reason) },
                "mitigationStrategies": []},
            "confidence": {"score": 1, "rationale": "Automated check over the records."}}));
    }

    json!({
        "bomFormat": "CycloneDX", "specVersion": "1.7",
        "serialNumber": format!("urn:uuid:{}", u5(&format!("bom:{agent_id}:{ts}"))), "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {"components": [{"type": "application", "name": "attestix-export", "version": VERSION}]},
            "component": {"type": "application", "bom-ref": "agent", "name": name,
                "description": s(agent, "description"),
                "properties": [
                    {"name": "attestix:agent_id", "value": agent_id},
                    {"name": "attestix:issuer_did", "value": s(agent, "did")},
                    {"name": "attestix:risk_category", "value": s(profile, "risk_category")},
                    {"name": "attestix:records_sha256", "value": sha256_hex(r.raw)}]},
            "supplier": {"name": supplier}},
        "components": components,
        "dependencies": deps,
        "definitions": {"standards": [{"bom-ref": "std-atx", "name": "Attestix agent-evidence objectives",
            "version": VERSION, "owner": "VibeTensor (not a standards body)",
            "description": "Our own evidence objectives; each lists the related article or control by number and title.",
            "requirements": OBJECTIVES.iter().map(|o| json!({"bom-ref": format!("req-{}", o.id), "identifier": o.id,
                "title": o.title, "text": format!("{} Related: {}", o.statement, o.related.join("; "))}))
                .collect::<Vec<_>>()}]},
        "declarations": {
            "assessors": [{"bom-ref": "assessor-1", "thirdParty": false, "organization": {"name": supplier}}],
            "attestations": [{"summary": "Automated evidence check of Attestix records. Not a statement of legal \
                                          conformity.", "assessor": "assessor-1", "map": amap}],
            "claims": claims, "evidence": evidence,
            "targets": {"components": [{"type": "application", "bom-ref": "target-agent", "name": name}]}},
    })
}
