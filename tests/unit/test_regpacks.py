"""Regulation packs: schema, citations, signatures, gap reports, OSCAL, and the
EU AI Act checks that moved from code into the eu-ai-act pack."""

import json
from datetime import date, datetime, timedelta, timezone

import pytest

from attestix.packs import (
    BUILTIN_SIGNER_DID,
    PackError,
    builtin_ids,
    gap_report,
    list_packs,
    load_pack,
    parse_pack,
    sign_pack,
    to_oscal,
)
from attestix.packs.loader import DATA_DIR

EXPECTED = {"difc-dp-regulation-10", "eu-ai-act", "india-dpdp", "iso-iec-27001", "iso-iec-42001",
            "nist-ai-rmf", "uae-cbuae-ai-ml", "uae-pdpl"}


def raw(pack_id):
    return json.loads((DATA_DIR / f"{pack_id}.json").read_text(encoding="ascii"))


# -- schema and signatures ---------------------------------------------------

def test_every_builtin_pack_validates_and_is_signed_by_the_release_key():
    assert set(builtin_ids()) == EXPECTED
    for pack in list_packs():
        assert pack.signed_by == BUILTIN_SIGNER_DID, pack.id
        assert len(pack.digest) == 64


def test_schema_rejects_broken_packs():
    good = raw("eu-ai-act")
    cases = {
        "missing field": lambda p: p["items"][0].pop("attestix_cannot"),
        "unknown source": lambda p: p["items"][0]["citation"].update(source="nowhere"),
        "compliant wording": lambda p: p["items"][0].update(obligation="This makes you compliant."),
        "unknown record": lambda p: p["items"][3].update(checks=[{"record": "spreadsheet"}]),
        "bad date": lambda p: p["items"][0]["applicability"].update(in_force="2026-13-01"),
    }
    for name, mutate in cases.items():
        p = json.loads(json.dumps(good))
        mutate(p)
        with pytest.raises(PackError):
            parse_pack(json.dumps(p))
        assert name


def test_edited_builtin_pack_fails_its_signature(tmp_path):
    p = raw("eu-ai-act")
    p["items"][0]["obligation"] = "Edited after signing."
    path = tmp_path / "eu-ai-act.json"
    path.write_text(json.dumps(p), encoding="ascii")
    (tmp_path / "eu-ai-act.json.sig").write_text((DATA_DIR / "eu-ai-act.json.sig").read_text(), encoding="ascii")
    with pytest.raises(PackError, match="changed after signing"):
        load_pack(str(path))


def test_operator_signed_pack_verifies_only_with_its_did(tmp_path):
    from attestix.signing import InProcessSigner

    path = tmp_path / "custom.json"
    p = raw("uae-pdpl")
    p["id"] = "custom-pack"
    path.write_text(json.dumps(p, indent=2), encoding="ascii")
    with pytest.raises(PackError, match="no signature"):
        load_pack(str(path))
    assert load_pack(str(path), require_signature=False).signed_by is None
    signer = InProcessSigner()
    sign_pack(path, signer)
    with pytest.raises(PackError, match="does not verify"):
        load_pack(str(path))
    assert load_pack(str(path), dids=[signer.did]).signed_by == signer.did


# -- citations -----------------------------------------------------------------

def test_every_citation_resolves_to_a_declared_source_and_verified_means_verified():
    for pid in EXPECTED:
        p = raw(pid)
        sources = {s["id"]: s for s in p["sources"]}
        for s in sources.values():
            assert s["url"].startswith("https://")
            if s["verification"] == "verified":
                assert s["retrieved"] and s["verification_method"], (pid, s["id"])
            else:
                assert s["note"], (pid, s["id"])
        for it in p["items"]:
            cit = it["citation"]
            assert cit["source"] in sources, (pid, it["id"])
            if cit["verified"]:
                assert sources[cit["source"]]["verification"] == "verified", (pid, it["id"])
            else:
                assert cit["note"], (pid, it["id"])


def test_iso_packs_carry_numbers_and_titles_only():
    for pid in ("iso-iec-42001", "iso-iec-27001"):
        p = raw(pid)
        assert "copyright" in p and "titles only" in p["copyright"]
        for it in p["items"]:
            assert not it["citation"]["verified"], it["id"]  # no licensed copy was read
            assert len(it["obligation"]) < 160, it["id"]  # one-line own-words description


def test_dpdp_pack_reuses_the_52_control_kit():
    p = load_pack("india-dpdp")
    assert len(p.items) == 52
    assert p.item("dpdp-breach-board-72h")["lawyer_review"] is True


def test_eu_ai_act_pack_covers_the_corrected_items():
    p = load_pack("eu-ai-act")
    for item_id in ("euaia-art9", "euaia-art72", "euaia-art73", "euaia-art26-6", "euaia-art86",
                    "euaia-art4a", "euaia-annex-iv-5", "euaia-annex-iv-9"):
        assert p.item(item_id).get("checks") or item_id == "euaia-art4a"
    assert [i["item"] for i in p.table("annex_v_items")] == [str(n) for n in range(1, 9)]
    assert sum(1 for i in p.items if i["id"].startswith("euaia-annex-iv-")) == 12
    # Article 49 registration is listed for high-risk systems only (it was listed for every class).
    assert "registration_in_eu_database" not in p.data["legacy"]["obligations"]["minimal"]
    assert "registration_in_eu_database" not in p.data["legacy"]["obligations"]["limited"]


# -- sample systems ------------------------------------------------------------

@pytest.fixture
def services(compliance_service, provenance_service, identity_service):
    return compliance_service, provenance_service, identity_service


def _agent(identity_service, name):
    return identity_service.create_identity(display_name=name, source_protocol="mcp", capabilities=["decide"])["agent_id"]


def _full_high_risk(svc, prov, agent, provider, point, purpose):
    svc.create_compliance_profile(agent, "high", provider, intended_purpose=purpose,
                                  transparency_obligations="Candidates are told an AI ranks applications.",
                                  human_oversight_measures="A recruiter reviews every rejection.",
                                  annex_iii_category=point)
    prov.record_training_data(agent, "applications-2025", source_url="https://example.org/data",
                              contains_personal_data=True, data_governance_measures="Bias review per release")
    prov.record_model_lineage(agent, "base-model-x", base_model_provider="Vendor",
                              evaluation_metrics={"auc": 0.91})
    prov.log_action(agent, "inference", input_summary="cand-0042", output_summary="rank 3",
                    decision_rationale="skills match", human_override=True)
    assert "error" not in svc.record_conformity_assessment(agent, "self", "Internal QA", "pass")
    svc.generate_declaration_of_conformity(agent)


def test_hiring_assistant_provider_reaches_a_complete_evidence_workflow(services):
    svc, prov, ident = services
    agent = _agent(ident, "Hiring assistant")
    _full_high_risk(svc, prov, agent, "TalentCo", 4, "Rank job applications (Annex III point 4(a))")
    before = svc.get_compliance_status(agent)
    assert set(before["missing"]) == {"risk_management_system", "post_market_monitoring", "serious_incident_reporting"}

    assert "error" not in svc.record_risk_management(agent, ["indirect discrimination"], ["quarterly bias audit"])
    assert "error" not in svc.record_post_market_monitoring_plan(agent, ["recruiter feedback"], ["selection rate"], "monthly")
    assert "error" not in svc.record_incident_procedure(agent, "Report to the MSA via the provider desk", ["DE MSA"])
    after = svc.get_compliance_status(agent)
    assert after["missing"] == [] and after["workflow_complete"] is True
    assert after["legal_conformity"] == "not_assessed"

    report = gap_report(load_pack("eu-ai-act"), agent_id=agent, roles=["provider"])
    by_id = {r["id"]: r for r in report["items"]}
    assert by_id["euaia-art9"]["status"] == "evidence_present"
    assert by_id["euaia-art17"]["status"] == "outside_attestix"
    assert by_id["euaia-art26-7"]["status"] == "not_applicable"
    assert by_id["euaia-annex-iv-7"]["status"] == "evidence_missing"  # no standards list recorded
    assert by_id["euaia-art22"]["check_applicability"] == ["provider-outside-eu"]

    assert [r["record_type"] for r in svc.list_records(agent)] == [
        "risk_management", "post_market_monitoring_plan", "incident_procedure"]
    deployer = gap_report(load_pack("eu-ai-act"), agent_id=agent, roles=["deployer"],
                          conditions={"employer-deploying-at-workplace": True})
    assert {r["id"]: r for r in deployer["items"]}["euaia-art26-7"]["status"] == "outside_attestix"


def test_lending_agent_under_eu_ai_act_and_nist(services):
    svc, prov, ident = services
    agent = _agent(ident, "Lending agent")
    _full_high_risk(svc, prov, agent, "LendCo", 5, "Credit scoring of consumers (Annex III point 5(b))")
    report = gap_report(load_pack("eu-ai-act"), agent_id=agent, roles=["provider", "deployer"],
                        conditions={"fria-deployer": True, "decisions-about-natural-persons": True})
    by_id = {r["id"]: r for r in report["items"]}
    assert by_id["euaia-art27"]["status"] == "outside_attestix"
    assert by_id["euaia-art86"]["status"] == "evidence_present"  # rationale is logged
    assert by_id["euaia-art43"]["status"] == "evidence_present"
    assert report["summary"]["evidence_missing"] >= 3  # Art 9, 72, 73 not yet recorded
    nist = gap_report(load_pack("nist-ai-rmf"), agent_id=agent, conditions={"uses-generative-ai": False})
    nby = {r["id"]: r for r in nist["items"]}
    assert nby["nist-rmf-measure-2.8"]["status"] == "evidence_present"
    assert nby["nist-gai-gv-1.6-001"]["status"] == "not_applicable"


def test_uae_fintech_payment_agent(services):
    svc, prov, ident = services
    agent = _agent(ident, "Payment agent")
    svc.create_compliance_profile(agent, "limited", "PayCo FZ", intended_purpose="Initiate customer payments",
                                  transparency_obligations="Customers are told they talk to an AI agent.")
    prov.log_action(agent, "external_call", input_summary="pay 120 AED", output_summary="sent",
                    decision_rationale="within mandate")
    aware = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    inc = svc.record_serious_incident(agent, "Duplicate payments", "critical_infrastructure", aware_at=aware)
    assert inc["report_due_by"].startswith((datetime.fromisoformat(aware) + timedelta(days=2)).date().isoformat())

    cb = gap_report(load_pack("uae-cbuae-ai-ml"), agent_id=agent,
                    conditions={"customer-facing": True, "high-impact-decisions": False, "outsourced-ai": True})
    by_id = {r["id"]: r for r in cb["items"]}
    assert by_id["cbuae-4a"]["status"] == "evidence_present"
    assert by_id["cbuae-4c"]["status"] == "not_applicable"
    assert by_id["cbuae-2f"]["status"] == "evidence_present"
    assert by_id["cbuae-9b"]["status"] == "outside_attestix"
    assert cb["alerts"] and cb["alerts"][0]["incident_id"] == inc["record_id"]

    difc = gap_report(load_pack("difc-dp-regulation-10"), agent_id=agent, roles=["deployer"],
                      conditions={"inferential-processing": True})
    dby = {r["id"]: r for r in difc["items"]}
    assert dby["difc-reg10-2-2-a"]["status"] == "evidence_present"
    assert dby["difc-reg10-3-3"]["status"] == "outside_attestix"

    pdpl = gap_report(load_pack("uae-pdpl"), agent_id=agent, roles=["controller"],
                      as_of=date(2026, 12, 29))
    assert {r["id"]: r for r in pdpl["items"]}["pdpl-art2"]["lawyer_review"] is True
    svc.update_serious_incident(inc["record_id"], initial_report_at=datetime.now(timezone.utc).isoformat())
    assert gap_report(load_pack("uae-cbuae-ai-ml"), agent_id=agent)["alerts"] == []


# -- EU AI Act behaviour now read from the pack -----------------------------------

LEGACY_HIGH = {
    "compliance_profile_created", "intended_purpose_documented", "transparency_obligations_declared",
    "human_oversight_measures", "conformity_assessment_passed", "declaration_of_conformity_issued",
    "training_data_provenance", "model_lineage_recorded", "risk_management_system", "data_governance",
    "technical_documentation", "record_keeping", "transparency_to_users",
    "accuracy_robustness_cybersecurity", "post_market_monitoring", "serious_incident_reporting",
}


@pytest.mark.parametrize("risk,expected", [
    ("high", LEGACY_HIGH),
    # Corrections: Articles 10, 11 and 43 to 47 are high-risk duties only.
    ("limited", {"compliance_profile_created", "intended_purpose_documented", "transparency_obligations_declared"}),
    ("minimal", {"compliance_profile_created", "intended_purpose_documented"}),
])
def test_status_checks_per_risk_class(services, risk, expected):
    svc, _, ident = services
    agent = _agent(ident, f"{risk} agent")
    svc.create_compliance_profile(agent, risk, "Corp", intended_purpose="x")
    status = svc.get_compliance_status(agent)
    assert set(status["completed"]) | set(status["missing"]) == expected
    assert status["regulation_pack"]["id"] == "eu-ai-act"


def test_article_43_routes_corrected(services):
    svc, _, ident = services
    fraud = _agent(ident, "fraud")
    prof = svc.create_compliance_profile(fraud, "high", "Bank", intended_purpose="Fraud detection",
                                         human_oversight_measures="analyst", annex_iii_category=5,
                                         annex_iii_exception="financial_fraud_detection")
    assert "5(b) excludes" in prof["warnings"][0]
    assert "error" not in svc.record_conformity_assessment(fraud, "self", "QA", "pass")
    from attestix.services.compliance_service import _requires_third_party_assessment as route
    assert route(1, "financial_fraud_detection")[0] is True  # point 1 still decides the route
    assert route(None, "political_campaign_organization")[0] is True  # no point: fail safe

    bio = _agent(ident, "bio")
    svc.create_compliance_profile(bio, "high", "Bio", intended_purpose="Emotion recognition",
                                  human_oversight_measures="review", annex_iii_category=1)
    assert "Annex VII" in svc.record_conformity_assessment(bio, "self", "QA", "pass")["error"]
    svc.update_compliance_profile(bio, harmonised_standards_applied_in_full=True)
    assert "error" not in svc.record_conformity_assessment(bio, "self", "QA", "pass")


def test_declaration_has_the_8_annex_v_items(services):
    svc, prov, ident = services
    agent = _agent(ident, "decl")
    _full_high_risk(svc, prov, agent, "TalentCo", 4, "Rank applications")
    svc.update_compliance_profile(agent, system_version="2.3.1", standards_applied=["EN 4711:2027"],
                                  place_of_issue="Berlin", signatory_name="A. Person", signatory_function="CEO")
    decl = svc.generate_declaration_of_conformity(agent)
    items = {i["item"]: i for i in decl["annex_v_items"]}
    assert list(items) == [str(n) for n in range(1, 9)]
    assert items["4"]["status"] == "provider_to_complete"  # the conformity statement is the provider's
    assert items["5"]["status"] == "provider_to_complete"  # no data protection statement yet
    assert items["6"]["status"] == items["8"]["status"] == "drafted_from_records"
    assert decl["annex_v_fields"]["3b_ai_system_version"] == "2.3.1"


def test_serious_incident_deadlines(services):
    svc, _, ident = services
    agent = _agent(ident, "inc")
    svc.create_compliance_profile(agent, "high", "Corp", intended_purpose="x", annex_iii_category=4)
    t0 = "2027-12-10T09:00:00+00:00"
    for category, days in (("death", 10), ("widespread_infringement", 2), ("property_or_environment", 15)):
        r = svc.record_serious_incident(agent, "event", category, aware_at=t0)
        assert r["report_due_by"] == (datetime.fromisoformat(t0) + timedelta(days=days)).isoformat()
    assert "error" in svc.record_serious_incident(agent, "event", "bad-category", aware_at=t0)
    assert "error" in svc.record_serious_incident(agent, "event", "death", aware_at="2027-12-10T09:00:00")


# -- OSCAL ------------------------------------------------------------------------

def test_oscal_catalog_and_profiles_per_pack():
    for pack in list_packs():
        docs = to_oscal(pack)
        cat = docs[f"{pack.id}-catalog.json"]["catalog"]
        controls = [c for g in cat["groups"] for c in g["controls"]]
        assert [c["id"] for c in controls] == [i["id"] for i in pack.items] or \
            sorted(c["id"] for c in controls) == sorted(i["id"] for i in pack.items)
        ids = {c["id"] for c in controls}
        profiles = [d["profile"] for n, d in docs.items() if "-profile-" in n]
        assert len(profiles) == len(pack.data["roles"])
        for prof in profiles:
            assert set(prof["imports"][0]["include-controls"][0]["with-ids"]) <= ids
        assert docs == to_oscal(pack)  # deterministic


def test_oscal_documents_pass_the_nist_schema_when_available(monkeypatch):
    import os

    schema_dir = os.environ.get("OSCAL_SCHEMA_DIR")
    if not schema_dir:
        pytest.skip("set OSCAL_SCHEMA_DIR to the NIST OSCAL 1.2.3 JSON schemas (run on the VM)")
    import jsonschema
    import jsonschema._keywords
    from pathlib import Path

    # The OSCAL schemas use \p{L} classes, which Python's re cannot compile.
    regex = pytest.importorskip("regex")
    monkeypatch.setattr(jsonschema._keywords, "re", regex)

    schemas = {k: json.loads((Path(schema_dir) / f"oscal_{k}_schema.json").read_text()) for k in ("catalog", "profile")}
    for pack in list_packs():
        for name, doc in to_oscal(pack).items():
            kind = "catalog" if "catalog" in doc else "profile"
            jsonschema.Draft7Validator(schemas[kind]).validate(doc)


def test_cli_packs_list_and_report(services):
    from click.testing import CliRunner

    from attestix.cli import cli

    svc, _, ident = services
    agent = _agent(ident, "cli")
    svc.create_compliance_profile(agent, "limited", "Corp", intended_purpose="chat")
    r = CliRunner().invoke(cli, ["packs", "list", "--json"])
    assert r.exit_code == 0, r.output
    assert {p["id"] for p in json.loads(r.output)} == EXPECTED
    r = CliRunner().invoke(cli, ["packs", "report", "eu-ai-act", "--agent", agent, "--format", "json"])
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["context"]["risk_class"] == "limited"
    r = CliRunner().invoke(cli, ["packs", "report", "eu-ai-act", "--agent", agent, "--condition", "bad"])
    assert r.exit_code != 0
