"""OSCAL / CycloneDX evidence export: record collection, CLI and MCP tool.

Conversion tests use the native core (``attestix_core.export``, a dependency)
and skip without it. Validator runs live in
``tests/integration/test_evidence_formats_validation.py``.
"""

import asyncio
import hashlib
import json
import sys

import pytest
from click.testing import CliRunner

from attestix.services.evidence_export import (
    CYCLONEDX_FILE,
    ExportFormatError,
    build_documents,
    collect_records,
    write_documents,
)


def make_agent(override: bool = True) -> str:
    """One agent with every record kind Attestix can hold; returns its agent_id."""
    from attestix.services.compliance_service import ComplianceService
    from attestix.services.delegation_service import DelegationService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService

    ident, comp, prov = IdentityService(), ComplianceService(), ProvenanceService()
    orch = ident.create_identity(display_name="Orchestrator", source_protocol="manual",
                                 capabilities=["ranking"], issuer_name="Example Provider")
    agent = ident.create_identity(display_name="Screener", source_protocol="manual",
                                  capabilities=["ranking"], description="Ranks applicants.",
                                  issuer_name="Example Provider")
    aid = agent["agent_id"]
    DelegationService().create_delegation(issuer_agent_id=orch["agent_id"], audience_agent_id=aid,
                                          capabilities=["ranking"], expiry_hours=24)
    prov.record_training_data(agent_id=aid, dataset_name="Applications v3", source_url="internal://apps",
                              license="internal", data_categories=["cv_text"], contains_personal_data=True,
                              data_governance_measures="Pseudonymised.", dataset_version="v3")
    prov.record_model_lineage(agent_id=aid, base_model="example-llm-8b", base_model_provider="Example Lab",
                              fine_tuning_method="LoRA", evaluation_metrics={"ndcg_at_10": 0.81})
    comp.create_compliance_profile(agent_id=aid, risk_category="high", provider_name="Example Provider",
                                   intended_purpose="Rank applicants.", transparency_obligations="Told.",
                                   human_oversight_measures="Recruiter reviews.", annex_iii_category=4)
    for i in range(3):
        prov.log_action(agent_id=aid, action_type="inference", input_summary=f"CV {i}",
                        output_summary=f"rank {i}", decision_rationale="match",
                        human_override=override and i == 1)
    comp.record_conformity_assessment(agent_id=aid, assessment_type="self", assessor_name="QA lead",
                                      result="pass", findings="Checklist done.", ce_marking_eligible=True)
    comp.generate_declaration_of_conformity(aid)
    return aid


def _states(docs: dict) -> dict:
    ar = json.loads(docs["attestix-assessment-results.json"])["assessment-results"]
    return {f["target"]["target-id"]: f["target"]["status"]["state"] for f in ar["results"][0]["findings"]}


@pytest.fixture
def core():
    from attestix_core import export
    return export


def test_collect_records_reads_every_record_kind():
    aid = make_agent()
    r = collect_records(aid)
    assert r["schema"] == "attestix-records/v1"
    assert r["agent"]["agent_id"] == aid
    assert r["identity_verify"]["valid"] is True
    assert len(r["audit_log"]) == 3 and r["audit_verify"]["valid"] is True
    assert len(r["training_data"]) == 1 and len(r["model_lineage"]) == 1
    assert r["delegations"][0]["audience"] == aid
    assert r["assessments"] and r["status"]["missing"]
    assert r["credentials"] and all(v["valid"] for v in r["credential_verify"])
    assert "provenance" not in r["bundle_collections"]


def test_collect_records_unknown_agent():
    with pytest.raises(ExportFormatError, match="agent not found"):
        collect_records("attestix:nope")


def test_build_rejects_unknown_format():
    with pytest.raises(ExportFormatError, match="unknown format"):
        build_documents("attestix:any", "spdx")


def test_missing_core_gives_install_hint(monkeypatch):
    monkeypatch.setitem(sys.modules, "attestix_core", None)
    with pytest.raises(ExportFormatError, match="reinstall attestix"):
        build_documents(make_agent(), "oscal")


def test_oscal_findings_are_computed_from_records(core):
    docs = build_documents(make_agent(), "oscal")
    assert set(docs) == {
        "attestix-evidence-catalog.json", "attestix-profile.json", "attestix-ssp.json",
        "attestix-assessment-plan.json", "attestix-assessment-results.json",
        "attestix-mapping-airmf-sp80053.json", "attestix-records.json",
    }
    states = _states(docs)
    assert len(states) == 15
    for oid in ("atx-id-1", "atx-del-1", "atx-log-1", "atx-log-2", "atx-log-4", "atx-data-1",
                "atx-ml-1", "atx-asm-1", "atx-cred-1"):
        assert states[oid] == "satisfied", oid
    # Known gaps in Attestix today: no checkpoint, no retention, log not in bundle, Art 9/72/73 records.
    for oid in ("atx-log-3", "atx-log-5", "atx-log-6", "atx-rm-1", "atx-pmm-1", "atx-inc-1"):
        assert states[oid] == "not-satisfied", oid


def test_oscal_records_hash_matches_written_file(core, tmp_path):
    paths = write_documents(make_agent(), "oscal", tmp_path / "oscal")
    assert len(paths) == 7
    ar = json.loads((tmp_path / "oscal" / "attestix-assessment-results.json").read_text())
    want = ar["assessment-results"]["back-matter"]["resources"][0]["rlinks"][0]["hashes"][0]["value"]
    got = hashlib.sha256((tmp_path / "oscal" / "attestix-records.json").read_bytes()).hexdigest()
    assert got == want


def test_no_override_flips_finding(core):
    assert _states(build_documents(make_agent(override=False), "oscal"))["atx-log-4"] == "not-satisfied"


def test_cyclonedx_document(core):
    bom = json.loads(build_documents(make_agent(), "cyclonedx")[CYCLONEDX_FILE])
    assert bom["specVersion"] == "1.7"
    types = sorted(c["type"] for c in bom["components"])
    assert types == ["data", "library", "machine-learning-model"]
    claims = bom["declarations"]["claims"]
    assert len(claims) == 15
    assert any(c["counterEvidence"] for c in claims) and any(c["evidence"] for c in claims)


def test_write_refuses_overwrite_and_wrong_target(core, tmp_path):
    aid = make_agent()
    out = tmp_path / "bom.json"
    write_documents(aid, "cyclonedx", out)
    with pytest.raises(ExportFormatError, match="refusing to overwrite"):
        write_documents(aid, "cyclonedx", out)
    write_documents(aid, "cyclonedx", out, force=True)
    with pytest.raises(ExportFormatError, match="is a directory"):
        write_documents(aid, "cyclonedx", tmp_path)
    with pytest.raises(ExportFormatError, match="is a file"):
        write_documents(aid, "oscal", out)


def test_cli_export_formats(core, tmp_path):
    from attestix.cli import cli

    aid = make_agent()
    runner = CliRunner()
    res = runner.invoke(cli, ["export", str(tmp_path / "o"), "--format", "oscal", "--agent-id", aid])
    assert res.exit_code == 0, res.output
    assert "not a conformity determination" in res.output
    assert (tmp_path / "o" / "attestix-assessment-results.json").exists()
    res = runner.invoke(cli, ["export", str(tmp_path / "o"), "--format", "oscal", "--agent-id", aid])
    assert res.exit_code == 1 and "--force" in res.output
    res = runner.invoke(cli, ["export", str(tmp_path / "b.json"), "--format", "cyclonedx",
                              "--agent-id", aid, "--no-pretty"])
    assert res.exit_code == 0, res.output
    assert json.loads((tmp_path / "b.json").read_text())["bomFormat"] == "CycloneDX"


def test_cli_export_needs_agent_id_and_file_for_bundle(tmp_path):
    from attestix.cli import cli

    runner = CliRunner()
    res = runner.invoke(cli, ["export", str(tmp_path / "x"), "--format", "oscal"])
    assert res.exit_code == 1 and "--agent-id" in res.output
    res = runner.invoke(cli, ["export", str(tmp_path)])
    assert res.exit_code == 1 and "is a directory" in res.output


def test_mcp_tool(core):
    from attestix.main import mcp

    fn = mcp._tool_manager._tools["export_evidence_document"].fn
    aid = make_agent()
    out = json.loads(asyncio.run(fn(agent_id=aid, format="cyclonedx")))
    assert out["format"] == "cyclonedx" and out["files"][CYCLONEDX_FILE]["specVersion"] == "1.7"
    out = json.loads(asyncio.run(fn(agent_id=aid, format="OSCAL")))
    assert "attestix-mapping-airmf-sp80053.json" in out["files"]
    assert "error" in json.loads(asyncio.run(fn(agent_id="attestix:nope", format="oscal")))
    assert "error" in json.loads(asyncio.run(fn(agent_id="", format="oscal")))
