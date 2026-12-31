"""Service write paths are record operations, never whole-document rewrites
(design review 7.2). tests/conftest.py refuses save_document from any frame in
attestix/services for the whole suite; these tests prove the guard bites and
drive every service write path through it."""

import pytest

from attestix import config
from attestix.services import identity_service


def test_guard_refuses_a_whole_document_save_from_a_service():
    # A function whose code lives in attestix/services (as a service would).
    namespace = {"save_identities": config.save_identities}
    exec(compile("def write():\n    save_identities({'agents': []})\n", identity_service.__file__, "exec"), namespace)
    with pytest.raises(AssertionError, match="service write path"):
        namespace["write"]()
    config.save_identities({"agents": []})  # outside services (import, migration) it is allowed


def test_every_service_write_path_is_record_level(tmp_attestix, unregistered_delegators, blockchain_service_mock):
    from attestix.services.compliance_service import ComplianceService
    from attestix.services.credential_service import CredentialService
    from attestix.services.delegation_service import DelegationService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService
    from attestix.services.reputation_service import ReputationService

    ident = IdentityService()
    agent = ident.create_identity("writer", "manual", capabilities=["read"])["agent_id"]
    ident.update_reputation(agent, 0.5)
    creds = CredentialService()
    c1 = creds.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={}, vc_version="1.1")
    c2 = creds.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={}, vc_version="2.0")
    assert "error" not in creds.revoke_credential(c1["id"], "r")
    assert "error" not in creds.revoke_credential(c2["id"], "r")
    deleg = DelegationService()
    token = deleg.create_delegation("did:key:zA", agent, ["read"])
    assert "error" not in deleg.revoke_delegation(token["delegation"]["jti"], "r")
    comp = ComplianceService()
    assert "error" not in comp.create_compliance_profile(agent, "limited", "prov", intended_purpose="x",
                                                          transparency_obligations="t", human_oversight_measures="h")
    assert "error" not in comp.update_compliance_profile(agent, intended_purpose="y")
    assert "error" not in comp.record_conformity_assessment(agent, "self", "ops", "pass")
    assert "error" not in comp.generate_declaration_of_conformity(agent)
    prov = ProvenanceService()
    assert "error" not in prov.record_training_data(agent, "ds", source_url="https://x")
    assert "error" not in prov.record_model_lineage(agent, "base", "prov")
    assert "error" not in prov.log_action(agent, "inference", input_summary="q")
    prov.erase_payloads(agent)
    tick = prov.anchor_tick()
    prov.attach_receipts(tick, [{"receipt": {"r": 1}}])
    ReputationService().record_interaction(agent, "did:key:zB", "success", "general")
    assert "anchor_id" in blockchain_service_mock.anchor_audit_batch(agent)
    ident.revoke_identity(agent, "done")
    assert ident.purge_agent_data(agent)["counts"]
