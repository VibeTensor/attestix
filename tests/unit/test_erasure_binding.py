"""0.6.0 review F1 and the B2 gap: an erased event stub is bound to a chained erasure record.

Before 0.6.1 any audit event could be replaced by an ``erased: true`` stub (links only)
and the chain still verified; stubbing every checkpoint-marked event and deleting the
checkpoint read as status ``none``. Each test failed on the 0.6.0 release head.
"""

from tests.conftest import file_storage_only
import json

from click.testing import CliRunner

from attestix import config
from attestix.audit import AuditEventEmitter
from attestix.cli import cli
from attestix.services.credential_service import CredentialService
from attestix.services.identity_service import IdentityService


def _edit(fn):
    config._repo().compact("audit")
    doc = json.loads(config.AUDIT_FILE.read_text(encoding="utf-8"))
    fn(doc)
    config.AUDIT_FILE.write_text(json.dumps(doc), encoding="utf-8")


def _stub(row):
    return {**{k: row[k] for k in ("event_id", "tenant_id", "prev_hash", "chain_hash")}, "erased": True}


def _setup(n=3):
    ids = IdentityService()
    agents = [ids.create_identity(f"A{i}", "mcp")["agent_id"] for i in range(n)]
    for agent in agents:
        CredentialService().issue_credential(agent, "Test", "i", {})
    return agents


def test_purge_binds_its_stubs():
    agent, _keep, _ = _setup()
    IdentityService().purge_agent_data(agent)
    report = AuditEventEmitter().verify(require_bound_erasure=True)
    assert report["valid"], report["problems"]
    assert report["erased_events"] == 2 and report["erased_unbound"] == 0


@file_storage_only
def test_hand_made_stub_is_unbound():
    _setup()
    _edit(lambda d: d["events"].__setitem__(1, _stub(d["events"][1])))
    report = AuditEventEmitter().verify()
    assert report["erased_unbound"] == 1
    assert AuditEventEmitter().verify(require_bound_erasure=True)["valid"] is False


@file_storage_only
def test_stub_cannot_claim_another_erasure():
    agent, _keep, _ = _setup()
    IdentityService().purge_agent_data(agent)
    def claim(d):
        ref = next(e["erased_by"] for e in d["events"] if e.get("erased"))
        i = next(i for i, e in enumerate(d["events"]) if not e.get("erased") and e.get("action") != "audit.erase")
        d["events"][i] = {**_stub(d["events"][i]), "erased_by": ref}
    _edit(claim)
    report = AuditEventEmitter().verify()
    assert report["valid"] is False
    assert any("erasure record" in p.lower() for p in report["problems"])


@file_storage_only
def test_stubbed_marked_chain_without_checkpoint_fails():
    # B2 gap: stub every marked event under a renamed id, then delete the checkpoint.
    _setup()
    def attack(d):
        d["events"] = [{**_stub(e), "event_id": f"x{i}"} for i, e in enumerate(d["events"])]
        d.pop("checkpoints", None)
    _edit(attack)  # checkpoints live in audit.json too
    report = AuditEventEmitter().verify()
    assert report["valid"] is False, report


@file_storage_only
def test_cli_prints_erased_count_and_strict_fails_on_unbound():
    _setup()
    _edit(lambda d: d["events"].__setitem__(1, _stub(d["events"][1])))
    out = CliRunner().invoke(cli, ["audit-events"])
    assert out.exit_code == 0 and "1 erased" in out.output and "not bound" in out.output
    assert CliRunner().invoke(cli, ["audit-events", "--strict"]).exit_code == 1
