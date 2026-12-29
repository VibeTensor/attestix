"""Signed checkpoints for the structured audit event chain (audit.json).

The hash chain shows each event links to the one before it, but a chain with its
newest events cut off is still a valid chain. Every emitted event therefore also
signs a checkpoint (event count + RFC 9162 Merkle root) for its tenant chain.
"""

import json

import attestix_core
import pytest

from tests.conftest import file_storage_only
from click.testing import CliRunner

from attestix import config
from attestix.audit import AuditEventEmitter
from attestix.auth.crypto import generate_ed25519_keypair, public_key_to_did_key
from attestix.cli import cli
from attestix.services.identity_service import IdentityService
from attestix.services.provenance_service import ProvenanceService
from attestix.signing import InProcessSigner
from attestix.storage import FileRepository


def _signer():
    priv, pub = generate_ed25519_keypair()
    return InProcessSigner(private_key=priv, did=public_key_to_did_key(pub))


def _events(n, **kw):
    emitter = AuditEventEmitter(**kw)
    for i in range(n):
        emitter.emit(action="identity.create", target_id=f"attestix:a{i}",
                     target_collection="identities", actor="did:key:zServer", after={"i": i})
    return emitter


def _edit(fn):
    # Fold the append journal in first, so the edit sees every event (an
    # attacker with write access edits the journal or the file alike).
    config._repo().compact("audit")
    doc = json.loads(config.AUDIT_FILE.read_text(encoding="utf-8"))
    fn(doc)
    config.AUDIT_FILE.write_text(json.dumps(doc), encoding="utf-8")


def test_frontier_root_matches_full_root():
    leaves = [bytes([i]) * 32 for i in range(40)]
    frontier = []
    assert attestix_core.merkle_frontier_root(frontier) == attestix_core.merkle_root([])
    for n, leaf in enumerate(leaves):
        frontier = attestix_core.merkle_append(frontier, n, leaf)
        assert attestix_core.merkle_frontier_root(frontier) == attestix_core.merkle_root(leaves[: n + 1])
    with pytest.raises(ValueError):
        attestix_core.merkle_append(frontier, 41, leaves[0])


def test_every_event_signs_a_checkpoint():
    emitter = _events(5)
    report = emitter.verify()
    assert report["valid"], report["problems"]
    assert report["checkpoint"]["status"] == "verified"
    assert report["checkpoint"]["tree_size"] == 5 == report["events_checked"]


def test_services_checkpoint_with_their_own_signer():
    signer = _signer()
    IdentityService(signer=signer).create_identity("A", "mcp")
    assert AuditEventEmitter().latest_checkpoint()["signer"] == signer.did
    assert AuditEventEmitter(signer=signer).verify()["checkpoint"]["status"] == "verified"


@file_storage_only
def test_dropping_the_newest_event_is_detected():
    emitter = _events(4)
    _edit(lambda d: d["events"].pop())
    report = emitter.verify()
    assert not report["valid"]
    assert report["checkpoint"]["status"] == "truncated"


@file_storage_only
def test_cut_to_zero_events_is_detected():
    emitter = _events(2)
    _edit(lambda d: d.update(events=[]))
    assert emitter.verify()["checkpoint"]["status"] == "truncated"


@file_storage_only
def test_forged_checkpoint_is_rejected():
    emitter = _events(3)
    _edit(lambda d: d["checkpoints"][0]["checkpoint"].update(tree_size=2))
    assert emitter.verify()["checkpoint"]["status"] == "bad_signature"


@file_storage_only
def test_external_copy_catches_rollback_of_the_stored_checkpoint():
    emitter = _events(3)
    kept = json.dumps(emitter.latest_checkpoint())
    _edit(lambda d: (d["events"].pop(), d.update(checkpoints=[])))
    report = emitter.verify(external_checkpoint=kept)
    assert report["checkpoint"]["status"] == "missing"
    assert report["external_checkpoint"]["status"] == "truncated"
    assert not report["valid"]


def test_checkpoint_names_no_tenant_or_agent():
    _events(2)
    IdentityService().create_identity("Ravi", "mcp")
    text = json.dumps(AuditEventEmitter().latest_checkpoint())
    assert "default" not in text and "attestix:" not in text and "Ravi" not in text


@file_storage_only
def test_first_checkpoint_covers_events_written_before():
    _events(3, repository=FileRepository())  # injected store: no checkpoint
    assert AuditEventEmitter().verify()["checkpoint"]["status"] == "none"
    emitter = _events(1)
    report = emitter.verify()
    assert report["checkpoint"]["status"] == "verified" and report["checkpoint"]["tree_size"] == 4


def test_append_does_not_reread_the_chain(monkeypatch):
    emitter = _events(2)

    def no_full_list(*a, **k):
        raise AssertionError("emit listed the whole chain")

    with monkeypatch.context() as m:
        m.setattr(emitter._repo, "list", no_full_list)
        emitter.emit(action="x", target_id="t", target_collection="c", actor="a")
    assert emitter.verify()["checkpoint"]["tree_size"] == 3


def test_provenance_log_action_event_is_checkpointed():
    ProvenanceService().log_action("attestix:p", "inference", input_summary="hi")
    report = AuditEventEmitter().verify()
    assert report["valid"] and report["checkpoint"]["status"] == "verified"


@file_storage_only
def test_cli_audit_events_verifies_exports_and_fails_on_truncation(tmp_path):
    _events(3)
    runner = CliRunner()
    kept = tmp_path / "cp.json"
    ok = runner.invoke(cli, ["audit-events", "--export-checkpoint", str(kept)])
    assert ok.exit_code == 0, ok.output
    assert "VERIFIED" in ok.output and kept.exists()
    _edit(lambda d: (d["events"].pop(), d.update(checkpoints=[])))
    bad = runner.invoke(cli, ["audit-events", "--checkpoint", str(kept)])
    assert bad.exit_code == 1
    assert "TRUNCATED" in bad.output
