"""An action-log entry and its audit event are written together or not at
all: a lost compare-and-set or a failed event leaves neither behind."""

import pytest

from attestix import config


def _events():
    return [e for e in config._repo().load_document("audit")["events"] if e.get("action") == "provenance.log_action"]


def _stored():
    return {e["log_id"] for e in config.load_provenance()["audit_log"]}


def test_lost_compare_and_set_leaves_no_orphan_event(provenance_service, monkeypatch):
    from attestix.services import ProvenanceService

    repo = config._repo()
    write = "apply_many" if repo.atomic_batches else "apply_ops"
    real = getattr(repo, write)
    other, raced = ProvenanceService(), []

    def racing(*a, **kw):
        if not raced:  # another writer extends the same agent's log first
            raced.append(None)
            raced[0] = other.log_action("agent:1", "inference", input_summary="other host")
        return real(*a, **kw)

    monkeypatch.setattr(repo, write, racing)
    result = provenance_service.log_action("agent:1", "inference", input_summary="q")
    assert "error" not in result and raced and "error" not in raced[0]
    stored = _stored()
    assert {result["log_id"], raced[0]["log_id"]} <= stored
    orphans = [e["target_id"] for e in _events() if e["target_id"] not in stored]
    assert orphans == []
    assert sorted(e["target_id"] for e in _events()) == sorted(stored)
    assert provenance_service.verify_audit_trail("agent:1")["valid"] is True


def test_failed_event_leaves_no_entry(provenance_service, monkeypatch):
    def broken(**kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(provenance_service._emitter, "emit", broken)
    monkeypatch.setattr(provenance_service._emitter, "prepare", broken)
    result = provenance_service.log_action("agent:1", "inference", input_summary="q")
    assert "error" in result
    assert _stored() == set()
    assert config.load_provenance().get("checkpoints", []) == []
