"""An action-log entry and its audit event are written together or not at
all: a lost compare-and-set or a failed event leaves neither behind."""

import pytest

from attestix import config


def _events():
    return [e for e in config._repo().load_document("audit")["events"] if e.get("action") == "provenance.log_action"]


def _stored():
    return {e["log_id"] for e in config.load_provenance()["audit_log"]}


def test_lost_compare_and_set_leaves_no_orphan_event(provenance_service, monkeypatch):
    repo = config._repo()
    real = repo.apply_ops
    raced = []

    def racing(collection, ops, **kw):
        if kw.get("guard") and not raced:  # another host extends the log first
            raced.append(1)
            real("provenance", [["append", "audit_log", {"log_id": "audit:other-host", "agent_id": "x",
                                                         "chain_hash": "00"}]])
        return real(collection, ops, **kw)

    monkeypatch.setattr(repo, "apply_ops", racing)
    result = provenance_service.log_action("agent:1", "inference", input_summary="q")
    assert "error" not in result and raced
    stored = _stored()
    assert result["log_id"] in stored
    orphans = [e["target_id"] for e in _events() if e["target_id"] not in stored]
    assert orphans == []
    assert [e["target_id"] for e in _events()] == [result["log_id"]]


def test_failed_event_leaves_no_entry(provenance_service, monkeypatch):
    def broken(**kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(provenance_service._emitter, "emit", broken)
    result = provenance_service.log_action("agent:1", "inference", input_summary="q")
    assert "error" in result
    assert _stored() == set()
    assert config.load_provenance().get("checkpoints", []) == []
