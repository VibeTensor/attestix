"""Log appends are true appends: one fsynced journal line, never a whole-file rewrite.

The comparative benchmark (29 Dec 2026) measured 0.5.2 appends at 20 to 50 ms
per entry at 1,000 entries, growing with the log, because every append
rewrote the whole JSON file. These tests pin the append-only behaviour and the
crash rules of the journal that replaces it.
"""
import json

import pytest

from attestix import config
from attestix.services.credential_service import CredentialService
from attestix.services.identity_service import IdentityService
from attestix.services.provenance_service import ProvenanceService
from attestix.storage import file_repository as fr


def _fresh_repo():
    # A new process: nothing cached, everything from disk.
    config._repository = fr.FileRepository()
    return config._repository


@pytest.fixture
def svc(tmp_attestix):
    _fresh_repo()
    agent = IdentityService().create_identity("journal-agent", "manual")["agent_id"]
    return ProvenanceService(), agent


def test_log_action_never_rewrites_the_log_file(svc, monkeypatch):
    provenance, agent = svc
    provenance.log_action(agent, "inference", input_summary="first write creates the file")
    rewrites = []
    real = config._safe_save
    monkeypatch.setattr(config, "_safe_save", lambda path, data: (rewrites.append(path.name), real(path, data)))
    for i in range(40):
        assert "error" not in provenance.log_action(agent, "inference", input_summary=f"in {i}")
    assert rewrites == [], f"whole-file rewrites on append: {sorted(set(rewrites))}"


def test_issuance_never_rewrites_the_credential_or_audit_file(tmp_attestix, monkeypatch):
    _fresh_repo()
    cs = CredentialService()
    cs.issue_credential(agent_id="did:key:z6MkWarm", credential_type="T", issuer_name="i", claims={})
    rewrites = []
    real = config._safe_save
    monkeypatch.setattr(config, "_safe_save", lambda path, data: (rewrites.append(path.name), real(path, data)))
    for i in range(20):
        cs.issue_credential(agent_id=f"did:key:z6Mk{i}", credential_type="T", issuer_name="i", claims={})
    assert not {"credentials.json", "audit.json"} & set(rewrites), rewrites


def test_appended_log_reads_back_and_verifies_from_disk(svc):
    provenance, agent = svc
    for i in range(25):
        provenance.log_action(agent, "inference", input_summary=f"in {i}")
    assert (config.DATA_DIR / fr.WAL_NAME).exists()  # 0.7.0: one write-ahead log per data directory
    _fresh_repo()
    report = ProvenanceService().verify_audit_trail(agent)
    assert report["valid"] is True and report["entries_checked"] == 25, report
    assert report["checkpoint"]["status"] == "verified", report["checkpoint"]


def test_line_cut_short_by_a_crash_is_dropped(svc):
    provenance, agent = svc
    for i in range(3):
        provenance.log_action(agent, "inference", input_summary=f"in {i}")
    journal = config.DATA_DIR / fr.WAL_NAME
    with open(journal, "ab") as f:
        f.write(b'{"seq": 999, "docs": {"provenance": [["append", "audit_log", {"log_id": "half')
    _fresh_repo()
    log = config.load_provenance()["audit_log"]
    assert len(log) == 3
    assert "error" not in ProvenanceService().log_action(agent, "inference", input_summary="after crash")
    assert journal.read_bytes().endswith(b"\n")  # the next writer drops the torn tail
    _fresh_repo()
    assert len(config.load_provenance()["audit_log"]) == 4


def test_corrupt_whole_line_is_reported_not_skipped(svc):
    provenance, agent = svc
    provenance.log_action(agent, "inference", input_summary="x")
    journal = config.DATA_DIR / fr.WAL_NAME
    with open(journal, "ab") as f:
        f.write(b"not json\n")
    _fresh_repo()
    with pytest.raises(config.StorageCorruptionError):
        config.load_provenance()


def test_crash_between_compaction_and_journal_delete_applies_nothing_twice(svc, monkeypatch):
    provenance, agent = svc
    for i in range(5):
        provenance.log_action(agent, "inference", input_summary=f"in {i}")
    journal = config.DATA_DIR / fr.WAL_NAME
    kept = journal.read_bytes()
    config._repo().compact("provenance")   # folds the lines in, deletes the journal
    journal.write_bytes(kept)              # ... as if the delete never happened
    _fresh_repo()
    assert len(config.load_provenance()["audit_log"]) == 5
    assert ProvenanceService().verify_audit_trail(agent)["valid"] is True


def test_compaction_after_many_lines(svc, monkeypatch):
    provenance, agent = svc
    monkeypatch.setattr(fr, "WAL_COMPACT_BYTES", 20_000)
    for i in range(23):
        provenance.log_action(agent, "inference", input_summary=f"in {i}")
    on_disk = json.loads(config.PROVENANCE_FILE.read_text(encoding="utf-8"))
    assert len(on_disk["audit_log"]) >= 20
    _fresh_repo()
    assert len(config.load_provenance()["audit_log"]) == 23


def test_purge_leaves_no_copy_in_the_journal(svc):
    provenance, agent = svc
    provenance.log_action(agent, "inference", input_summary="secret-marker-7731")
    assert "error" not in IdentityService().purge_agent_data(agent)
    for path in config.DATA_DIR.iterdir():
        if path.is_file():
            assert b"secret-marker-7731" not in path.read_bytes(), path.name


def test_log_entry_is_not_committed_when_its_audit_event_cannot_be(svc, monkeypatch):
    # A full disk can let the small journal line through while the audit event
    # write fails; the log must not report success with no event behind it.
    provenance, agent = svc
    provenance.log_action(agent, "inference", input_summary="before")

    real = fr.os.write

    def full_disk(fd, data):
        if b'"audit_log"' in bytes(data):  # the one record holding the entry and its event
            raise OSError(28, "No space left on device")
        return real(fd, data)

    monkeypatch.setattr(fr.os, "write", full_disk)
    result = provenance.log_action(agent, "inference", input_summary="during")
    assert "error" in result, result
    _fresh_repo()
    entries = [e for e in config.load_provenance()["audit_log"] if e["agent_id"] == agent]
    assert [e["input_summary"] for e in entries] == ["before"]
