"""0.6.0 independent review: blocking findings B1 to B7 (B8 is in test_anchoring).

Each test is the reviewer's reproduction; each failed on 4b99a66.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from attestix import config
from attestix.audit import AuditEventEmitter
from attestix.auth.crypto import generate_ed25519_keypair, public_key_to_did_key
from attestix.services.credential_service import CredentialService
from attestix.services.identity_service import IdentityService
from attestix.services.provenance_service import ProvenanceService
from attestix.signing import InProcessSigner

ROOT = Path(__file__).resolve().parents[2]
AGENT = "attestix:agent-review"


def _edit(name, fn):
    """Fold the journal in, then edit the JSON file as an attacker with write access would."""
    config._repo().compact(name)
    path = {"provenance": config.PROVENANCE_FILE, "audit": config.AUDIT_FILE}[name]
    doc = json.loads(path.read_text(encoding="utf-8"))
    fn(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")


def _py(code, data_dir, **env):
    """Run ``code`` in a fresh interpreter on ``data_dir`` (own config, own caches)."""
    run_env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_")}
    run_env.update(ATTESTIX_DATA_DIR=str(data_dir), PYTHONWARNINGS="ignore", **env)
    pre = ("import json, os\nfrom attestix import config\n"
           "from attestix.audit import AuditEventEmitter\n"
           "from attestix.services.identity_service import IdentityService\n"
           "from attestix.services.provenance_service import ProvenanceService\n")
    return subprocess.run([sys.executable, "-c", pre + code], env=run_env, capture_output=True,
                          text=True, cwd=ROOT, timeout=300)


def _out(result):
    assert result.returncode == 0, result.stderr[-2000:]
    return json.loads(result.stdout.strip().splitlines()[-1])


def _signer():
    key, _ = generate_ed25519_keypair()
    return InProcessSigner(key, public_key_to_did_key(key.public_key()))


# --- B1: a cut or edited action log is never re-signed by the next write ------

@pytest.mark.parametrize("damage,status", [
    (lambda d: d.update(audit_log=d["audit_log"][:-2]), "truncated"),
    (lambda d: (d["audit_log"].pop(), d.update(checkpoints=[])), "missing"),
])
def test_damaged_log_refuses_the_next_write(damage, status):
    svc = ProvenanceService()
    for i in range(5):
        assert "error" not in svc.log_action(AGENT, "inference", input_summary=f"e{i}")
    _edit("provenance", damage)
    entries = svc.verify_audit_trail(AGENT)["entries_checked"]
    result = svc.log_action(AGENT, "inference", input_summary="next")
    assert result.get("checkpoint_status") == status, result
    assert status.upper() in result["error"] and "nothing was written" in result["error"]
    report = svc.verify_audit_trail(AGENT)
    assert not report["valid"] and report["checkpoint"]["status"] == status
    assert report["entries_checked"] == entries


def test_mid_log_edit_is_never_signed_into_validity():
    """0.7.0 appends in O(log n): an edit in the middle of the log is not seen
    at write time (only the tail and the compact range are), but the new
    checkpoint is built from the stored range, never from the edited entries,
    so full verification still reports the edit as a mismatch."""
    svc = ProvenanceService()
    for i in range(5):
        assert "error" not in svc.log_action(AGENT, "inference", input_summary=f"e{i}")
    _edit("provenance", lambda d: d["audit_log"][1].update(chain_hash="00" * 32))
    assert "error" not in svc.log_action(AGENT, "inference", input_summary="next")
    report = svc.verify_audit_trail(AGENT)
    assert not report["valid"] and report["checkpoint"]["status"] == "mismatch"


def test_intact_and_legacy_logs_still_accept_writes():
    svc = ProvenanceService()
    svc.log_action(AGENT, "inference")
    # A log from before checkpoints (no marker field, no checkpoint) gets its first one.
    _edit("provenance", lambda d: (d.update(checkpoints=[]),
                                   [e.pop("checkpoint_required") for e in d["audit_log"]]))
    assert svc.verify_audit_trail(AGENT)["checkpoint"]["status"] == "none"
    assert "error" not in svc.log_action(AGENT, "inference")
    report = svc.verify_audit_trail(AGENT)
    assert report["checkpoint"]["status"] == "verified" and report["checkpoint"]["tree_size"] == 2


# --- B2: a deleted event-chain checkpoint is MISSING, never re-signed ----------

def _events(n):
    emitter = AuditEventEmitter()
    for i in range(n):
        emitter.emit(action="identity.create", target_id=f"attestix:a{i}",
                     target_collection="identities", actor="did:key:zServer", after={"i": i})
    return emitter


def test_deleted_event_checkpoint_is_missing_and_stays_missing():
    _events(5)
    _edit("audit", lambda d: (d.update(events=d["events"][:-2]), d.pop("checkpoints")))
    report = AuditEventEmitter().verify()
    assert not report["valid"] and report["checkpoint"]["status"] == "missing"
    IdentityService().create_identity("next", "mcp")
    report = AuditEventEmitter().verify()
    assert not report["valid"] and report["checkpoint"]["status"] == "missing"


def test_cut_event_chain_is_not_resigned():
    # Guard for the B3 recovery path: it must not rebuild over a cut chain.
    _events(5)
    _edit("audit", lambda d: d.update(events=d["events"][:-2]))
    _events(3)
    report = AuditEventEmitter().verify()
    assert not report["valid"] and report["checkpoint"]["status"] in ("truncated", "mismatch")


# --- B3: a crash between an event and its checkpoint is not a tamper report ---

def test_lost_checkpoint_line_recovers_on_the_next_emit():
    # 0.7.0: an event and its checkpoint are one journal line, so a lost line
    # takes both: the chain and its checkpoint stay consistent.
    _events(4)
    journal = Path(str(config.AUDIT_FILE) + ".journal")
    lines = journal.read_bytes().splitlines(keepends=True)
    assert b"checkpoints" in lines[-1] and b"events" in lines[-1]
    journal.write_bytes(b"".join(lines[:-1]))  # the last write never landed
    report = AuditEventEmitter().verify()
    assert report["valid"] and report["checkpoint"]["uncovered_entries"] == 0
    _events(2)
    report = AuditEventEmitter().verify()
    assert report["valid"], report["problems"]
    assert report["checkpoint"]["status"] == "verified" and report["checkpoint"]["tree_size"] == 5


def test_kill_between_event_and_checkpoint(tmp_path):
    data = tmp_path / "crash"
    emit = ("AuditEventEmitter().emit(action='identity.create', target_id='attestix:x', "
            "target_collection='identities', actor='did:key:zServer')\n")
    # Killed inside the one write that holds the event and its checkpoint.
    crash = (emit * 3 + "from attestix.storage.file_repository import FileRepository\n"
             "commit = FileRepository._commit\n"
             "def die(self, path, data, ops):\n"
             "    if any(op[1] == 'checkpoints' for op in ops) and 'audit' in str(path):\n"
             "        os._exit(9)\n"
             "    return commit(self, path, data, ops)\n"
             "FileRepository._commit = die\n" + emit)
    assert _py(crash, data).returncode == 9
    report = _out(_py(emit * 2 + "r = AuditEventEmitter().verify()\n"
                      "print(json.dumps({'valid': r['valid'], 'cp': r['checkpoint']}))", data))
    assert report["valid"] and report["cp"]["status"] == "verified" and report["cp"]["tree_size"] == 5


# --- B4: purge keeps imported VC 2.0 revocations ------------------------------

def test_purge_keeps_an_imported_vc2_revocation():
    aid = IdentityService().create_identity("subject", "mcp")["agent_id"]
    cred = CredentialService(signer=_signer()).issue_credential(
        agent_id=aid, credential_type="AgentCredential", issuer_name="Other", claims={"k": 1})
    store = config.load_credentials()
    store["credentials"] = [c for c in store["credentials"] if c.get("id") != cred["id"]]
    config.save_credentials(store)
    config.append_credential({**cred, "_cloud_revoked": True})  # as the importer stores it
    assert CredentialService().verify_credential_external(cred)["valid"] is False
    IdentityService().purge_agent_data(aid)
    result = CredentialService().verify_credential_external(cred)
    assert result["valid"] is False and result["revocation_status"] == "revoked"


# --- B5: private-mode plaintext never reaches the idempotency store -----------

def test_private_payload_is_not_stored_for_replay(tmp_attestix, monkeypatch):
    from fastapi.testclient import TestClient

    from attestix.api.main import app

    monkeypatch.setenv("ATTESTIX_LOG_PRIVATE", "1")
    aid = IdentityService().create_identity("a", "mcp")["agent_id"]
    r = TestClient(app).post("/v1/provenance/actions", headers={"Idempotency-Key": "k-b5"},
                             json={"agent_id": aid, "action_type": "inference", "input_summary": "PLAINTEXT-MARK"})
    assert r.status_code == 201, r.text
    assert "payload" not in r.json() and "commitment" in r.json()
    ProvenanceService().erase_payloads(aid)
    hits = [p.name for p in tmp_attestix.rglob("*") if p.is_file() and b"PLAINTEXT-MARK" in p.read_bytes()]
    assert hits == []


# --- B6: fast durability on a data dir with a journal -------------------------

def test_fast_mode_applies_each_journal_line_once(tmp_path):
    data = tmp_path / "fast"
    log = "p = ProvenanceService()\nfor i in range({n}): p.log_action('a', 'inference', input_summary='{text}')\n"
    _out(_py(log.format(n=5, text="safe") + "print(1)", data))
    assert (data / "provenance.json.journal").exists()
    _out(_py(log.format(n=1, text="fast") + "config._repo().flush()\nprint(1)", data, ATTESTIX_DURABILITY="fast"))
    assert not (data / "provenance.json.journal").exists()
    report = _out(_py("r = ProvenanceService().verify_audit_trail('a')\n"
                      "print(json.dumps([r['valid'], r['entries_checked']]))", data))
    assert report == [True, 6]


def test_fast_mode_purge_erases_journal_rows(tmp_path):
    data = tmp_path / "fast_purge"
    aid = _out(_py("aid = IdentityService().create_identity('a', 'mcp')['agent_id']\n"
                   "p = ProvenanceService()\n"
                   "for i in range(3): p.log_action(aid, 'inference', input_summary='ERASE-ME-7')\n"
                   "print(json.dumps(aid))", data))
    _out(_py(f"IdentityService().purge_agent_data({aid!r})\nconfig._repo().flush()\nprint(1)",
             data, ATTESTIX_DURABILITY="fast"))
    assert [p.name for p in data.rglob("*") if p.is_file() and b"ERASE-ME-7" in p.read_bytes()] == []


# --- B7: credentials stay revocable after ATTESTIX_STATUS_LIST_URL changes ----

def test_revocable_after_the_status_list_url_changes(tmp_attestix):
    from fastapi.testclient import TestClient

    from attestix.api.main import app

    old_url, new_url = "https://old.example/v1/status-lists/revocation", "https://new.example/list"
    cred = CredentialService(status_list_url=old_url).issue_credential(
        agent_id="did:key:z6MkSubject", credential_type="AgentCredential", issuer_name="I", claims={})
    moved = CredentialService(status_list_url=new_url)
    assert moved.revoke_credential(cred["id"]).get("revoked") is True
    assert moved.verify_credential(cred["id"])["valid"] is False
    assert old_url in moved.status_list_urls()
    old_list = moved.status_list_credential(url=old_url)
    outsider = CredentialService(signer=_signer(), status_list_url=new_url)
    result = outsider.verify_credential_external(cred, status_lists={old_url: old_list})
    assert result["valid"] is False and result["revocation_status"] == "revoked"
    client = TestClient(app)
    served = client.get("/v1/status-lists/revocation", params={"url": old_url})
    assert served.status_code == 200 and served.json()["id"] == old_url
    assert client.get("/v1/status-lists/revocation", params={"url": "https://x.example/l"}).status_code == 404


# --- Decisions D7 and D8 (review V1.0 section 8) --------------------------------

def test_verify_sees_a_same_size_edit_with_mtime_restored():
    # Review F3 / D7: a long-running process trusted (mtime, size) and missed this.
    svc = ProvenanceService()
    for i in range(5):
        svc.log_action(AGENT, "inference", input_summary=f"in {i}")
    assert svc.verify_audit_trail(AGENT)["valid"]
    journal = Path(str(config.PROVENANCE_FILE) + ".journal")
    st = os.stat(journal)
    raw = journal.read_bytes()
    assert b'"in 4"' in raw
    journal.write_bytes(raw.replace(b'"in 4"', b'"in Y"', 1))
    os.utime(journal, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert not svc.verify_audit_trail(AGENT)["valid"]


def test_vc2_issuance_warns_while_the_status_list_url_is_the_default(caplog):
    def issue(url):
        cred = CredentialService(status_list_url=url).issue_credential(
            agent_id="did:key:z6MkSubject", credential_type="AgentCredential", issuer_name="I", claims={})
        assert "error" not in cred, cred

    with caplog.at_level("WARNING"):
        issue(config.STATUS_LIST_URL_DEFAULT)
        assert "ATTESTIX_STATUS_LIST_URL is not set" in caplog.text
        caplog.clear()
        issue("https://issuer.example/v1/status-lists/revocation")
        assert "ATTESTIX_STATUS_LIST_URL" not in caplog.text
