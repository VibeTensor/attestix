"""Privacy-preserving action log: redaction, salted commitments, encryption at
rest, crypto-shredding, leak-free anchors, selective disclosure, redacted export.
"""

import base64
import hashlib
import json
import os
import sys

import attestix_core
import pytest
from click.testing import CliRunner

from attestix import config
from attestix.audit import checkpoint as cp
from attestix.audit import privacy
from attestix.auth.crypto import canonicalize_json, generate_ed25519_keypair, public_key_to_did_key
from attestix.cli import cli
from attestix.config import load_provenance, save_provenance
from attestix.services.cache import get_service
from attestix.services.provenance_service import ProvenanceService
from attestix.signing import InProcessSigner

AGENT = "attestix:agent-p"


def anchoring_digest(bundle):
    from attestix.audit.anchoring import checkpoint_digest
    return checkpoint_digest(bundle["checkpoint"]).hex()
PRIVATE = privacy.PrivacyPolicy(private=True)
SECRET_TEXT = "user ravi.k@example.co.in password=hunter2 card 4111 1111 1111 1111"


def _signer():
    priv, pub = generate_ed25519_keypair()
    return InProcessSigner(private_key=priv, did=public_key_to_did_key(pub))


@pytest.fixture
def svc():
    return ProvenanceService(privacy_policy=PRIVATE)


def _raw_store():
    # Appends live in the journals until compaction: an attacker reads them all.
    files = [*config.DATA_DIR.glob("*.json"), *config.DATA_DIR.glob("*.json.journal"),
             *config.DATA_DIR.glob("attestix.journal")]
    return b"".join(p.read_bytes() for p in files if p.name != ".log_keys.json")


def _log(s, n, agent=AGENT, **kw):
    out = []
    for i in range(n):
        r = s.log_action(agent, "external_call", input_summary=f"Tool: flights | Input: DEL-BOM {i}",
                         output_summary="approved", **kw)
        assert "error" not in r, r
        out.append(r)
    return out


def _edit(fn):
    d = load_provenance()
    fn(d)
    save_provenance(d)


def _run(args):
    try:
        runner = CliRunner(mix_stderr=False)  # Click <8.3
    except TypeError:
        runner = CliRunner()
    return runner.invoke(cli, args, catch_exceptions=False)


class TestRedaction:
    def test_default_policy_redacts_before_write(self, provenance_service):
        provenance_service.log_action(AGENT, "external_call", input_summary=SECRET_TEXT)
        raw = _raw_store()
        for leak in (b"ravi.k@example.co.in", b"hunter2", b"4111 1111"):
            assert leak not in raw
        assert b"[REDACTED:email]" in raw

    def test_private_payload_is_redacted_too(self, svc):
        r = svc.log_action(AGENT, "external_call", input_summary=SECRET_TEXT)
        assert "hunter2" not in json.dumps(r["payload"])

    def test_custom_pattern_and_opt_out(self):
        policy = privacy.PrivacyPolicy(patterns=(r"Alpha-\d+",))
        assert policy.scrub({"x": "unit Alpha-7"}) == {"x": "unit [REDACTED:custom]"}
        assert privacy.PrivacyPolicy(redact=False).scrub({"x": "a@b.io"}) == {"x": "a@b.io"}

    def test_json_text_stays_json(self):
        policy = privacy.PrivacyPolicy()
        raw = '{"received_ns": 1798431965940123456, "who": "a@b.io", "ok": true, "n": 3}'
        out = json.loads(policy.scrub({"decision_rationale": raw})["decision_rationale"])
        assert out["who"] == "[REDACTED:email]" and out["ok"] is True and out["n"] == 3
        assert "1798431965940123456" not in json.dumps(out)
        clean = '{"b": 1,  "a": "fine"}'
        assert policy.scrub({"x": clean}) == {"x": clean}

    def test_policy_from_env(self, monkeypatch):
        monkeypatch.setenv("ATTESTIX_LOG_PRIVATE", "1")
        monkeypatch.setenv("ATTESTIX_LOG_CLEAR_FIELDS", "input_summary")
        monkeypatch.setenv("ATTESTIX_LOG_REDACT_PATTERNS", '["X-\\\\d"]')
        monkeypatch.setenv("ATTESTIX_LOG_TIME_BUCKET", "60")
        p = privacy.PrivacyPolicy.from_env()
        assert p.private and p.clear_fields == {"input_summary"} and p.patterns == ("X-\\d",) and p.time_bucket == 60
        monkeypatch.setenv("ATTESTIX_LOG_CLEAR_FIELDS", "agent_id")
        with pytest.raises(ValueError):
            privacy.PrivacyPolicy.from_env()

    def test_bad_custom_pattern_fails_loudly(self):
        with pytest.raises(ValueError):
            privacy.PrivacyPolicy(patterns=("(",)).scrub({"x": "y"})


class TestCommitments:
    def test_guessable_payload_cannot_be_recovered_from_the_entry(self, svc):
        entry = _log(svc, 1)[0]
        stored = load_provenance()["audit_log"][0]
        assert "approved" not in json.dumps(stored)
        assert "DEL-BOM" not in json.dumps(stored)
        # The attacker knows the payload shape and guesses the low-entropy output.
        # Even the TRUE payload does not reproduce the commitment without the salt.
        true_payload = entry["payload"]
        for guess in ("approved", "denied", "pending"):
            p = {**true_payload, "output_summary": guess}
            assert hashlib.sha256(canonicalize_json(p)).hexdigest() != stored["commitment"]
            for salt in (b"\x00" * 32, b"\xff" * 32):
                assert attestix_core.commit(salt, canonicalize_json(p)).hex() != stored["commitment"]
        # Contrast: an unsalted hash of the same payload is confirmed by a guess.
        unsalted = hashlib.sha256(canonicalize_json(true_payload)).hexdigest()
        assert hashlib.sha256(canonicalize_json({**true_payload, "output_summary": "approved"})).hexdigest() == unsalted

    def test_same_payload_twice_gives_unlinkable_commitments(self):
        keys = privacy.KeyStore()
        a, _ = privacy.seal_payload(keys, AGENT, "audit:1", {"x": "approved"})
        b, _ = privacy.seal_payload(keys, AGENT, "audit:1", {"x": "approved"})
        assert a != b


class TestEncryptionAtRest:
    def test_payload_not_in_store_but_readable_by_owner(self, svc):
        _log(svc, 2)
        raw = _raw_store()
        assert b"DEL-BOM" not in raw and b"approved" not in raw
        trail = svc.get_audit_trail(AGENT)
        assert trail[0]["payload"]["input_summary"] == "Tool: flights | Input: DEL-BOM 0"
        assert trail[0]["timestamp"].endswith(("00:00+00:00", "15:00+00:00", "30:00+00:00", "45:00+00:00"))
        if sys.platform != "win32":
            assert (config.DATA_DIR / ".log_keys.json").stat().st_mode & 0o077 == 0

    def test_sealed_payloads_have_padded_size(self, svc):
        svc.log_action(AGENT, "inference", input_summary="a")
        svc.log_action(AGENT, "inference", input_summary="a" * 300)
        sizes = {len(base64.b64decode(r["sealed"])) for r in load_provenance()["payloads"]}
        assert len(sizes) == 1

    def test_clear_fields_stay_in_the_entry(self):
        s = ProvenanceService(privacy_policy=privacy.PrivacyPolicy(private=True, clear_fields=frozenset({"input_summary"})))
        r = s.log_action(AGENT, "inference", input_summary="visible", output_summary="hidden")
        assert r["input_summary"] == "visible" and "output_summary" not in {k for k in r if k != "payload"}

    def test_tampered_ciphertext_is_reported(self, svc):
        _log(svc, 2)

        def flip(d):
            raw = bytearray(base64.b64decode(d["payloads"][0]["sealed"]))
            raw[-1] ^= 1
            d["payloads"][0]["sealed"] = base64.b64encode(bytes(raw)).decode()
        _edit(flip)
        r = svc.verify_audit_trail(AGENT)
        assert not r["valid"]
        assert any("Private payload store" in p for p in r["problems"])

    def test_swapped_payload_rows_are_reported(self, svc):
        _log(svc, 2)

        def swap(d):
            a, b = d["payloads"]
            a["sealed"], b["sealed"] = b["sealed"], a["sealed"]
        _edit(swap)
        assert not svc.verify_audit_trail(AGENT)["valid"]

    def test_password_wrapped_keys(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", "pw")
        keys = privacy.KeyStore(tmp_path / "k.json")
        k = keys.key("s", create=True)
        assert keys.key("s") == k
        assert "fernet:" in (tmp_path / "k.json").read_text()
        monkeypatch.delenv("ATTESTIX_KEY_PASSWORD")
        with pytest.raises(ValueError):
            keys.key("s")
        assert keys.shred("s") and not keys.shred("s")


class TestCryptoShredding:
    def test_erasure_keeps_chain_and_checkpoint_valid(self, svc):
        _log(svc, 3)
        _log(svc, 2, agent="attestix:other")
        out = svc.erase_payloads(AGENT)
        assert out == {"agent_id": AGENT, "key_deleted": True, "payloads_deleted": 3}
        r = svc.verify_audit_trail(AGENT)
        assert r["valid"], r["problems"]
        assert r["checkpoint"]["status"] == "verified" and r["payloads_erased"] == 3
        assert all(e["payload"] is None for e in svc.get_audit_trail(AGENT))
        assert svc.get_audit_trail("attestix:other")[0]["payload"]["output_summary"] == "approved"
        first = svc.get_audit_trail(AGENT)[0]["log_id"]
        assert svc.disclose_entry(AGENT, first)["error"].endswith("erased")

    def test_key_deletion_alone_makes_payloads_unreadable(self, svc):
        _log(svc, 1)
        privacy.KeyStore().shred(AGENT)
        assert svc.get_audit_trail(AGENT)[0]["payload"] is None
        assert svc.verify_audit_trail(AGENT)["valid"]

    def test_truncation_and_reordering_still_detected(self, svc):
        _log(svc, 4)
        svc.erase_payloads(AGENT)

        def swap(d):
            log = d["audit_log"]
            log[1], log[2] = log[2], log[1]
        _edit(swap)
        assert svc.verify_audit_trail(AGENT)["checkpoint"]["status"] == "mismatch"
        _edit(lambda d: d["audit_log"].pop())
        assert svc.verify_audit_trail(AGENT)["checkpoint"]["status"] in cp.FAILED

    def test_old_log_still_verifies_under_private_policy(self, svc):
        from tests.unit.test_checkpoints import _legacy_log
        _legacy_log(svc, 2, agent=AGENT)
        r = svc.verify_audit_trail(AGENT)
        assert r["valid"] and r["checkpoint"]["status"] == "none"
        _log(svc, 1)
        r = svc.verify_audit_trail(AGENT)
        assert r["valid"] and r["checkpoint"]["tree_size"] == 3


class TestAnchoring:
    def test_anchor_reveals_only_root_time_and_signatures(self, svc):
        _log(svc, 3)
        rec = svc.anchor_tick()
        assert set(rec) == {"type", "root", "time", "signer", "signature", "witnesses"}
        text = json.dumps(rec)
        for leak in (AGENT, "audit:", "DEL-BOM", "approved", "tree_size"):
            assert leak not in text
        assert rec["time"].endswith(":00+00:00")

    def test_idle_ticks_look_like_busy_ticks(self, svc):
        idle1, idle2 = svc.anchor_tick(), svc.anchor_tick()
        _log(svc, 50)
        busy = svc.anchor_tick()
        assert len({idle1["root"], idle2["root"], busy["root"]}) == 3
        assert {len(json.dumps(r)) for r in (idle1, idle2, busy)} == {len(json.dumps(idle1))}

    def test_witness_cosignature(self, svc):
        _log(svc, 1)
        w = _signer()
        rec = svc.anchor_tick(witnesses=[w])
        did = svc._server_did
        assert privacy.verify_anchor(rec, did, [w.did])
        assert not privacy.verify_anchor(rec, did, [_signer().did])
        assert not privacy.verify_anchor({**rec, "root": "0" * 64}, did, [w.did])
        assert not privacy.verify_anchor({**rec, "type": "x"}, did)
        assert not privacy.verify_anchor({**rec, "signature": "!!"}, did)

    def test_opening_proves_a_checkpoint_was_anchored(self, svc):
        _log(svc, 2)
        _log(svc, 1, agent="attestix:other")
        rec = svc.anchor_tick()
        tick = load_provenance()["anchor_ticks"][-1]
        assert tick["anchor"] == rec
        for opening in tick["openings"]:
            assert privacy.verify_anchor_opening(rec, opening)
        forged = {**tick["openings"][0], "checkpoint": {**tick["openings"][0]["checkpoint"], "tree_size": 1}}
        assert not privacy.verify_anchor_opening(rec, forged)

    def test_cli_anchor_with_witness_and_chain(self, tmp_path, monkeypatch):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from attestix.services import blockchain_service

        _log(get_service(ProvenanceService), 2)
        pem = tmp_path / "w.pem"
        pem.write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        sent = []
        monkeypatch.setattr(blockchain_service.BlockchainService, "__init__", lambda self, *a, **k: None)
        monkeypatch.setattr(blockchain_service.BlockchainService, "anchor_artifact",
                            lambda self, **kw: sent.append(kw) or {"anchor_id": "a"})
        out = tmp_path / "anchor.json"
        r = _run(["anchor", "-o", str(out), "--witness-key", str(pem), "--chain"])
        assert r.exit_code == 0, r.output
        rec = json.loads(out.read_text())
        tick = load_provenance()["anchor_ticks"][-1]
        assert len(tick["anchor"]["witnesses"]) == 1
        # With attestix[anchor] the public output is the deployment checkpoint and
        # the chain gets its digest; without it, the tick record and its root.
        anchored = anchoring_digest(rec) if "checkpoint" in rec else rec["root"]
        assert sent[0]["artifact_hash"] == anchored
        assert sent[0]["artifact_id"].startswith("tick:") and AGENT not in json.dumps(sent) + out.read_text()

    def test_cli_anchor_chain_failure_exits(self, tmp_path, monkeypatch):
        from attestix.services import blockchain_service
        monkeypatch.setattr(blockchain_service.BlockchainService, "__init__", lambda self, *a, **k: None)
        monkeypatch.setattr(blockchain_service.BlockchainService, "anchor_artifact",
                            lambda self, **kw: {"error": "not configured"})
        out = tmp_path / "a.json"
        assert _run(["anchor", "-o", str(out), "--chain"]).exit_code == 1
        # The tick is stored before publishing, so its public record is never lost.
        rec = json.loads(out.read_text())
        assert rec.get("leaf", rec.get("root")) == load_provenance()["anchor_ticks"][-1]["anchor"]["root"]


class TestDisclosure:
    def test_one_entry_disclosed_without_the_others(self, svc):
        entries = _log(svc, 5)
        d = svc.disclose_entry(AGENT, entries[2]["log_id"])
        assert privacy.verify_disclosure(d, svc._server_did) == {"valid": True, "problems": []}
        text = json.dumps(d)
        assert "DEL-BOM 2" in text
        for i in (0, 1, 3, 4):
            assert f"DEL-BOM {i}" not in text
        # Entry 0's opaque id names the log (checkpoint log_id); the others never appear.
        for i in (1, 3, 4):
            assert entries[i]["log_id"] not in text

    @pytest.mark.parametrize("change", ["payload", "salt", "entry", "proof", "index", "checkpoint"])
    def test_tampered_disclosure_rejected(self, svc, change):
        entries = _log(svc, 4)
        d = svc.disclose_entry(AGENT, entries[1]["log_id"])
        if change == "payload":
            d["payload"]["output_summary"] = "denied"
        elif change == "salt":
            d["salt"] = "00" * 32
        elif change == "entry":
            d["entry"]["action_type"] = "inference"
        elif change == "proof":
            d["proof"][0] = "00" * 32
        elif change == "index":
            d["index"] = 2
        else:
            d["checkpoint"]["tree_size"] = 9
        assert not privacy.verify_disclosure(d, svc._server_did)["valid"]

    def test_wrong_key_and_bad_salt_rejected(self, svc):
        entries = _log(svc, 2)
        d = svc.disclose_entry(AGENT, entries[0]["log_id"])
        assert not privacy.verify_disclosure(d, _signer().did)["valid"]
        assert not privacy.verify_disclosure({**d, "salt": None}, svc._server_did)["valid"]

    def test_plain_entries_can_be_disclosed(self, provenance_service):
        provenance_service.log_action(AGENT, "inference", input_summary="hello")
        log_id = provenance_service.get_audit_trail(AGENT)[0]["log_id"]
        d = provenance_service.disclose_entry(AGENT, log_id)
        assert privacy.verify_disclosure(d, provenance_service._server_did)["valid"]

    def test_unknown_entry(self, svc):
        _log(svc, 1)
        assert "error" in svc.disclose_entry(AGENT, "audit:nope")

    def test_cli_disclose(self, tmp_path):
        s = get_service(ProvenanceService)
        s.log_action(AGENT, "inference", input_summary="x")
        log_id = s.get_audit_trail(AGENT)[0]["log_id"]
        out = tmp_path / "d.json"
        assert _run(["disclose", AGENT, log_id, "-o", str(out)]).exit_code == 0
        assert privacy.verify_disclosure(json.loads(out.read_text()), s._server_did)["valid"]
        assert _run(["disclose", AGENT, "audit:nope", "-o", str(out)]).exit_code == 1


class TestRedactedExport:
    def test_export_has_no_free_text_or_agent_id_and_verifies(self, provenance_service):
        provenance_service.log_action(AGENT, "inference", input_summary="secret plan", output_summary="go")
        provenance_service.log_action(AGENT, "inference", input_summary="more", decision_rationale="why")
        exp = provenance_service.export_redacted(AGENT)
        text = json.dumps(exp)
        for leak in (AGENT, "secret plan", "why", "input_summary"):
            assert leak not in text
        assert privacy.verify_redacted_export(exp, provenance_service._server_did) == privacy.COUNT_AND_ORDER

    def test_incomplete_or_reordered_export_fails(self, svc):
        _log(svc, 3)
        exp = svc.export_redacted(AGENT)
        cut = {**exp, "entries": exp["entries"][:2], "leaves": exp["leaves"][:2]}
        assert privacy.verify_redacted_export(cut, svc._server_did) == "truncated"
        swapped = {**exp, "leaves": [exp["leaves"][1], exp["leaves"][0], exp["leaves"][2]]}
        assert privacy.verify_redacted_export(swapped, svc._server_did) == "mismatch"
        swapped["entries"] = [exp["entries"][1], exp["entries"][0], exp["entries"][2]]
        assert privacy.verify_redacted_export(swapped, svc._server_did) == "mismatch"
        assert privacy.verify_redacted_export({**exp, "checkpoint": None}, svc._server_did) == cp.MISSING

    def test_include_fields_is_explicit(self, provenance_service):
        provenance_service.log_action(AGENT, "inference", input_summary="shown")
        exp = provenance_service.export_redacted(AGENT, include_fields=("input_summary",))
        assert exp["entries"][0]["input_summary"] == "shown"

    def test_cli_export_redacted_and_private_display(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ATTESTIX_LOG_PRIVATE", "1")
        from attestix.services.cache import clear_cache
        clear_cache()
        s = get_service(ProvenanceService)
        s.log_action(AGENT, "inference", input_summary="private words")
        out = tmp_path / "e.json"
        r = _run(["audit", AGENT, "--export-redacted", str(out)])
        assert r.exit_code == 0 and "private words" in r.output
        assert "private words" not in out.read_text()
        s.erase_payloads(AGENT)
        r = _run(["audit", AGENT])
        assert r.exit_code == 0 and "(payload erased)" in r.output


class TestPurgeShredsInsteadOfDeleting:
    """purge_agent_data erases by deleting keys and content, not chain links,
    so the action log and the audit event chain still verify afterwards."""

    def _purge(self, agent=AGENT):
        from attestix.services.identity_service import IdentityService
        return IdentityService().purge_agent_data(agent)

    def test_private_log_is_shredded_and_still_verifies(self, svc):
        _log(svc, 3, decision_rationale=SECRET_TEXT)
        _log(svc, 2, agent="attestix:other")
        out = self._purge()
        assert out["counts"]["audit_log_payloads_erased"] == 3
        assert out["counts"]["audit_log_entries"] == 0
        r = svc.verify_audit_trail(AGENT)
        assert r["valid"], r["problems"]
        assert r["entries_checked"] == 3 and r["checkpoint"]["status"] == "verified"
        assert r["payloads_erased"] == 3
        assert privacy.KeyStore().key(AGENT) is None
        assert svc.get_audit_trail("attestix:other")[0]["payload"]["output_summary"] == "approved"
        backups = b"".join(p.read_bytes() for p in config.DATA_DIR.glob("*.bak"))
        assert b"hunter2" not in _raw_store() + backups

    def test_truncation_is_still_detected_after_purge(self, svc):
        _log(svc, 3)
        self._purge()
        _edit(lambda d: d["audit_log"].pop())
        assert svc.verify_audit_trail(AGENT)["checkpoint"]["status"] == "truncated"

    def test_clear_text_log_is_still_deleted(self, provenance_service):
        provenance_service.log_action(AGENT, "inference", input_summary="clear words")
        out = self._purge()
        assert out["counts"]["audit_log_entries"] == 1
        assert b"clear words" not in _raw_store()
        assert provenance_service.verify_audit_trail(AGENT)["valid"]

    def test_private_entry_with_clear_text_fields_is_deleted(self):
        s = ProvenanceService(privacy_policy=privacy.PrivacyPolicy(private=True, clear_fields=frozenset({"output_summary"})))
        _log(s, 2)
        out = self._purge()
        assert out["counts"]["audit_log_entries"] == 2
        assert AGENT not in load_provenance().__repr__()

    def test_audit_event_chain_still_verifies_after_purge(self, identity_service, credential_service):
        from attestix.audit import AuditEventEmitter
        agent = identity_service.create_identity("Ravi Kumar", "mcp")["agent_id"]
        keep = identity_service.create_identity("Keep", "mcp")["agent_id"]
        credential_service.issue_credential(agent, "Test", "i", {})
        credential_service.issue_credential(keep, "Test", "i", {})
        before = AuditEventEmitter().verify()["events_checked"]
        out = self._purge(agent)
        assert out["counts"]["audit_events"] == 2
        report = AuditEventEmitter().verify()
        assert report["valid"], report["problems"]
        # 0.6.1: purge adds one audit.erase record that binds the two stubs.
        assert report["events_checked"] == before + 1 and report["erased_events"] == 2
        assert report["erased_unbound"] == 0
        assert report["checkpoint"]["status"] == "verified"
        assert agent not in config.AUDIT_FILE.read_text(encoding="utf-8")
        assert keep in config.AUDIT_FILE.read_text(encoding="utf-8")

    def test_revocations_are_honoured_after_purge_with_logs(self, svc, identity_service,
                                                            credential_service, delegation_service):
        agent = identity_service.create_identity("A", "mcp", capabilities=["read"])["agent_id"]
        credential = credential_service.issue_credential(agent, "Test", "i", {})
        credential_service.revoke_credential(credential["id"], "r")
        delegation = delegation_service.create_delegation(agent, "B", ["read"])
        delegation_service.revoke_delegation(delegation["delegation"]["jti"], "r")
        _log(svc, 2, agent=agent)
        self._purge(agent)
        self._purge(agent)
        assert credential_service.verify_credential_external(credential)["valid"] is False
        assert delegation_service.verify_delegation(delegation["token"])["valid"] is False
        assert svc.verify_audit_trail(agent)["valid"]
        from attestix.audit import AuditEventEmitter
        assert AuditEventEmitter().verify()["valid"]
