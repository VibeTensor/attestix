"""Signed log checkpoints: truncation, deletion, reordering, forgery, wrong key.

Before checkpoints, removing the newest action-log entries left a shorter chain
that still verified. These tests pin that every such change now fails, and that
logs written before checkpoints still verify with status ``none``.
"""

import base64
import hashlib
import json

import attestix_core
import pytest
from click.testing import CliRunner

from attestix.audit import checkpoint as cp
from attestix.audit import intoto
from attestix.auth.crypto import (
    generate_ed25519_keypair,
    public_key_to_did_key,
    verify_json_signature,
)
from attestix.cli import cli
from attestix.config import load_provenance, save_provenance
from attestix.services.cache import get_service
from attestix.services.provenance_service import ProvenanceService
from attestix.signing import InProcessSigner, Signer

AGENT = "attestix:agent-1"


def _attacker():
    priv, pub = generate_ed25519_keypair()
    return InProcessSigner(private_key=priv, did=public_key_to_did_key(pub))


def _log(svc, n, agent=AGENT):
    for i in range(n):
        assert "error" not in svc.log_action(agent, "inference", input_summary=f"q{i}")


def _edit(fn):
    data = load_provenance()
    fn(data)
    save_provenance(data)


def _legacy_log(svc, n, agent=AGENT):
    """Write a log the way 0.5.1 did: no checkpoint, no checkpoint_required field."""
    prev, log = svc.GENESIS_HASH, []
    for i in range(n):
        e = {"log_id": f"audit:{i}", "agent_id": agent, "action_type": "inference",
             "input_summary": "", "output_summary": "", "decision_rationale": "",
             "human_override": False, "timestamp": "2026-01-01T00:00:00+00:00",
             "logged_by": svc._server_did, "prev_hash": prev}
        e["chain_hash"] = svc._chain_hash(prev, e)
        e["signature"] = svc._signer.sign(dict(e))
        prev = e["chain_hash"]
        log.append(e)
    save_provenance({"entries": [], "audit_log": log})


def _status(svc, **kw):
    return svc.verify_audit_trail(AGENT, **kw)["checkpoint"]["status"]


# --- reference RFC 9162 in plain Python, independent of the Rust core ---------

def _h(b):
    return hashlib.sha256(b).digest()


def _ref_root(leaves):
    if not leaves:
        return _h(b"")
    if len(leaves) == 1:
        return _h(b"\x00" + leaves[0])
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return _h(b"\x01" + _ref_root(leaves[:k]) + _ref_root(leaves[k:]))


class TestCore:
    def test_root_matches_independent_reference(self):
        leaves = [bytes([i]) * 32 for i in range(17)]
        for n in range(18):
            assert attestix_core.merkle_root(leaves[:n]) == _ref_root(leaves[:n])

    def test_proofs_round_trip(self):
        leaves = [bytes([i]) * 32 for i in range(11)]
        root = attestix_core.merkle_root(leaves)
        for i in range(11):
            proof = attestix_core.inclusion_proof(leaves, i)
            assert attestix_core.verify_inclusion(leaves[i], i, 11, proof, root)
            assert not attestix_core.verify_inclusion(b"x" * 32, i, 11, proof, root)
        for m in range(1, 12):
            proof = attestix_core.consistency_proof(leaves, m)
            old = attestix_core.merkle_root(leaves[:m])
            assert attestix_core.verify_consistency(m, 11, old, root, proof)

    def test_binding_errors(self):
        with pytest.raises(ValueError):
            attestix_core.inclusion_proof([b"a"], 1)
        with pytest.raises(ValueError):
            attestix_core.consistency_proof([b"a"], 0)
        with pytest.raises(ValueError):
            attestix_core.verify_inclusion(b"a", 0, 1, [], b"short")
        with pytest.raises(ValueError):
            attestix_core.verify_consistency(1, 2, b"a" * 32, b"b" * 32, [b"short"])
        with pytest.raises(ValueError):
            attestix_core.dsse_verify("{}", b"\x00" * 32)


class TestProvenanceCheckpoints:
    def test_fresh_log_verifies(self, provenance_service):
        _log(provenance_service, 3)
        r = provenance_service.verify_audit_trail(AGENT)
        assert r["valid"], r["problems"]
        assert r["checkpoint"] == {
            "status": "verified", "tree_size": 3, "entries": 3, "uncovered_entries": 0,
            "detail": "3 of 3 entries covered",
        }

    def test_checkpoint_uses_attestix_signature_format(self, provenance_service):
        _log(provenance_service, 2)
        c = provenance_service.latest_checkpoint(AGENT)
        body = {k: v for k, v in c.items() if k != "signature"}
        pub = provenance_service._signer.public_key()
        assert verify_json_signature(pub, body, c["signature"])

    def test_truncation_detected(self, provenance_service):
        _log(provenance_service, 4)
        _edit(lambda d: d["audit_log"].pop())
        r = provenance_service.verify_audit_trail(AGENT)
        assert not r["valid"]
        assert r["checkpoint"]["status"] == "truncated"
        assert any("TRUNCATED" in p for p in r["problems"])

    def test_truncation_to_empty_detected(self, provenance_service):
        _log(provenance_service, 2)
        _edit(lambda d: d["audit_log"].clear())
        assert _status(provenance_service) == "truncated"

    def test_deletion_detected(self, provenance_service):
        _log(provenance_service, 4)
        _edit(lambda d: d["audit_log"].pop(1))
        r = provenance_service.verify_audit_trail(AGENT)
        assert not r["valid"]
        assert r["checkpoint"]["status"] == "truncated"

    def test_deletion_padded_to_same_length_detected(self, provenance_service):
        _log(provenance_service, 4)
        _edit(lambda d: d["audit_log"].__setitem__(1, d["audit_log"][3]))
        assert _status(provenance_service) == "mismatch"

    def test_reordering_detected(self, provenance_service):
        _log(provenance_service, 4)

        def swap(d):
            log = d["audit_log"]
            log[1], log[2] = log[2], log[1]
        _edit(swap)
        assert _status(provenance_service) == "mismatch"

    def test_forged_checkpoint_detected(self, provenance_service):
        _log(provenance_service, 4)

        def forge(d):
            d["audit_log"].pop()
            c = cp.find(d["checkpoints"], AGENT)
            c["tree_size"] = 3
            c["root_hash"] = attestix_core.merkle_root(cp.leaves(d["audit_log"])).hex()
        _edit(forge)
        assert _status(provenance_service) == "bad_signature"

    def test_checkpoint_signed_by_other_key_rejected(self, provenance_service):
        _log(provenance_service, 4)

        def resign(d):
            d["audit_log"].pop()
            cp.put(d["checkpoints"], AGENT, cp.sign_checkpoint(
                _attacker(), cp.log_id_for(d["audit_log"]), d["audit_log"]))
        _edit(resign)
        assert _status(provenance_service) == "bad_signature"

    def test_wrong_verification_key_rejected(self, provenance_service):
        _log(provenance_service, 2)
        other = ProvenanceService(signer=_attacker())
        r = other.verify_audit_trail(AGENT)
        assert r["checkpoint"]["status"] == "bad_signature"
        assert not r["valid"]

    def test_removed_checkpoint_is_missing_not_none(self, provenance_service):
        _log(provenance_service, 3)
        _edit(lambda d: d["checkpoints"].clear())
        r = provenance_service.verify_audit_trail(AGENT)
        assert r["checkpoint"]["status"] == "missing"
        assert not r["valid"]

    def test_external_copy_catches_rollback_of_stored_checkpoint(self, provenance_service):
        _log(provenance_service, 2)
        old = provenance_service.latest_checkpoint(AGENT)
        _log(provenance_service, 1)
        latest = json.dumps(provenance_service.latest_checkpoint(AGENT))

        def rollback(d):
            d["audit_log"].pop()
            cp.put(d["checkpoints"], AGENT, old)
        _edit(rollback)
        r = provenance_service.verify_audit_trail(AGENT, external_checkpoint=latest)
        assert r["checkpoint"]["status"] == "verified"
        assert r["external_checkpoint"]["status"] == "truncated"
        assert not r["valid"]

    def test_older_external_checkpoint_reports_uncovered(self, provenance_service):
        _log(provenance_service, 2)
        old = provenance_service.latest_checkpoint(AGENT)
        _log(provenance_service, 2)
        r = provenance_service.verify_audit_trail(AGENT, external_checkpoint=old)
        assert r["valid"]
        assert r["external_checkpoint"]["uncovered_entries"] == 2

    def test_other_agents_checkpoint_rejected(self, provenance_service):
        _log(provenance_service, 1)
        _log(provenance_service, 1, agent="attestix:agent-2")
        other = provenance_service.latest_checkpoint("attestix:agent-2")
        r = provenance_service.verify_audit_trail(AGENT, external_checkpoint=other)
        assert r["external_checkpoint"]["status"] == "wrong_log"

    def test_duplicate_keys_in_external_checkpoint_rejected(self, provenance_service):
        _log(provenance_service, 1)
        text = json.dumps(provenance_service.latest_checkpoint(AGENT))
        text = text.replace('"tree_size": 1', '"tree_size": 1, "tree_size": 0')
        r = provenance_service.verify_audit_trail(AGENT, external_checkpoint=text)
        assert r["external_checkpoint"]["status"] == "malformed"

    def test_agents_have_separate_logs(self, provenance_service):
        _log(provenance_service, 2)
        _log(provenance_service, 3, agent="attestix:agent-2")
        assert provenance_service.verify_audit_trail(AGENT)["checkpoint"]["tree_size"] == 2

    def test_legacy_log_still_verifies_with_status_none(self, provenance_service):
        svc = provenance_service
        _legacy_log(svc, 3)
        r = svc.verify_audit_trail(AGENT)
        assert r["valid"], r["problems"]
        assert r["checkpoint"]["status"] == "none"
        # The next write upgrades the log: the new checkpoint covers old entries too.
        _log(svc, 1)
        r = svc.verify_audit_trail(AGENT)
        assert r["valid"] and r["checkpoint"]["tree_size"] == 4

    def test_deleting_first_entry_detected(self, provenance_service):
        _log(provenance_service, 3)
        _edit(lambda d: d["audit_log"].pop(0))
        r = provenance_service.verify_audit_trail(AGENT)
        assert r["checkpoint"]["status"] in cp.FAILED
        assert not r["valid"]

    def test_checkpoint_carries_no_agent_id(self, provenance_service):
        _log(provenance_service, 2)
        assert AGENT not in json.dumps(provenance_service.latest_checkpoint(AGENT))

    def test_log_action_keeps_its_own_log_id_for_the_audit_event(self, provenance_service):
        entry = provenance_service.log_action(AGENT, "inference")
        assert entry["log_id"].startswith("audit:")

    def test_non_hex_chain_hash_is_a_mismatch(self, provenance_service):
        _log(provenance_service, 2)
        _edit(lambda d: d["audit_log"][0].update(chain_hash="zz"))
        assert _status(provenance_service) == "mismatch"


def _run(args):
    try:
        runner = CliRunner(mix_stderr=False)  # Click <8.3
    except TypeError:
        runner = CliRunner()
    return runner.invoke(cli, args, catch_exceptions=False)


class TestAuditCli:
    def test_reports_verified_checkpoint(self):
        _log(get_service(ProvenanceService), 2)
        r = _run(["audit", AGENT])
        assert r.exit_code == 0
        assert "Checkpoint: VERIFIED (2 of 2 entries signed)" in r.output

    def test_reports_truncation_and_fails(self):
        _log(get_service(ProvenanceService), 3)
        _edit(lambda d: d["audit_log"].pop())
        r = _run(["audit", AGENT])
        assert r.exit_code == 1
        assert "Checkpoint TRUNCATED" in r.output

    def test_reports_truncation_to_empty(self):
        _log(get_service(ProvenanceService), 1)
        _edit(lambda d: d["audit_log"].clear())
        assert _run(["audit", AGENT]).exit_code == 1

    def test_empty_unknown_agent_still_warns(self):
        r = _run(["audit", "attestix:nobody"])
        assert r.exit_code == 0

    def test_legacy_log_warns_none(self):
        _legacy_log(get_service(ProvenanceService), 2)
        r = _run(["audit", AGENT])
        assert r.exit_code == 0
        assert "Chain integrity: VERIFIED" in r.output
        assert "Checkpoint: NONE" in r.output

    def test_stripping_required_field_breaks_the_entry(self):
        _log(get_service(ProvenanceService), 1)
        _edit(lambda d: (d.pop("checkpoints"), d["audit_log"][0].pop(cp.REQUIRED_FIELD)))
        r = _run(["audit", AGENT])
        assert r.exit_code == 1
        assert "Hash mismatch" in r.output

    def test_export_then_verify_external(self, tmp_path):
        _log(get_service(ProvenanceService), 2)
        out = tmp_path / "cp.json"
        assert _run(["audit", AGENT, "--export-checkpoint", str(out)]).exit_code == 0
        _edit(lambda d: (d["audit_log"].pop(), d["checkpoints"].clear()))
        r = _run(["audit", AGENT, "--checkpoint", str(out)])
        assert r.exit_code == 1
        assert "External checkpoint TRUNCATED" in r.output

    def test_export_without_checkpoint_errors(self, tmp_path):
        _legacy_log(get_service(ProvenanceService), 1)
        r = _run(["audit", AGENT, "--export-checkpoint", str(tmp_path / "x")])
        assert r.exit_code == 1
        assert not (tmp_path / "x").exists()

    def test_missing_external_file_is_a_usage_error(self, tmp_path):
        assert _run(["audit", AGENT, "--checkpoint", str(tmp_path / "x")]).exit_code == 2


class TestInToto:
    def _attest(self, tmp_path, *extra):
        _log(get_service(ProvenanceService), 2)
        bundle = tmp_path / "bundle.tar.gz"
        bundle.write_bytes(b"evidence")
        env = tmp_path / "bundle.intoto.json"
        r = _run(["attest", str(bundle), "-o", str(env), "--agent-id", AGENT, *extra])
        assert r.exit_code == 0, r.output
        return bundle, env

    def test_envelope_verifies_and_carries_checkpoint(self, tmp_path):
        bundle, env = self._attest(tmp_path, "--public-key-out", str(tmp_path / "k.pem"))
        did = get_service(ProvenanceService)._server_did
        stmt = intoto.verify_envelope(env.read_text(), did)
        assert stmt["predicateType"] == intoto.EVIDENCE_PREDICATE
        assert stmt["subject"][0]["digest"]["sha256"] == hashlib.sha256(b"evidence").hexdigest()
        assert stmt["predicate"]["checkpoints"][0]["tree_size"] == 2
        assert intoto.changed_subjects(stmt, [bundle]) == []
        assert (tmp_path / "k.pem").read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_changed_subject_detected(self, tmp_path):
        bundle, env = self._attest(tmp_path)
        stmt = intoto.verify_envelope(env.read_text(), get_service(ProvenanceService)._server_did)
        bundle.write_bytes(b"evidence, edited")
        assert intoto.changed_subjects(stmt, [bundle]) == ["bundle.tar.gz"]
        assert intoto.changed_subjects(stmt, []) == ["bundle.tar.gz"]

    def test_wrong_key_rejected(self, tmp_path):
        _, env = self._attest(tmp_path)
        with pytest.raises(ValueError):
            intoto.verify_envelope(env.read_text(), _attacker().did)

    def test_tampered_payload_rejected(self, tmp_path):
        _, env = self._attest(tmp_path)
        e = json.loads(env.read_text())
        stmt = json.loads(base64.b64decode(e["payload"]))
        stmt["subject"][0]["digest"]["sha256"] = "0" * 64
        e["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        with pytest.raises(ValueError):
            intoto.verify_envelope(json.dumps(e), get_service(ProvenanceService)._server_did)

    def test_wrong_payload_type_or_statement_type_rejected(self):
        signer = _attacker()
        for ptype, body in (("text/plain", {"_type": intoto.STATEMENT_TYPE}),
                            (intoto.PAYLOAD_TYPE, {"_type": "other"})):
            payload = json.dumps(body).encode()
            sig = signer.sign_bytes(attestix_core.dsse_pae(ptype, payload))
            env = {"payloadType": ptype, "payload": base64.b64encode(payload).decode(),
                   "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode()}]}
            with pytest.raises(ValueError):
                intoto.verify_envelope(json.dumps(env), signer.did)

    def test_unknown_agent_checkpoint_errors(self, tmp_path):
        f = tmp_path / "f"
        f.write_bytes(b"x")
        r = _run(["attest", str(f), "-o", str(tmp_path / "o"), "--agent-id", "attestix:nobody"])
        assert r.exit_code == 1

    def test_signer_without_raw_signing_cannot_attest(self):
        class JsonOnly(Signer):
            did = "did:key:z"

            def sign(self, payload):
                return ""

            def public_key(self):
                return None
        with pytest.raises(NotImplementedError):
            intoto.sign_envelope(JsonOnly(), {"_type": intoto.STATEMENT_TYPE})

    def test_securesystemslib_accepts_envelope(self, tmp_path):
        dsse = pytest.importorskip("securesystemslib.dsse")
        from securesystemslib.signer import SSlibKey
        _, env = self._attest(tmp_path)
        signer = get_service(ProvenanceService)._signer
        key = SSlibKey.from_crypto(signer.public_key(), keyid=signer.did)
        e = dsse.Envelope.from_dict(json.loads(env.read_text()))
        assert key.keyid in e.verify([key], 1)
