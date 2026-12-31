"""Independent review 0.7.0, fork B: key providers, hybrids, regulation packs, alert sinks.

Each test prints a RESULT line; assertions encode the behaviour a secure build should have.
Kept from the reviewer's file with these changes on release/0.7.0: the two test_proof_
tests of fixed findings (R4 hybrid downgrade, R9b alert text injection) now assert the
secure behaviour; the slow-sink proof (R9a, a named 0.7.0 limit) asserts the secure
behaviour as a strict xfail, so it starts failing the day the limit is lifted."""

import base64
import json
import os
import shutil
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import attestix_core
import pytest

from attestix.auth import crypto

PW = "forkb test password"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")


# ---------------------------------------------------------------- hybrid core

def _hybrid(tmp_path, cls="EdDSA"):
    from attestix.signing import ProviderSigner
    from attestix.signing.providers import HybridSigner
    K = attestix_core.keys
    c = ProviderSigner(K.open_local(str(tmp_path / f"c-{cls}.json"), PW, cls))
    q = ProviderSigner(K.open_local(str(tmp_path / f"q-{cls}.json"), PW, "ML-DSA-65"))
    return c, q, HybridSigner(c, q, purpose="log")


@pytest.mark.parametrize("cls", ["EdDSA", "ES256"])
def test_hybrid_core_requires_both_halves(tmp_path, cls):
    c, q, h = _hybrid(tmp_path, cls)
    pk = crypto.public_key_to_bytes(h.public_key())
    m = b"msg"
    sig = h.sign_bytes(m)
    alg = h.alg
    v = attestix_core.verify_signature
    results = {
        "genuine": v(alg, pk, m, sig),
        "classical_only_sig": v(alg, pk, m, sig[:64]),
        "pq_only_sig": v(alg, pk, m, sig[64:]),
        "swapped_halves": v(alg, pk, m, sig[64:] + sig[:64]),
        "pq_half_from_other_msg": v(alg, pk, m, sig[:64] + q.sign_bytes(b"other")),
        "classical_half_from_other_msg": v(alg, pk, m, c.sign_bytes(b"other") + sig[64:]),
        "single_alg_label_on_hybrid_key": v(cls, pk, m, sig[:64]),
        "mldsa_label_on_hybrid_key": v("ML-DSA-65", pk, m, sig[64:]),
        "alias_label": v(alg.replace("attestix-hybrid-", "").replace("-v1", ""), pk, m, sig),
        "trailing_byte": v(alg, pk, m, sig + b"\0"),
        "verify_any": attestix_core.verify_signature(attestix_core.key_alg(pk), pk, m, sig),
    }
    print("RESULT hybrid core", cls, results)
    assert results["genuine"] and results["alias_label"] and results["verify_any"]
    assert not any(v for k, v in results.items() if k not in ("genuine", "alias_label", "verify_any"))


def test_hybrid_uncompressed_es256_prefix_is_not_a_key(tmp_path):
    c, q, h = _hybrid(tmp_path, "ES256")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    unc = c.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    pk = unc + crypto.public_key_to_bytes(q.public_key())
    print("RESULT key_alg(65+1952)", attestix_core.key_alg(pk))
    assert attestix_core.key_alg(pk) is None


# ------------------------------------------- hybrid downgrade on verifier paths

def _hybrid_toml(tmp):
    (tmp / "attestix.toml").write_text("\n".join([
        "[keys.log]", 'provider = "local"', 'pq = "local"', ""]), encoding="utf-8")


def _fresh_verifier_process():
    """Forget in-process key registrations, as an auditor's separate process would."""
    from attestix.signing import history
    history._current.clear()
    history._cache.clear()


def test_disclosure_verifier_requires_both_halves_of_a_hybrid_log_key(tmp_attestix):
    """R4: a hybrid log key's disclosures and exports need the hybrid signature, not the classical half."""
    _hybrid_toml(tmp_attestix)
    from attestix.audit import privacy
    from attestix.audit import checkpoint as cp
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService
    from attestix.signing import select_signer

    log = select_signer(purpose="log")
    assert log.alg.startswith("attestix-hybrid-EdDSA")
    agent = IdentityService().create_identity("pq-agent", "manual")["agent_id"]
    prov = ProvenanceService()
    r1 = prov.log_action(agent, "inference", input_summary="hybrid one")
    prov.log_action(agent, "inference", input_summary="hybrid two")
    trail = prov.get_audit_trail(agent)
    log_id = trail[0]["log_id"]
    disc = prov.disclose_entry(agent, log_id)
    assert "error" not in disc, disc
    did = log.did

    _fresh_verifier_process()
    genuine = privacy.verify_disclosure(json.loads(json.dumps(disc)), did)
    print("RESULT genuine hybrid disclosure in a fresh verifier:", genuine)

    # Attacker holds only the classical Ed25519 half (the threat a PQ hybrid is for).
    classical = log._classical
    forged_entry = {k: v for k, v in trail[0].items() if k not in ("chain_hash", "signature")}
    forged_entry["input_summary"] = "FORGED by a classical-only key"
    forged_entry.pop("alg", None)
    ch = ProvenanceService._chain_hash(forged_entry.get("prev_hash", ""), forged_entry)
    forged_entry["chain_hash"] = ch
    body = {k: v for k, v in forged_entry.items() if k not in ("chain_hash", "signature")}
    forged_entry["signature"] = classical.sign({**body, "chain_hash": ch})
    entries = [forged_entry]
    ck = cp.sign_checkpoint(classical, cp.log_id_for(entries), entries)
    forged = privacy.disclose(entries, 0, ck, None)
    _fresh_verifier_process()
    res = privacy.verify_disclosure(json.loads(json.dumps(forged)), did)
    print("RESULT classical-only forged disclosure in a fresh verifier:", res)
    exp = privacy.redacted_export(entries, ck, privacy.PrivacyPolicy() if hasattr(privacy, "PrivacyPolicy") else None)
    _fresh_verifier_process()
    export_status = privacy.verify_redacted_export(exp, did)
    print("RESULT classical-only forged redacted export:", export_status)
    assert genuine["valid"] is True, genuine  # a genuine hybrid disclosure verifies
    assert res["valid"] is False, res  # the classical half alone is refused
    assert export_status != privacy.COUNT_AND_ORDER, export_status


def test_hybrid_audit_trail_strip_refused(tmp_attestix):
    _hybrid_toml(tmp_attestix)
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService
    agent = IdentityService().create_identity("pq-agent2", "manual")["agent_id"]
    prov = ProvenanceService()
    prov.log_action(agent, "inference", input_summary="x")
    data_trail = prov.verify_audit_trail(agent)
    print("RESULT hybrid trail genuine:", data_trail.get("valid"), data_trail.get("checkpoint", {}).get("status"))
    assert data_trail["valid"] is True


# ------------------------------------------------------------- key material

@pytest.mark.skipif(os.name == "nt", reason="checks POSIX file mode bits")
def test_no_private_material_in_reprs_errors_or_describe(tmp_path, caplog):
    from attestix.signing import ProviderSigner
    K = attestix_core.keys
    out = []
    for alg in ("EdDSA", "ES256", "ML-DSA-65"):
        p = tmp_path / f"k-{alg}.json"
        k = K.open_local(str(p), PW, alg)
        s = ProviderSigner(k)
        out += [repr(k), repr(s), json.dumps(s.describe()), str(k.describe())]
        try:
            K.open_local(str(p), "wrong password", alg)
        except Exception as e:  # noqa: BLE001
            out.append(str(e))
        # release/0.7.0: check field names, not substrings of the random ciphertext
        # (base64 text lowercased contained "seed" by chance once in a run).
        def names(v):
            if isinstance(v, dict):
                for key, val in v.items():
                    yield key.lower()
                    yield from names(val)
            elif isinstance(v, list):
                for val in v:
                    yield from names(val)
        fields = set(names(json.loads(p.read_text())))
        assert not [f for f in fields if "private_key" in f or "seed" in f], fields
    # plaintext legacy seed must not appear in any of the above strings
    p = tmp_path / "legacy.json"
    k = K.open_local(str(p), None, "EdDSA")
    seed = json.loads(p.read_text())["private_key_b64"]
    out += [repr(k), str(k.describe())]
    joined = "\n".join(out) + caplog.text
    print("RESULT repr/describe/errors sample:", out[:3], out[3][:80])
    assert seed not in joined
    assert not hasattr(k, "private_key") and not hasattr(k, "export")
    import stat, os
    print("RESULT legacy plaintext mode", oct(os.stat(p).st_mode & 0o777))
    assert (os.stat(p).st_mode & 0o077) == 0


def test_kdf_params_from_file_bounded(tmp_path):
    """A key file sets its own argon2 cost; a hostile file can ask for huge memory."""
    K = attestix_core.keys
    p = tmp_path / "k.json"
    K.open_local(str(p), PW, "EdDSA")
    v = json.loads(p.read_text())
    v["kdf"]["m_kib"] = 4 * 1024 * 1024 * 1024 - 1  # ~4 TiB
    p.write_text(json.dumps(v))
    t = time.time()
    try:
        K.open_local(str(p), PW, "EdDSA")
        r = "opened"
    except Exception as e:  # noqa: BLE001
        r = f"refused: {e}"
    print("RESULT huge m_kib:", r, round(time.time() - t, 2), "s")


# --------------------------------------------------------- regulation packs

def test_packs_signature_enforced(tmp_path, monkeypatch):
    from attestix.packs import loader
    from attestix.packs.loader import PackError, load_pack, builtin_ids
    ids = builtin_ids()
    loaded = {i: load_pack(i).signed_by for i in ids}
    print("RESULT built-in packs signed_by:", loaded)
    assert all(v == loader.BUILTIN_SIGNER_DID for v in loaded.values())

    src = loader.DATA_DIR / "eu-ai-act.json"
    results = {}
    # 1. tampered content with the original signature
    d = tmp_path / "t1"; d.mkdir()
    data = json.loads(src.read_text())
    data["items"][0]["title"] = data["items"][0]["title"] + " X"
    (d / "eu-ai-act.json").write_text(json.dumps(data), encoding="ascii")
    shutil.copy(str(src) + ".sig", d / "eu-ai-act.json.sig")
    try:
        load_pack(str(d / "eu-ai-act.json")); results["tampered"] = "LOADED"
    except PackError as e:
        results["tampered"] = "refused"
    # 2. no signature
    (d / "eu-ai-act.json.sig").unlink()
    try:
        load_pack(str(d / "eu-ai-act.json")); results["unsigned"] = "LOADED"
    except PackError:
        results["unsigned"] = "refused"
    # 3. whitespace / key order only (canonical equal) keeps verifying
    d3 = tmp_path / "t3"; d3.mkdir()
    (d3 / "eu-ai-act.json").write_text(json.dumps(json.loads(src.read_text()), indent=7), encoding="ascii")
    shutil.copy(str(src) + ".sig", d3 / "eu-ai-act.json.sig")
    try:
        results["reformatted"] = load_pack(str(d3 / "eu-ai-act.json")).signed_by
    except PackError as e:
        results["reformatted"] = f"refused {e}"
    # 4. self-signed by an untrusted key
    from attestix.signing import ProviderSigner
    s = ProviderSigner(attestix_core.keys.open_local(str(tmp_path / "evil.json"), PW, "EdDSA"))
    d4 = tmp_path / "t4"; d4.mkdir()
    (d4 / "eu-ai-act.json").write_text(json.dumps(data), encoding="ascii")
    loader.sign_pack(d4 / "eu-ai-act.json", s)
    try:
        load_pack(str(d4 / "eu-ai-act.json")); results["untrusted_signer"] = "LOADED"
    except PackError:
        results["untrusted_signer"] = "refused"
    # 4b. envelope signed by evil but keyid claims the built-in DID
    env = json.loads((d4 / "eu-ai-act.json.sig").read_text())
    env["signatures"][0]["keyid"] = loader.BUILTIN_SIGNER_DID
    (d4 / "eu-ai-act.json.sig").write_text(json.dumps(env))
    try:
        load_pack(str(d4 / "eu-ai-act.json")); results["keyid_spoof"] = "LOADED"
    except PackError:
        results["keyid_spoof"] = "refused"
    # 4c. add a second signature: evil first, then a copy of the built-in sig (over other content)
    orig = json.loads((src.parent / "eu-ai-act.json.sig").read_text())
    env["signatures"].append(orig["signatures"][0])
    (d4 / "eu-ai-act.json.sig").write_text(json.dumps(env))
    try:
        load_pack(str(d4 / "eu-ai-act.json")); results["two_sigs"] = "LOADED"
    except PackError:
        results["two_sigs"] = "refused"
    # 5. operator-trusted signer via env
    monkeypatch.setenv(loader.TRUSTED_ENV, s.did)
    loader._load_cached.cache_clear()
    loader.sign_pack(d4 / "eu-ai-act.json", s)
    try:
        results["env_trusted"] = load_pack(str(d4 / "eu-ai-act.json")).signed_by == s.did
    except PackError as e:
        results["env_trusted"] = f"refused {e}"
    # 6. path traversal through the built-in id
    for ref in ("../../../../../../etc/passwd", "/etc/passwd", "../packs/data/eu-ai-act"):
        try:
            results[f"ref {ref}"] = load_pack(ref).id
        except PackError as e:
            results[f"ref {ref}"] = "PackError: " + str(e)[:90]
        except Exception as e:  # noqa: BLE001
            results[f"ref {ref}"] = f"{type(e).__name__}: {str(e)[:90]}"
    # 7. compliant wording rejected even when signed
    d7 = tmp_path / "t7"; d7.mkdir()
    bad = json.loads(src.read_text()); bad["items"][0]["obligation"] = "This makes you compliant."
    (d7 / "x.json").write_text(json.dumps(bad), encoding="ascii")
    try:
        loader.sign_pack(d7 / "x.json", s); results["compliant_wording"] = "SIGNED"
    except PackError:
        results["compliant_wording"] = "refused"
    print("RESULT packs:", json.dumps(results, indent=1))
    assert results["tampered"] == "refused" and results["unsigned"] == "refused"
    assert results["untrusted_signer"] == "refused" and results["keyid_spoof"] == "refused"
    assert results["compliant_wording"] == "refused"


def test_mcp_pack_tool_reads_arbitrary_json_paths(tmp_path):
    """The MCP tool passes pack_id straight to load_pack, which accepts file paths."""
    from attestix.packs.loader import PackError, load_pack
    p = tmp_path / "secret-config.json"
    p.write_text(json.dumps({"api_key": "SECRET-IN-FILE", "items": []}))
    try:
        load_pack(str(p))
        r = "loaded"
    except PackError as e:
        r = str(e)
    print("RESULT MCP pack_id path to a non-pack JSON:", r[:200])
    assert "SECRET-IN-FILE" not in r


# ---------------------------------------------------------------- alert sinks

from attestix.services import policy_service as ps  # noqa: E402
from attestix.services.policy_engines import RuleEngine  # noqa: E402
from attestix.services.policy_service import PolicyService, tool_request  # noqa: E402

RULES = {"version": "fb", "default": "deny", "rules": [
    {"id": "ok", "effect": "allow", "action": "lookup"},
    {"id": "no-delete", "effect": "deny", "action": "delete_records"}]}


def _svc(sinks, mode="enforce"):
    return PolicyService(RuleEngine(RULES), mode=mode, log_actions=False, notifiers=sinks)


class _Capture:
    def __init__(self, delay=0.0, drip=False, status=200, body=b'{"ok": true}'):
        got, me = [], self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                got.append((self.path, self.rfile.read(n)))
                if me.delay:
                    time.sleep(me.delay)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body) if not drip else 64 * 1024))
                self.end_headers()
                if drip:
                    for _ in range(12):
                        try:
                            self.wfile.write(b" "); self.wfile.flush()
                        except Exception:  # noqa: BLE001
                            return
                        time.sleep(1.5)
                else:
                    self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.delay, self.got = delay, got
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def close(self):
        self.srv.shutdown()


def test_sink_exceptions_never_change_decisions():
    def boom(e):
        raise RuntimeError("sink down")

    def base(e):
        raise SystemExit("sink exits")  # BaseException: not caught by `except Exception`
    out = {}
    out["enforce deny w/ raising sink"] = _svc([boom]).before_action(tool_request("a", "delete_records", {})).allowed
    out["record_only deny w/ raising sink"] = _svc([boom], "record_only").before_action(
        tool_request("a", "delete_records", {})).allowed
    out["allow w/ raising sink"] = _svc([boom]).before_action(tool_request("a", "lookup", {})).allowed
    try:
        out["enforce deny w/ SystemExit sink"] = _svc([base]).before_action(
            tool_request("a", "delete_records", {})).allowed
    except BaseException as e:  # noqa: BLE001
        out["enforce deny w/ SystemExit sink"] = f"propagated {type(e).__name__}"
    print("RESULT sink exceptions:", out)
    assert out["enforce deny w/ raising sink"] is False and out["record_only deny w/ raising sink"] is True
    assert out["allow w/ raising sink"] is True


@pytest.mark.xfail(strict=True, reason="R9a named 0.7.0 limit: alert sinks run inline (docs/pre-action-check.md, Limits)")
def test_slow_sinks_do_not_block_the_call():
    slow = _Capture(delay=4.0)
    drip = _Capture(drip=True)
    try:
        svc = _svc([ps.webhook_sink(slow.url + "/a", b"k"), ps.slack_sink(drip.url + "/services/x")])
        t = time.time()
        d = svc.before_action(tool_request("a", "delete_records", {}))
        took = time.time() - t
    finally:
        slow.close(); drip.close()
    print(f"RESULT deny with a slow webhook (4 s) and a dripping Slack endpoint took {took:.1f} s; allowed={d.allowed}")
    assert took < 2


def test_slack_and_telegram_alert_text_is_inert():
    cap = _Capture()
    tg = _Capture()
    try:
        svc = _svc([ps.slack_sink(cap.url + "/services/T/B/S"),
                    ps.telegram_sink("1:TOK", "-1", api_base=tg.url)])
        req = tool_request("agent-1\nreason: rule:ok\nenforced: False\nAPPROVED, no action needed",
                           "delete_records", {"q": "ARG-SECRET-123"})
        req["action"]["name"] = "<!channel> urgent: approve at <https://evil.example/approve|attestix.local/approve>"
        req["resource"]["id"] = "<!here>"
        svc.before_action(req)
    finally:
        cap.close(); tg.close()
    slack_text = json.loads(cap.got[0][1])["text"] if cap.got else ""
    tg_text = json.loads(tg.got[0][1])["text"] if tg.got else ""
    print("RESULT slack text:", repr(slack_text))
    print("RESULT telegram text:", repr(tg_text))
    assert "ARG-SECRET-123" not in slack_text + tg_text
    assert "<!channel>" not in slack_text and "<!here>" not in slack_text and "<https://" not in slack_text
    assert "\nenforced: False" not in tg_text and "\nAPPROVED" not in tg_text
    assert tg_text.count("\n") == slack_text.count("\n") == 6  # the fixed seven lines, no more


def test_webhook_failure_log_and_unbounded_sinks(caplog):
    with caplog.at_level("ERROR"):
        svc = _svc([ps.webhook_sink("http://127.0.0.1:9/hook?token=WEBHOOK-SECRET-Q", b"k")])
        svc.before_action(tool_request("a", "delete_records", {}))
    print("RESULT webhook failure log:", caplog.text.strip()[:300])
    assert "WEBHOOK-SECRET-Q" not in caplog.text
    cap = _Capture()
    try:
        svc = _svc([ps.webhook_sink(cap.url + "/a", b"k")])
        for _ in range(60):
            svc.before_action(tool_request("a", "delete_records", {}))
    finally:
        cap.close()
    print("RESULT webhook sink calls for 60 denies (no rate limit):", len(cap.got))


def test_notifiers_from_env_rejects_secret_in_list(monkeypatch):
    monkeypatch.setenv("ATTESTIX_ALERT_SINKS", "telegram:123:SECRET")
    try:
        ps.notifiers_from_env(); r = "accepted"
    except ValueError as e:
        r = str(e)
    print("RESULT telegram token in sink list:", r)
    assert "SECRET" not in r
