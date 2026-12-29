"""Portable anchoring from Python: provider registry, anchor_tick wiring, the
CLI record-before-publish fix, audit output and exit codes, plugins, and
verification from a clean process. Local infrastructure only (no real funds);
the RFC 3161 and EVM test runs only when attestix-anchor/tests/infra is up."""

import json
import os
import subprocess
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

import pytest

from attestix_core import anchor as attestix_anchor  # noqa: E402

from click.testing import CliRunner  # noqa: E402

from attestix import config  # noqa: E402
from attestix.audit import anchoring  # noqa: E402
from attestix.cli import cli  # noqa: E402
from attestix.config import load_provenance  # noqa: E402
from attestix.services.cache import get_service  # noqa: E402
from attestix.services.provenance_service import ProvenanceService  # noqa: E402

AGENT = "attestix:agent-anchor"


def _run(args):
    try:
        runner = CliRunner(mix_stderr=False)  # Click <8.3
    except TypeError:
        runner = CliRunner()
    return runner.invoke(cli, args, catch_exceptions=False)


def _log(n=3):
    svc = get_service(ProvenanceService)
    for i in range(n):
        assert "error" not in svc.log_action(AGENT, "external_call", input_summary=f"call {i}", output_summary="ok")
    return svc


@pytest.fixture
def witness(tmp_path):
    """The real C2SP witness service, in process, knowing this deployment's log key."""
    svc = get_service(ProvenanceService)
    key = tmp_path / "witness.key"
    key.write_text(os.urandom(32).hex())
    addr, vkey = attestix_anchor.witness_serve("127.0.0.1:0", str(key), "witness.test", [anchoring.log_vkey(svc._signer)],
                                               str(tmp_path / "witness.state"), str(tmp_path / "witness.log"))
    return f"http://{addr}/v1", vkey


def _config(tmp_path, providers, extra=""):
    names = ", ".join(f'"{n}"' for n in providers)
    body = f'[anchoring]\ninterval = "1h"\nproviders = [{names}]\n'
    for name, table in providers.items():
        body += f"\n[provider.{name}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in table.items())
    path = tmp_path / "anchoring.toml"
    path.write_text(body + extra)
    return path


def _trust(tmp_path, text):
    path = tmp_path / "anchor-trust.toml"
    path.write_text(text)
    return path


class TestTickWiring:
    def test_no_config_means_provider_none(self, tmp_path):
        _log(1)
        out = tmp_path / "a.json"
        r = _run(["anchor", "-o", str(out)])
        assert r.exit_code == 0, r.output
        assert "provider none" in r.output
        assert "receipts" not in load_provenance()["anchor_ticks"][-1]

    def test_record_is_written_before_a_failing_publish(self, tmp_path, witness):
        _log(2)
        url, wdid = witness
        _config(tmp_path, {
            "down": {"type": "witness", "url": "http://127.0.0.1:9/v1", "allow_private": True, "timeout_secs": 1},
            "office": {"type": "witness", "url": url, "allow_private": True},
        })
        out = tmp_path / "a.json"
        r = _run(["anchor", "-o", str(out)])
        assert r.exit_code == 1, "a failed provider is reported"
        record = json.loads(out.read_text())
        assert record["type"] == "attestix.anchor-checkpoint/v1"
        tick = load_provenance()["anchor_ticks"][-1]
        assert [x["instance"] for x in tick["receipts"]] == ["office"], "one failure never blocks another"
        assert tick["receipts"][0]["root"] == record["leaf"] == tick["anchor"]["root"]

    def test_service_publish_callable_stores_receipts(self, tmp_path, witness):
        url, _ = witness
        cfg = anchoring.load_config(_config(tmp_path, {"office": {"type": "witness", "url": url, "allow_private": True}}))
        svc = _log(1)
        record = svc.anchor_tick(publish=lambda rec: anchoring.publish(
            anchoring.deployment_checkpoint(load_provenance(), svc._signer), cfg))
        assert load_provenance()["anchor_ticks"][-1]["receipts"][0]["root"] == record["root"]

    def test_bad_config_is_an_error_not_a_fallback(self, tmp_path):
        path = tmp_path / "bad.toml"
        path.write_text('[anchoring]\nproviders = ["x"]\n')
        assert _run(["anchor", "-o", str(tmp_path / "a.json"), "--config", str(path)]).exit_code == 1
        path.write_text('[anchoring]\nproviders = []\n[surprise]\n')
        with pytest.raises(ValueError):
            anchoring.load_config(path)
        cfg = anchoring.load_config(_config(tmp_path, {"p": {"type": "witness", "url": "https://w/v1", "typo": 1}}))
        res = anchoring.publish({"checkpoint": "x", "index": 0, "leaves": []}, cfg)
        assert res[0]["ok"] is False


class TestAudit:
    def _anchored(self, tmp_path, witness):
        _log(3)
        url, wdid = witness
        _config(tmp_path, {"office": {"type": "witness", "url": url, "allow_private": True}},
                '\n[verify]\npolicy = "any"\ntrust_file = "anchor-trust.toml"\n')
        assert _run(["anchor", "-o", str(tmp_path / "a.json")]).exit_code == 0
        return wdid

    def test_verified_with_trust_file(self, tmp_path, witness):
        wdid = self._anchored(tmp_path, witness)
        _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')
        r = _run(["audit", AGENT, "--require-anchor"])
        assert r.exit_code == 0, r.output
        assert "Anchoring: VERIFIED (policy any)" in r.output
        assert "Covers 3 of 3 entries" in r.output
        assert "office" in r.output and "VERIFIED" in r.output
        r = _run(["audit", AGENT, "--json", "--offline"])
        report = json.loads(r.output)
        assert report["anchoring"]["state"] == "VERIFIED" and report["integrity"]["valid"]

    def test_new_entries_show_as_not_anchored(self, tmp_path, witness):
        wdid = self._anchored(tmp_path, witness)
        _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')
        _log(2)
        r = _run(["audit", AGENT])
        assert "Covers 3 of 5 entries" in r.output and "2 entries not yet anchored" in r.output

    def test_untrusted_witness_fails_require_anchor_with_exit_3(self, tmp_path, witness):
        self._anchored(tmp_path, witness)
        _trust(tmp_path, "")
        r = _run(["audit", AGENT, "--require-anchor"])
        assert r.exit_code == 3, r.output
        assert "UNVERIFIED" in r.output
        assert _run(["audit", AGENT]).exit_code == 0, "missing anchoring alone does not fail"

    def test_invalid_receipt_shown_and_strict_fails(self, tmp_path, witness):
        wdid = self._anchored(tmp_path, witness)
        _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')
        data = load_provenance()
        tick = data["anchor_ticks"][-1]
        forged = json.loads(json.dumps(tick["receipts"][0]))
        forged["instance"] = "forged"
        line = forged["proof"]["cosignatures"][0]
        forged["proof"]["cosignatures"][0] = line[:-8] + ("A" if line[-8] != "A" else "B") + line[-7:]
        tick["receipts"].append(forged)
        config.save_provenance(data)
        r = _run(["audit", AGENT])
        assert r.exit_code == 0 and "VERIFIED" in r.output and "INVALID" in r.output
        r = _run(["audit", AGENT, "--strict"])
        assert r.exit_code == 1 and "Anchoring: INVALID" in r.output

    def test_output_is_the_c2sp_checkpoint_only(self, tmp_path, witness):
        self._anchored(tmp_path, witness)
        out = json.loads((tmp_path / "a.json").read_text())
        assert set(out) == {"type", "checkpoint", "leaf", "index", "inclusion"}
        body = out["checkpoint"].split("\n\n")[0].split("\n")
        assert body[0].startswith("attestix/did:key:") and body[1] == "1" and len(body) == 3
        assert AGENT not in json.dumps(out) and "log_id" not in json.dumps(out)

    def test_rewritten_tick_history_is_invalid(self, tmp_path, witness):
        wdid = self._anchored(tmp_path, witness)
        _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')
        assert _run(["anchor", "-o", str(tmp_path / "b.json")]).exit_code == 0
        data = load_provenance()
        data["anchor_ticks"][0]["anchor"]["root"] = "00" * 32
        config.save_provenance(data)
        r = _run(["audit", AGENT, "--strict"])
        assert r.exit_code == 1 and "not a prefix of the local deployment log" in r.output, r.output

    def test_unreadable_receipt_checkpoint_fails_closed(self, tmp_path, witness):
        # 0.6.0 review B8: one junk receipt used to switch the fork check off for
        # the whole tick, so a rewritten history next to it read as VERIFIED.
        wdid = self._anchored(tmp_path, witness)
        _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')
        data = load_provenance()
        tick = data["anchor_ticks"][-1]
        junk = {**json.loads(json.dumps(tick["receipts"][0])), "instance": "junk", "checkpoint": "not a checkpoint"}
        tick["receipts"].append(junk)
        config.save_provenance(data)
        r = _run(["audit", AGENT])
        assert "Anchoring: INVALID" in r.output and "not a prefix of the local deployment log" in r.output, r.output

    def test_stale_and_not_configured_states(self, tmp_path, witness):
        wdid = self._anchored(tmp_path, witness)
        svc = get_service(ProvenanceService)
        trust = {"witness": [{"vkey": wdid}]}
        later = datetime.now(timezone.utc) + timedelta(hours=3)
        rep = anchoring.audit_report(load_provenance(), AGENT, svc._server_did, trust, now=later, configured=True,
                                     log_key=anchoring.log_vkey(svc._signer))
        assert rep["state"] == "STALE"
        rep = anchoring.audit_report(load_provenance(), "attestix:other", svc._server_did, trust)
        assert rep["state"] == "NOT CONFIGURED"
        lines = anchoring.format_report(rep)
        assert lines[0].startswith("Anchoring: NOT CONFIGURED")

    def test_status_reports_journal(self, tmp_path, witness):
        self._anchored(tmp_path, witness)
        r = _run(["anchor", "--status"])
        assert json.loads(r.output)["office"]["type"] == "witness"


class TestVerification:
    def test_clean_process_verifies_with_receipt_and_trust_only(self, tmp_path, witness):
        url, wdid = witness
        cfg = anchoring.load_config(_config(tmp_path, {"office": {"type": "witness", "url": url, "allow_private": True}}))
        svc = _log(1)
        record = svc.anchor_tick()
        receipt = anchoring.publish(anchoring.deployment_checkpoint(load_provenance(), svc._signer), cfg)[0]["receipt"]
        (tmp_path / "r.json").write_text(json.dumps(receipt))
        (tmp_path / "t.json").write_text(json.dumps({"log": [{"vkey": anchoring.log_vkey(svc._signer)}], "witness": [{"vkey": wdid}]}))
        code = ("import json,sys; from attestix_core import anchor as a; r=open(sys.argv[1]).read(); "
                "print(json.loads(a.verify(r, sys.argv[2], open(sys.argv[3]).read(), True))['status'])")
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path / "empty")}
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        out = subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path / "r.json"), record["root"], str(tmp_path / "t.json")],
                             env=env, capture_output=True, text=True, check=True, cwd=str(tmp_path))
        assert out.stdout.strip() == "verified"

    def test_policy_and_legacy_reader(self):
        vs = [{"provider": "witness", "instance": "a", "status": "verified", "detail": ""},
              {"provider": "rfc3161", "instance": "b", "status": "invalid", "detail": "x"}]
        assert anchoring.evaluate(vs)["satisfied"]
        assert not anchoring.evaluate(vs, {"strict": True})["satisfied"]
        assert not anchoring.evaluate(vs, {"require": ["rfc3161"]})["satisfied"]
        assert anchoring.verify_legacy_anchor({"artifact_hash": "zz"}, {})["status"] == "invalid"
        assert attestix_anchor.legacy_schema_uid().startswith("0x")
        assert anchoring.parse_interval("30m") == 1800 and anchoring.parse_interval("2d") == 172800

    def test_third_party_provider_loads_only_when_named(self, tmp_path, monkeypatch):
        calls = []

        class Stamp:
            def __init__(self, name, table):
                calls.append((name, table))

            def describe(self):
                return {"provider": "stamp"}

            def publish(self, root, metadata):
                return {"type": "attestix.anchor-receipt/v1", "provider": "stamp", "instance": "s", "root": root.hex(), "status": "final"}

            def verify(self, receipt, root, trust):
                return {"status": "verified" if trust.get("stamp") == "yes" else "untrusted", "detail": "stub"}

        class EP:
            name = "stamp"

            def load(self):
                return Stamp

        monkeypatch.setattr(anchoring.metadata, "entry_points", lambda group: [EP()] if group == anchoring.ENTRY_POINT_GROUP else [])
        cfg = anchoring.load_config(_config(tmp_path, {"s": {"type": "stamp", "x": 1}}))
        svc = _log(1)
        rec = svc.anchor_tick()
        bundle = anchoring.deployment_checkpoint(load_provenance(), svc._signer)
        res = anchoring.publish(bundle, cfg)
        assert res[0]["ok"] and calls == [("s", {"type": "stamp", "x": 1})]
        log = [{"vkey": anchoring.log_vkey(svc._signer)}]
        assert anchoring.verify(res[0]["receipt"], rec["root"], {"log": log, "stamp": "yes"})["status"] == "verified"
        assert calls[-1] == ("s", {}), "verify never gets writer config"
        assert anchoring.verify({"provider": "nope", "instance": "n"}, "ab" * 32, {})["status"] == "unsupported"
        res = anchoring.publish(bundle, anchoring.load_config(_config(tmp_path, {"n": {"type": "nope"}})))
        assert res[0]["ok"] is False and "entry point" in res[0]["detail"]


def _rpc(url, method, params):
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req).read())["result"]


@pytest.mark.skipif(not (os.environ.get("TSA_URL") and os.environ.get("ANVIL_URL")), reason="local anchoring infra not running")
def test_multi_anchor_tsa_and_evm_end_to_end(tmp_path, witness):
    from eth_account import Account

    url, wdid = witness
    acct = Account.create()
    keyfile = tmp_path / "evm.key"
    keyfile.write_text(acct.key.hex())
    _rpc(os.environ["ANVIL_URL"], "anvil_setBalance", [acct.address, hex(10**20)])
    _config(tmp_path, {
        "office": {"type": "witness", "url": url, "allow_private": True},
        "tsa": {"type": "rfc3161", "url": f"{os.environ['TSA_URL']}/good", "allow_private": True},
        "chain": {"type": "evm", "chain_id": 31337, "rpc_url": "env:ATX_TEST_RPC", "signer": f"keyfile:{keyfile}",
                  "allow_private": True, "confirmations": 1000, "receipt_wait_secs": 5},
    }, '\n[verify]\npolicy = "all"\ntrust_file = "anchor-trust.toml"\n')
    os.environ["ATX_TEST_RPC"] = os.environ["ANVIL_URL"]
    _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n\n[[rfc3161]]\nroots = ["{os.environ["TSA_ROOT"]}"]\n\n'
                     f'[[evm]]\nchain_id = 31337\nrpc_url = "{os.environ["ANVIL_URL"]}"\nallow_private = true\nconfirmations = 1000\n'
                     f'attesters = [{{address = "{acct.address}", valid_from = 2026-01-01}}]\n')
    _log(2)
    r = _run(["anchor", "-o", str(tmp_path / "a.json")])
    assert r.exit_code == 0, r.output
    assert "chain (evm): PENDING" in r.output
    r = _run(["audit", AGENT, "--require-anchor"])
    assert r.exit_code == 3 and "Anchoring: PENDING" in r.output, r.output
    _rpc(os.environ["ANVIL_URL"], "anvil_mine", [1000])
    assert _run(["anchor", "-o", str(tmp_path / "b.json")]).exit_code == 0, "refreshes the pending receipt"
    # The second tick is pending again; the first tick's receipt is now final, so policy "all" holds
    # there, but --require-anchor needs the newest tick itself (since 0.5.x), so it still exits 3.
    r = _run(["audit", AGENT, "--require-anchor"])
    assert r.exit_code == 3 and "Anchoring: VERIFIED" in r.output and "newest tick" in r.output, r.output
    assert "rfc3161  VERIFIED" in r.output and "evm      VERIFIED" in r.output
    secret = acct.key.hex()
    assert secret not in json.dumps(load_provenance()) and secret not in r.output


# --- ERC-4337 (opt-in: attestix-core built with the erc4337 feature) ---------------

_HAS_ERC4337 = "erc4337" in getattr(attestix_anchor, "BUILTIN", ())


@pytest.mark.skipif(_HAS_ERC4337, reason="this attestix-core build includes erc4337")
def test_erc4337_absent_from_the_build_is_reported(tmp_path):
    cfg = anchoring.load_config(_config(tmp_path, {"aa": {"type": "erc4337", "chain_id": 31337}}))
    bundle = {"checkpoint": "x", "index": 0, "leaves": ["00" * 32]}
    res = anchoring.publish(bundle, cfg)
    assert res[0]["ok"] is False and "erc4337 feature" in res[0]["detail"], res


@pytest.mark.skipif(not (_HAS_ERC4337 and os.environ.get("BUNDLER_URL")), reason="needs the erc4337 build and tests/infra/aa_setup.sh")
def test_erc4337_anchor_and_audit_end_to_end(tmp_path):
    """`attestix anchor` through a SimpleAccount, a local bundler and the test paymaster;
    the audit verifies it as a plain evm contract-mode receipt (attester = the account)."""
    from eth_account import Account
    from eth_utils import keccak

    owner = Account.create()
    keyfile = tmp_path / "owner.key"
    keyfile.write_text(owner.key.hex())
    salt = int.from_bytes(os.urandom(6), "big")
    data = keccak(text="getAddress(address,uint256)")[:4] + bytes(12) + bytes.fromhex(owner.address[2:]) + salt.to_bytes(32, "big")
    account = "0x" + _rpc(os.environ["AA_RPC"], "eth_call", [{"to": os.environ["AA_FACTORY"], "data": "0x" + data.hex()}, "latest"])[26:]
    os.environ["ATX_TEST_BUNDLER"] = os.environ["BUNDLER_URL"]
    _config(tmp_path, {"aa": {"type": "erc4337", "chain_id": 31337, "rpc_url": os.environ["AA_RPC"], "bundler_url": "env:ATX_TEST_BUNDLER",
                              "paymaster_url": os.environ["PAYMASTER_URL"], "signer": f"keyfile:{keyfile}", "anchor_log": os.environ["AA_ANCHOR_LOG"],
                              "factory_v07": os.environ["AA_FACTORY"], "salt": salt, "allow_private": True, "confirmations": 0}},
            '\n[verify]\ntrust_file = "anchor-trust.toml"\n')
    _trust(tmp_path, f'[[evm]]\nchain_id = 31337\nrpc_url = "{os.environ["AA_RPC"]}"\nallow_private = true\nconfirmations = 0\n'
                     f'anchor_log = ["{os.environ["AA_ANCHOR_LOG"]}"]\nattesters = [{{address = "{account}"}}]\n')
    _log(2)
    r = _run(["anchor", "-o", str(tmp_path / "a.json")])
    assert r.exit_code == 0 and "aa (erc4337): FINAL" in r.output, r.output
    r = _run(["audit", AGENT, "--require-anchor"])
    assert r.exit_code == 0 and "evm      VERIFIED" in r.output, r.output
    assert os.environ["BUNDLER_URL"] not in json.dumps(load_provenance()) and owner.key.hex() not in r.output
