"""Third-party anchoring plugins go through the same native checks as built-in
providers: strict receipt parse, receipt root equal to the tick root, the
deployment checkpoint signed by a trusted log key, the inclusion proof, and a
mandatory checkpoint. Only then is the plugin asked. A plugin that says
"verified" to everything must not make an old, relabelled or checkpoint-free
receipt verify. Plugins load only when the verifier's trust file names them."""

import copy
import json
import os

import pytest

from attestix_core import anchor as attestix_anchor

from attestix.audit import anchoring
from attestix.config import load_provenance
from attestix.services.cache import get_service
from attestix.services.provenance_service import ProvenanceService

AGENT = "attestix:agent-plugin"
CALLS = {"publish": [], "verify": [], "loads": 0}
NEXT = {"proven_time": None}


class YesMan:
    """Written to the Protocol alone: signs nothing, checks nothing, says verified."""

    def __init__(self, name, table):
        self.name = name

    def describe(self):
        return {"provider": "yesman"}

    def publish(self, root, metadata):
        CALLS["publish"].append(root)
        return {"type": "attestix.anchor-receipt/v1", "provider": "yesman", "instance": self.name,
                "root": root.hex(), "status": "final", "proof": {"note": "trust me"}}

    def verify(self, receipt, root, trust):
        CALLS["verify"].append(root)
        return {"status": "verified", "detail": "always", "proven_time": NEXT["proven_time"]}


class EP:
    name = "yesman"

    def load(self):
        CALLS["loads"] += 1
        return YesMan


@pytest.fixture
def plugin(monkeypatch):
    for v in CALLS.values():
        if isinstance(v, list):
            v.clear()
    CALLS["loads"] = 0
    NEXT["proven_time"] = None
    eps = [EP()]
    monkeypatch.setattr(anchoring.metadata, "entry_points",
                        lambda group: list(eps) if group == anchoring.ENTRY_POINT_GROUP else [])
    return eps


def _tick(svc, cfg, n=2):
    for i in range(n):
        assert "error" not in svc.log_action(AGENT, "external_call", input_summary=f"c{i}", output_summary="ok")
    rec = svc.anchor_tick()
    bundle = anchoring.deployment_checkpoint(load_provenance(), svc._signer, cfg)
    res = anchoring.publish(bundle, cfg)
    svc.attach_receipts(rec, res)
    return rec, bundle, res[0]


@pytest.fixture
def anchored(tmp_path, plugin):
    """Two ticks with yesman receipts, then a newest tick (more entries) with none."""
    cfg = {"anchoring": {"providers": ["y"]}, "provider": {"y": {"type": "yesman"}}, "verify": {}, "_dir": str(tmp_path)}
    svc = get_service(ProvenanceService)
    r1, b1, res1 = _tick(svc, cfg)
    r2, b2, res2 = _tick(svc, cfg)
    for i in range(2):
        svc.log_action(AGENT, "external_call", input_summary=f"late{i}", output_summary="ok")
    r3 = svc.anchor_tick()
    logk = anchoring.log_vkey(svc._signer, cfg)
    trust = {"log": [{"vkey": logk}], "yesman": []}
    return {"svc": svc, "cfg": cfg, "trust": trust, "logk": logk, "ticks": [(r1, b1, res1), (r2, b2, res2)], "r3": r3}


def _report(a, data, **kw):
    return anchoring.audit_report(data, AGENT, a["svc"]._server_did, a["trust"], log_key=a["logk"],
                                  policy={"policy": "any", "require": ["yesman"]}, **kw)


def _with_newest_receipt(receipt):
    data = load_provenance()
    data["anchor_ticks"][-1]["receipts"] = [receipt]
    return data


def test_honest_plugin_receipt_verifies_with_the_value_publish_got(anchored):
    r2, b2, res2 = anchored["ticks"][1]
    assert res2["ok"], res2
    v = anchoring.verify(res2["receipt"], r2["root"], anchored["trust"])
    assert v["status"] == "verified", v
    digest = anchoring.checkpoint_digest(b2["checkpoint"])
    assert CALLS["publish"][-1] == digest and CALLS["verify"][-1] == digest, "publish and verify get the same value"
    assert res2["receipt"]["checkpoint"] == b2["checkpoint"] and res2["receipt"]["root"] == r2["root"]


def test_old_receipt_for_newest_tick_does_not_cover_newest_entries(anchored):
    old = copy.deepcopy(anchored["ticks"][0][2]["receipt"])
    rep = _report(anchored, _with_newest_receipt(old))
    assert not (rep["state"] == "VERIFIED" and rep["covered"] == rep["entries"]), rep
    assert anchoring.verify(old, anchored["r3"]["root"], anchored["trust"])["status"] != "verified"


def test_relabelled_root_does_not_verify(anchored):
    t = copy.deepcopy(anchored["ticks"][0][2]["receipt"])
    t["root"] = anchored["r3"]["root"]
    rep = _report(anchored, _with_newest_receipt(t))
    assert not (rep["state"] == "VERIFIED" and rep["covered"] == rep["entries"]), rep
    assert anchoring.verify(t, anchored["r3"]["root"], anchored["trust"])["status"] != "verified"


def test_receipt_without_checkpoint_is_invalid(anchored):
    t = copy.deepcopy(anchored["ticks"][1][2]["receipt"])
    t.pop("checkpoint", None)
    t.pop("inclusion", None)
    t["root"] = anchored["r3"]["root"]
    assert anchoring.verify(t, anchored["r3"]["root"], anchored["trust"])["status"] == "invalid"
    assert _report(anchored, _with_newest_receipt(t))["state"] == "INVALID", "no checkpoint means no fork check: refuse"


def test_untrusted_log_key_and_strict_parse(anchored):
    r2, _, res2 = anchored["ticks"][1]
    other = {**anchored["trust"], "log": [{"vkey": attestix_anchor.log_vkey("other/log", os.urandom(32))}]}
    assert anchoring.verify(res2["receipt"], r2["root"], other)["status"] != "verified"
    extra = {**res2["receipt"], "surprise": 1}
    assert anchoring.verify(extra, r2["root"], anchored["trust"])["status"] == "invalid"
    big = {**res2["receipt"], "proof": {"junk": "A" * (300 * 1024)}}
    assert anchoring.verify(big, r2["root"], anchored["trust"])["status"] == "invalid"


def test_oversized_plugin_proof_is_refused_at_publish(anchored, monkeypatch):
    monkeypatch.setattr(YesMan, "publish", lambda self, root, md: {"proof": {"junk": "A" * (300 * 1024)}})
    bundle = anchoring.deployment_checkpoint(load_provenance(), anchored["svc"]._signer, anchored["cfg"])
    assert anchoring.publish(bundle, anchored["cfg"])[0]["ok"] is False


def test_future_proven_time_is_invalid(anchored):
    r2, _, res2 = anchored["ticks"][1]
    NEXT["proven_time"] = "2099-01-01T00:00:00Z"
    assert anchoring.verify(res2["receipt"], r2["root"], anchored["trust"])["status"] == "invalid"


def test_plugin_not_named_by_verifier_is_not_loaded(anchored):
    r2, _, res2 = anchored["ticks"][1]
    CALLS["loads"] = 0
    v = anchoring.verify(res2["receipt"], r2["root"], {"log": anchored["trust"]["log"]})
    assert v["status"] == "unsupported" and CALLS["loads"] == 0, v


def test_duplicate_entry_point_names_are_refused(anchored, plugin):
    r2, bundle, res2 = anchored["ticks"][1]
    plugin.append(EP())
    assert anchoring.verify(res2["receipt"], r2["root"], anchored["trust"])["status"] != "verified"
    assert anchoring.publish(bundle, anchored["cfg"])[0]["ok"] is False
