"""Operator URLs are https (http only to this host), and clients get fixed error
text while the exception detail stays in the server log."""

import json
import logging
import urllib.request

import pytest

from attestix.auth.ssrf import https_or_loopback, open_operator_url
from attestix.services import policy_service as ps
from attestix.services.policy_engines import OPAEngine


@pytest.mark.parametrize("url, ok", [
    ("https://opa.example:8181/v1", True),
    ("http://localhost:8181", True),
    ("http://127.0.0.1:9/hook", True),
    ("http://[::1]:8181", True),
    ("http://opa.example:8181", False),
    ("http://localhost@evil.example/", False),
    ("http://127.0.0.1.evil.example/", False),
    ("https://", False),
    ("file:///etc/passwd", False),
    ("ftp://example.com/x", False),
    ("data:text/plain,hi", False),
    ("HTTPS://example.com", False),
    (" https://example.com", False),
    (None, False),
])
def test_https_or_loopback(url, ok):
    assert https_or_loopback(url) is ok


def test_open_operator_url_refuses_before_any_io():
    with pytest.raises(ValueError, match="https only"):
        open_operator_url(urllib.request.Request("file:///etc/passwd"), 2.0)
    with pytest.raises(ValueError, match="timeout"):
        open_operator_url(urllib.request.Request("https://example.com"), 0)


def test_every_outbound_call_site_refuses_other_schemes():
    for bad in ("file:///etc/passwd", "http://opa.example:8181", "ftp://x/y"):
        with pytest.raises(ValueError):
            OPAEngine(bad, "x")
        with pytest.raises(ValueError):
            ps.webhook_sink(bad, b"k")
        with pytest.raises(ValueError):
            ps.slack_sink(bad)
        with pytest.raises(ValueError):
            ps.telegram_sink("1:TOK", "-1", api_base=bad)
        with pytest.raises(ValueError) as e:
            ps._post_json(bad + "?token=SECRET", {}, 1.0, "Sink")
        assert "SECRET" not in str(e.value)


def test_delegation_reason_is_fixed_text(tmp_attestix, caplog):
    from attestix.services.delegation_service import DelegationService
    with caplog.at_level(logging.WARNING, logger="attestix.delegation"):
        out = DelegationService().verify_delegation("x.y.z", on_unknown_revocation="bogus-VALUE")
    assert out == {"valid": False, "reason": "on_unknown_revocation must be 'accept' or 'refuse'"}
    assert "bogus-VALUE" in caplog.text


def test_checkpoint_detail_is_fixed_text(caplog):
    from attestix.audit import checkpoint as cp
    with caplog.at_level(logging.WARNING, logger="attestix.checkpoint"):
        out = cp.verify_head(json.dumps({"timestamp": "2027-01-01T00:00:00Z"}), "did:key:zNOT-A-KEY",
                             "log-1", 1, ["00" * 32])
    assert out["status"] == "bad_signature" and out["detail"] in (cp._NO_KEY, cp._BAD_HEAD)
    assert "zNOT-A-KEY" not in json.dumps(out)
    assert any(r.name == "attestix.checkpoint" for r in caplog.records)


def test_rest_effect_refusal_is_generic(tmp_attestix, monkeypatch, caplog):
    pytest.importorskip("fastapi")
    policy = tmp_attestix / "policy.json"
    policy.write_text(json.dumps({"version": "x", "default": "deny", "mode": "enforce",
                                  "rules": [{"id": "all", "effect": "allow", "action": "*"}]}))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(policy))
    monkeypatch.setenv("ATTESTIX_ALLOW_NO_AUTH", "1")
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    with TestClient(app) as c, caplog.at_level(logging.WARNING, logger="attestix.api.policy"):
        ev = c.post("/access/v1/evaluation", json=ps.tool_request("pep", "t.x", {})).json()["context"]
        r = c.post("/v1/policy/effects", json={"evaluation_id": ev["evaluation_id"], "outcome": "not_run"})
    assert r.status_code == 409
    assert r.json()["detail"] == "the effect could not be recorded for this evaluation"
    assert "effect_token" in caplog.text
