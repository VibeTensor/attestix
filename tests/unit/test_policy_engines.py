"""OPA and Cedar adapters: every error, timeout or undefined result denies."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from attestix.services.policy_engines import CedarEngine, OPAEngine
from attestix.services.policy_service import PolicyService, tool_request


@pytest.fixture(autouse=True)
def _enforce(monkeypatch):
    # These tests check blocking, so they run with enforcement on (the instance switch).
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")



def _opa(reply, delay=0.0):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            import time
            self.rfile.read(int(self.headers["Content-Length"]))
            time.sleep(delay)
            body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


@pytest.mark.parametrize("reply,outcome", [
    ({"result": "allow", "provenance": {"version": "1.0.0", "bundles": {"b": {"revision": "r7"}}}}, "allow"),
    ({"result": {"outcome": "ask", "reason": "large"}}, "ask"),
    ({"result": True}, "allow"),
    ({"result": False}, "deny"),
    ({}, "deny"),                        # undefined
    ({"result": "maybe"}, "deny"),
    (b'{"result":"allow","result":"deny"}', "deny"),  # repeated key
    (b"not json", "deny"),
])
def test_opa_results(reply, outcome):
    srv, url = _opa(reply)
    try:
        svc = PolicyService(OPAEngine(url, "attestix/authz"))
        d = svc.before_action(tool_request("a", "t", {}))
        assert d.outcome == outcome, d.response
        if outcome == "allow" and isinstance(reply, dict) and "provenance" in reply:
            eng = svc.records()[-1]["engine"]
            assert eng == {"name": "opa", "version": "1.0.0", "policy_digest": "bundles:b=r7"}
    finally:
        srv.shutdown()


def test_opa_timeout_and_unreachable_deny():
    srv, url = _opa({"result": "allow"}, delay=1.5)
    try:
        d = PolicyService(OPAEngine(url, "attestix/authz", timeout=0.3)).before_action(tool_request("a", "t", {}))
        assert d.outcome == "deny" and d.reason_code == "engine_error"
    finally:
        srv.shutdown()
    d = PolicyService(OPAEngine("http://127.0.0.1:9", "x")).before_action(tool_request("a", "t", {}))
    assert d.outcome == "deny" and d.reason_code == "engine_error"


def test_opa_url_must_be_http():
    with pytest.raises(ValueError):
        OPAEngine("file:///etc/passwd", "x")


cedarpy = pytest.importorskip("cedarpy")

POLICIES = """
permit(principal, action == Action::"payments.send", resource);
forbid(principal, action, resource) when { context.args.amount > 1000 };
"""


def test_cedar_permit_and_forbid():
    svc = PolicyService(CedarEngine(POLICIES))
    assert svc.before_action(tool_request("a", "payments.send", {"amount": 5})).outcome == "allow"
    assert svc.before_action(tool_request("a", "payments.send", {"amount": 5000})).outcome == "deny"
    assert svc.records()[-1]["engine"]["name"] == "cedar"


def test_cedar_erroring_forbid_denies():
    # Cedar skips a policy whose evaluation errors, so a forbid that errors
    # (here: no amount) would leave the permit standing. The adapter denies.
    d = PolicyService(CedarEngine(POLICIES)).before_action(tool_request("a", "payments.send", {}))
    assert d.outcome == "deny" and d.reason_code == "engine_error", d.response


def test_cedar_non_ascii_ids_are_not_denied_by_escaping():
    svc = PolicyService(CedarEngine(POLICIES))
    assert svc.before_action(tool_request("agent-\u00e9\u4e2d", "payments.send", {"amount": 5})).outcome == "allow"


def test_cedar_ask_policies():
    eng = CedarEngine(POLICIES, ask_policies='permit(principal, action, resource) when { context.args.amount > 100 };')
    svc = PolicyService(eng)
    assert svc.before_action(tool_request("a", "payments.send", {"amount": 500})).outcome == "ask"
    assert svc.before_action(tool_request("a", "payments.send", {"amount": 50})).outcome == "allow"
