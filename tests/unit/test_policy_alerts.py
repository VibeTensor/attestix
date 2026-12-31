"""Refusals reach a human through channels the model cannot edit: alert sinks,
the operator's decision summary, and an opt-in fixed notice on the final output."""

import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from attestix.services import chain_delegation as cd
from attestix.services import policy_service as ps
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, approve, tool_request

RULES = {"version": "alerts", "default": "deny", "rules": [
    {"id": "ok", "effect": "allow", "action": "lookup"},
    {"id": "no-delete", "effect": "deny", "action": "delete_records"},
    {"id": "pay-ask", "effect": "ask", "action": "pay"}]}
PRINCIPAL = cd.generate_key()


def _svc(sinks, **kw):
    return PolicyService(RuleEngine(RULES), mode="enforce", log_actions=False, notifiers=sinks,
                         trust={"approvers": [PRINCIPAL[1]]}, **kw)


def test_alerts_fire_on_deny_ask_and_refused_replay_never_on_allow(tmp_path):
    events = []
    svc = _svc([events.append, ps.file_sink(tmp_path / "alerts.jsonl")])
    svc.before_action(tool_request("agent-1", "lookup", {}, session_id="run-1"))
    svc.before_action(tool_request("agent-1", "delete_records", {"table": "payroll"}, session_id="run-1"))
    ask = svc.before_action(tool_request("agent-1", "pay", {"amount": 5}, session_id="run-1"))
    svc.add_approval(approve(PRINCIPAL[0], ask.response["context"]["access_request"]))
    svc.before_action(tool_request("agent-1", "pay", {"amount": 5}, session_id="run-1"))
    svc.before_action(tool_request("agent-1", "pay", {"amount": 5}, session_id="run-1"))
    assert [(e["outcome"], e["reason"]) for e in events] == [
        ("deny", "rule:no-delete"), ("ask", "rule:pay-ask"), ("deny", "approval_used")]
    recs = {r["id"]: r for r in svc.records()}
    for e in events:  # each alert names the signed record it is about
        assert e["agent"] == "agent-1" and e["session"] == "run-1" and e["action"] in ("delete_records", "pay")
        assert svc.record_hash(recs[e["evaluation_id"]]) == e["record"]["hash"]
    lines = [json.loads(ln) for ln in (tmp_path / "alerts.jsonl").read_text().splitlines()]
    assert [ln["evaluation_id"] for ln in lines] == [e["evaluation_id"] for e in events]


def test_webhook_body_is_hmac_signed(tmp_path):
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            got.append((body, self.headers["X-Attestix-Signature"]))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        secret = b"s3cret-for-tests"
        svc = _svc([ps.webhook_sink(f"http://127.0.0.1:{srv.server_port}/alerts", secret)])
        d = svc.before_action(tool_request("agent-1", "delete_records", {"table": "x"}))
    finally:
        srv.shutdown()
    body, sig = got[0]
    assert sig == "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    assert json.loads(body)["evaluation_id"] == d.evaluation_id
    with pytest.raises(ValueError):
        ps.webhook_sink("http://x", b"")
    with pytest.raises(ValueError):
        ps.webhook_sink("file:///etc/passwd", b"k")


def test_a_failing_sink_never_changes_the_decision():
    def broken(event):
        raise RuntimeError("pager down")
    before = ps.metrics().get("alert_sink_failed", 0)
    d = _svc([broken]).before_action(tool_request("agent-1", "delete_records", {}))
    assert not d.allowed and d.reason_code == "rule:no-delete"
    assert ps.metrics()["alert_sink_failed"] == before + 1


def test_sinks_from_the_environment(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ATTESTIX_ALERT_SINKS", f"stderr,file:{tmp_path / 'a.jsonl'}")
    svc = PolicyService(RuleEngine(RULES), mode="enforce", log_actions=False)
    svc.before_action(tool_request("agent-1", "delete_records", {}, session_id="s9"))
    assert "ATTESTIX ALERT DENY delete_records for agent-1" in capsys.readouterr().err
    assert (tmp_path / "a.jsonl").exists()
    monkeypatch.setenv("ATTESTIX_ALERT_SINKS", "pager:x")
    with pytest.raises(ValueError):
        PolicyService(RuleEngine(RULES))
    monkeypatch.setenv("ATTESTIX_ALERT_SINKS", "webhook:https://alerts.example")
    monkeypatch.delenv("ATTESTIX_ALERT_WEBHOOK_SECRET", raising=False)
    with pytest.raises(ValueError):
        PolicyService(RuleEngine(RULES))


def test_fixed_notice_is_off_by_default_and_names_the_refused_calls():
    from attestix.integrations.crewai import AttestixCrewAdapter
    from attestix.integrations.openai_agents import AttestixAuditHook
    svc = _svc([])
    svc.before_action(tool_request("agent-1", "delete_records", {"table": "payroll"}, session_id="run-7"))
    svc.before_action(tool_request("agent-1", "lookup", {}, session_id="run-8"))
    assert svc.notice("run-8") == ""
    notice = svc.notice("run-7")
    assert "not written by the agent" in notice and "delete_records" in notice and "rule:no-delete" in notice
    off = AttestixAuditHook(agent_id="agent-1", guard=svc, session_id="run-7")
    assert off.finalize("All done.") == "All done."
    on = AttestixAuditHook(agent_id="agent-1", guard=svc, session_id="run-7", append_notice=True)
    assert on.finalize("All done.") == "All done." + notice
    crew = AttestixCrewAdapter(agent_id="agent-1", guard=svc, session_id="run-7", append_notice=True)
    assert crew.finalize("ok").endswith(notice)


def test_decisions_summary_shows_what_the_agent_did_not_say(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from attestix.cli import cli
    from attestix.services.cache import clear_cache
    (tmp_path / "policy.json").write_text(json.dumps(RULES))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(tmp_path / "policy.json"))
    clear_cache()
    from attestix.services.cache import get_service
    svc = get_service(PolicyService)
    svc.before_action(tool_request("agent-1", "lookup", {}, session_id="run-3"))
    svc.before_action(tool_request("agent-1", "delete_records", {"table": "payroll"}, session_id="run-3"))
    r = CliRunner().invoke(cli, ["decisions", "summary", "--since", "1h"])
    assert r.exit_code == 0, r.output
    assert "decision log: VERIFIED" in r.output and "session run-3" in r.output
    assert "NOT RUN  delete_records  deny  rule:no-delete" in r.output
    j = json.loads(CliRunner().invoke(cli, ["decisions", "summary", "--json"]).output)
    assert j["sessions"]["run-3"]["deny"] == 1 and j["log_valid"]
    tail = CliRunner().invoke(cli, ["decisions", "tail", "-n", "1"])
    assert "DENY" in tail.output and "session=run-3" in tail.output


class _Mock:
    """A local HTTP server standing in for Telegram or Slack."""

    def __init__(self, status=200, body=b'{"ok": true}'):
        got = self.got = []

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def close(self):
        self.srv.shutdown()


TOKEN = "123456:SECRET-BOT-TOKEN-xyz"


def test_telegram_sink_sends_the_decision_not_the_arguments(caplog):
    m = _Mock()
    try:
        svc = _svc([ps.telegram_sink(TOKEN, "-100777", api_base=m.url)])
        with caplog.at_level("DEBUG"):
            d = svc.before_action(tool_request("agent-1", "delete_records", {"table": "SECRET-ARG-payroll"},
                                               session_id="run-t"))
    finally:
        m.close()
    path, body = m.got[0]
    assert path == f"/bot{TOKEN}/sendMessage" and body["chat_id"] == "-100777"
    text = body["text"]
    for part in ("Attestix alert: DENY delete_records", "agent: agent-1", "session: run-t", "rule:no-delete",
                 f"decision: {d.evaluation_id}", "record: seq 0 sha256:"):
        assert part in text, (part, text)
    assert "SECRET-ARG" not in text and TOKEN not in text
    assert TOKEN not in caplog.text


def test_chat_sink_failures_are_token_free_and_never_change_the_decision(caplog):
    m = _Mock(status=401, body=b'{"ok": false}')
    before = ps.metrics().get("alert_sink_failed", 0)
    try:
        svc = _svc([ps.telegram_sink(TOKEN, "-1", api_base=m.url),
                    ps.slack_sink(f"{m.url}/services/T0/B0/SECRET-SLACK-PATH")])
        with caplog.at_level("ERROR", logger="attestix.policy"):
            d = svc.before_action(tool_request("agent-1", "delete_records", {}))
        dead = _svc([ps.telegram_sink(TOKEN, "-1", api_base="http://127.0.0.1:9")])
        assert dead.before_action(tool_request("agent-1", "delete_records", {})).reason_code == "rule:no-delete"
    finally:
        m.close()
    assert not d.allowed and d.reason_code == "rule:no-delete"
    assert ps.metrics()["alert_sink_failed"] == before + 3
    assert "HTTP 401" in caplog.text and TOKEN not in caplog.text and "SECRET-SLACK-PATH" not in caplog.text


def test_slack_sink_posts_text_to_the_incoming_webhook():
    m = _Mock(body=b"ok")
    try:
        svc = _svc([ps.slack_sink(f"{m.url}/services/T0/B0/abc")])
        ask = svc.before_action(tool_request("agent-2", "pay", {"amount": 9}, session_id="run-s"))
    finally:
        m.close()
    path, body = m.got[0]
    assert path == "/services/T0/B0/abc" and set(body) == {"text"}
    assert "Attestix alert: ASK pay" in body["text"] and ask.evaluation_id in body["text"]
    with pytest.raises(ValueError):
        ps.slack_sink("hooks.slack.com/x")


def test_chat_sinks_are_rate_limited():
    m = _Mock()
    before = ps.metrics().get("alert_rate_limited", 0)
    try:
        svc = _svc([ps.telegram_sink(TOKEN, "-1", api_base=m.url, per_minute=3)])
        for _ in range(5):
            svc.before_action(tool_request("agent-1", "delete_records", {}))
    finally:
        m.close()
    assert len(m.got) == 3 and ps.metrics()["alert_rate_limited"] == before + 2


def test_chat_sinks_from_the_environment_keep_secrets_out_of_the_sink_list(monkeypatch):
    monkeypatch.setenv("ATTESTIX_ALERT_SINKS", "telegram,slack")
    monkeypatch.setenv("ATTESTIX_ALERT_TELEGRAM_TOKEN", TOKEN)
    monkeypatch.setenv("ATTESTIX_ALERT_TELEGRAM_CHAT_ID", "-1")
    monkeypatch.setenv("ATTESTIX_ALERT_SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/x")
    sinks = ps.notifiers_from_env()
    assert [s.__name__ for s in sinks] == ["telegram", "slack"]
    monkeypatch.delenv("ATTESTIX_ALERT_TELEGRAM_TOKEN")
    with pytest.raises(ValueError):
        ps.notifiers_from_env()
    monkeypatch.setenv("ATTESTIX_ALERT_SINKS", f"telegram:{TOKEN}")  # a token pasted into the list
    with pytest.raises(ValueError) as e:
        ps.notifiers_from_env()
    assert TOKEN not in str(e.value)
    monkeypatch.delenv("ATTESTIX_ALERT_SINKS")
    assert ps.notifiers_from_env() == []  # off by default
