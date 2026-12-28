"""The CrewAI adapter keeps task inputs out of the audit record by default.

Ask behind this: prove what an agent acted on without storing what it saw
(content-free signed receipts, csa-public Slack, 24 Dec 2026; the LangChain hook
already stores counts only). Callers who want the text opt in.
"""

import hashlib
import json

from attestix.integrations.crewai.adapter import AttestixCrewAdapter

INPUTS = {"customer": "Priya Raghavan", "limit": "5 percent"}


def _rationale(adapter, result):
    trail = adapter.get_audit_summary()["trail"]
    return trail[-1]["decision_rationale"]


def test_inputs_are_stored_as_a_digest_by_default():
    adapter = AttestixCrewAdapter(display_name="Crew")
    text = _rationale(adapter, adapter.log_task_start(task_name="recon", inputs=INPUTS))
    digest = hashlib.sha256(json.dumps(INPUTS, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert text == "inputs sha256:" + digest
    assert "Priya" not in text


def test_raw_inputs_only_when_asked():
    adapter = AttestixCrewAdapter(display_name="Crew", store_inputs=True)
    text = _rationale(adapter, adapter.log_task_start(task_name="recon", inputs=INPUTS))
    assert "Priya" in text


def test_no_inputs_records_no_digest():
    adapter = AttestixCrewAdapter(display_name="Crew")
    assert _rationale(adapter, adapter.log_task_start(task_name="recon")) == "no inputs"
