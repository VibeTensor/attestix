"""A redacted export proves count and order, not row contents: chain_hash covers
the whole entry, and the export keeps only some fields (timestamps coarsened),
so the row fields cannot be recomputed. It must never report "verified", and a
checkpointed log whose checkpoint was removed reports "missing", not "none"."""

import json

from attestix.audit import checkpoint as cp
from attestix.audit import privacy

AGENT = "attestix:agent-redact"


def _export(svc, n=4):
    for i in range(n):
        assert "error" not in svc.log_action(AGENT, "inference", input_summary=f"x{i}", output_summary="ok")
    return svc.export_redacted(AGENT)


def test_edited_row_fields_never_report_verified(provenance_service):
    exp = _export(provenance_service)
    did = provenance_service._server_did
    assert privacy.verify_redacted_export(exp, did) == privacy.COUNT_AND_ORDER
    f = json.loads(json.dumps(exp))
    f["entries"][2]["human_override"] = not f["entries"][2]["human_override"]
    f["entries"][2]["action_type"] = "data_access"
    f["entries"][3]["timestamp"] = "2020-01-01T00:00:00+00:00"
    assert privacy.verify_redacted_export(f, did) != cp.VERIFIED


def test_removed_checkpoint_with_marker_is_missing(provenance_service):
    exp = _export(provenance_service, 2)
    assert all(e.get(cp.REQUIRED_FIELD) for e in exp["entries"])
    assert privacy.verify_redacted_export({**exp, "checkpoint": None}, provenance_service._server_did) == cp.MISSING
    old = {**exp, "checkpoint": None, "entries": [{k: v for k, v in e.items() if k != cp.REQUIRED_FIELD} for e in exp["entries"]]}
    assert privacy.verify_redacted_export(old, provenance_service._server_did) == cp.NO_CHECKPOINT


def test_cut_export_still_fails(provenance_service):
    exp = _export(provenance_service, 3)
    cut = {**exp, "entries": exp["entries"][:2], "leaves": exp["leaves"][:2]}
    assert privacy.verify_redacted_export(cut, provenance_service._server_did) == "truncated"
