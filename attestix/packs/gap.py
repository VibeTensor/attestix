"""Gap analysis and reports driven by regulation packs.

For one agent (or a records document) and one pack, each item gets a status:

``evidence_present``    every check in the item finds a matching Attestix record
``evidence_missing``    the item has checks and at least one finds nothing
``outside_attestix``    the item has no checks: human or legal work, not recordable
``not_applicable``      the role, risk class or a declared condition rules it out

An item whose condition the caller did not declare is evaluated anyway and
flagged ``check_applicability``. Every status is about recorded evidence; none
says whether an obligation is met.
"""

from datetime import date, datetime, timezone
from typing import Dict, Iterable, List, Optional

PRESENT = "evidence_present"
MISSING = "evidence_missing"
OUTSIDE = "outside_attestix"
NOT_APPLICABLE = "not_applicable"
REPORT_SCHEMA = "attestix-gap-report/v1"
DISCLAIMER = ("This report lists which Attestix records are present for each item. It is not a legal "
              "assessment and does not show that any obligation is met.")


def build_records(agent_id: str) -> Dict[str, List[dict]]:
    """Every Attestix record for one agent, keyed by the pack record types."""
    from attestix.config import load_compliance, load_credentials, load_delegations, load_identities, load_provenance

    comp = load_compliance()
    prov = load_provenance()
    mine = lambda rows: [r for r in rows if isinstance(r, dict) and r.get("agent_id") == agent_id]  # noqa: E731
    records = mine(comp.get("records", []))
    by_type = lambda t: [r for r in records if r.get("record_type") == t]  # noqa: E731
    creds = [c for c in load_credentials().get("credentials", [])
             if (c.get("credentialSubject") or {}).get("id") == agent_id]
    return {
        "profile": mine(comp.get("profiles", [])),
        "provenance": mine(prov.get("entries", [])),
        "audit_log": mine(prov.get("audit_log", [])),
        "assessments": mine(comp.get("assessments", [])),
        "declarations": mine(comp.get("declarations", [])),
        "risk_management": by_type("risk_management"),
        "post_market_monitoring_plan": by_type("post_market_monitoring_plan"),
        "incident_procedure": by_type("incident_procedure"),
        "serious_incidents": by_type("serious_incident"),
        "identity": mine(load_identities().get("agents", [])),
        "delegations": [d for d in load_delegations().get("delegations", []) if d.get("audience") == agent_id],
        "credentials": creds,
    }


def _field(row: dict, dotted: str):
    cur = row
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def check_passes(check: dict, records: Dict[str, List[dict]]) -> bool:
    """True when some record of the check's type matches ``where`` and has a non-empty ``field``."""
    for row in records.get(check["record"], []):
        if any(row.get(k) != v for k, v in check.get("where", {}).items()):
            continue
        if "field" not in check or _field(row, check["field"]) not in (None, "", [], {}, False):
            return True
    return False


def _applies(item: dict, roles: Optional[Iterable[str]], risk_class: Optional[str],
             conditions: Dict[str, bool]) -> tuple:
    """(applies, unknown conditions, reason when not applicable)."""
    a = item["applicability"]
    if roles is not None and not set(roles) & set(a["roles"]):
        return False, [], f"role is {', '.join(a['roles'])}"
    if risk_class and a.get("risk_classes") and risk_class not in a["risk_classes"]:
        return False, [], f"risk class is {', '.join(a['risk_classes'])}"
    unknown = []
    for c in a.get("conditions", []):
        if conditions.get(c) is False:
            return False, [], f"condition {c} does not hold"
        if c not in conditions:
            unknown.append(c)
    return True, unknown, None


def evaluate(pack, records: Dict[str, List[dict]], roles: Optional[Iterable[str]] = None,
             risk_class: Optional[str] = None, conditions: Optional[Dict[str, bool]] = None,
             as_of: Optional[date] = None) -> List[dict]:
    conditions = conditions or {}
    as_of = as_of or datetime.now(timezone.utc).date()
    out = []
    for item in pack.items:
        applies, unknown, reason = _applies(item, roles, risk_class, conditions)
        checks = item.get("checks", [])
        failed = [c for c in checks if not check_passes(c, records)]
        if not applies:
            status = NOT_APPLICABLE
        elif not checks:
            status = OUTSIDE
        else:
            status = MISSING if failed else PRESENT
        cit = item["citation"]
        row = {
            "id": item["id"], "title": item["title"], "status": status,
            "citation": {"ref": cit["ref"], "title": cit.get("title"), "source": cit["source"],
                         "url": cit.get("url") or pack.source(cit["source"])["url"], "verified": cit["verified"]},
            "in_force": item["applicability"]["in_force"],
            "not_yet_in_force": date.fromisoformat(item["applicability"]["in_force"]) > as_of,
            "evidence_records": sorted({e["record"] for e in item["evidence"]}),
            "attestix_cannot": item["attestix_cannot"],
            "lawyer_review": item["lawyer_review"],
        }
        if reason:
            row["not_applicable_because"] = reason
        if unknown:
            row["check_applicability"] = unknown
        if failed and applies:
            row["missing"] = failed
        if item["lawyer_review"]:
            row["lawyer_note"] = item["lawyer_note"]
        out.append(row)
    return out


def incident_alerts(records: Dict[str, List[dict]], now: Optional[datetime] = None) -> List[dict]:
    """Serious incidents past their report deadline with no report recorded."""
    now = now or datetime.now(timezone.utc)
    alerts = []
    for inc in records.get("serious_incidents", []):
        due = inc.get("report_due_by")
        if due and not inc.get("initial_report_at") and datetime.fromisoformat(due) < now:
            alerts.append({"incident_id": inc["record_id"], "category": inc.get("category"),
                           "report_due_by": due, "alert": "report deadline passed and no report is recorded"})
    return alerts


def gap_report(pack, agent_id: Optional[str] = None, records: Optional[Dict[str, List[dict]]] = None,
               roles: Optional[Iterable[str]] = None, risk_class: Optional[str] = None,
               conditions: Optional[Dict[str, bool]] = None, as_of: Optional[date] = None) -> dict:
    """Report every item of ``pack`` against an agent's records (or ``records``)."""
    if records is None:
        if not agent_id:
            raise ValueError("give agent_id or records")
        records = build_records(agent_id)
    if risk_class is None and records.get("profile"):
        risk_class = records["profile"][0].get("risk_category")
    roles = list(roles) if roles else None
    rows = evaluate(pack, records, roles, risk_class, conditions, as_of)
    counts: Dict[str, int] = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {
        "schema": REPORT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "pack": pack.summary(),
        "agent_id": agent_id,
        "context": {"roles": roles, "risk_class": risk_class, "conditions": conditions or {},
                    "as_of": (as_of or datetime.now(timezone.utc).date()).isoformat()},
        "summary": dict(sorted(counts.items())),
        "lawyer_review_items": sum(1 for r in rows if r["lawyer_review"] and r["status"] != NOT_APPLICABLE),
        "alerts": incident_alerts(records),
        "items": rows,
        "notice": pack.data["notice"] + " " + DISCLAIMER,
    }


def report_markdown(report: dict) -> str:
    p = report["pack"]
    lines = [f"# {p['title']}", "",
             f"Pack `{p['id']}` {p['version']} (sha256 {p['digest'][:16]}..., signed by {p['signed_by'] or 'nobody'})",
             f"Agent: {report['agent_id'] or 'records document'}. Context: {report['context']}", "",
             report["notice"], "", "| Status | Count |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in report["summary"].items()]
    for a in report["alerts"]:
        lines.append(f"\nALERT {a['incident_id']}: {a['alert']} (due {a['report_due_by']})")
    lines += ["", "| Item | Citation | Status | Attestix cannot | Lawyer |", "|---|---|---|---|---|"]
    for r in report["items"]:
        status = r["status"] + (" (check applicability: " + ", ".join(r["check_applicability"]) + ")"
                                if r.get("check_applicability") else "")
        if r["not_yet_in_force"]:
            status += f" (applies from {r['in_force']})"
        cite = r["citation"]["ref"] + ("" if r["citation"]["verified"] else " (unverified)")
        lines.append(f"| {r['title']} | {cite} | {status} | {r['attestix_cannot']} | {'yes' if r['lawyer_review'] else ''} |")
    return "\n".join(lines) + "\n"
