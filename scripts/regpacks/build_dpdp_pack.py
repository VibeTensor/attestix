"""Build attestix/packs/data/india-dpdp.json from the DPDP evidence kit control set.

The kit (dpdp_kit/data/dpdp_controls.json, 52 controls) is the source of truth
for the DPDP items; rerun this after the kit changes, then re-sign the packs.

    python scripts/regpacks/build_dpdp_pack.py PATH/TO/dpdp_controls.json
"""

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "attestix" / "packs" / "data" / "india-dpdp.json"
ROLES = {"DF": "data-fiduciary", "SDF": "significant-data-fiduciary", "CM": "consent-manager", "P": "data-processor"}
CONDITIONS = {
    "Third Schedule": ("third-schedule-class", "The Data Fiduciary is in a class listed in the Third Schedule of the Rules"),
    "SDF": ("notified-sdf", "The Data Fiduciary has been notified as a Significant Data Fiduciary under Act s.10(1)"),
}
# Kit controls where Attestix records hold part of the evidence.
ATTESTIX = {
    "dpdp-sec-logs": ([("audit_log", ["timestamp", "action_type", "chain_hash"])], [{"record": "audit_log"}]),
    "dpdp-sec-log-retention": ([("audit_log", ["timestamp"])], []),
    "dpdp-retention-one-year-min": ([("audit_log", ["timestamp"])], []),
    "dpdp-sec-access": ([("delegations", ["capabilities", "expires_at", "revoked"])], []),
    "dpdp-sdf-algorithmic": ([("provenance", ["evaluation_metrics"]), ("risk_management", ["known_risks"])], []),
    "dpdp-df-accountable": ([("delegations", ["issuer", "audience"])], []),
}
KIT = ("Attestix does not record notices, consent, rights requests, grievances or personal-data breaches. "
       "The DPDP evidence kit records those events. The legal reading is the Data Fiduciary's.")
PARTIAL = ("Attestix holds the records listed in evidence for AI agents only; it has no retention setting yet, and "
           "the other evidence comes from the Data Fiduciary or the DPDP evidence kit.")


def ascii(s: str) -> str:
    s = s.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    s = s.replace("\u2013", "-").replace("\u2014", "-")
    assert s.isascii(), s
    return s


def main(src: str) -> None:
    kit = json.loads(Path(src).read_text(encoding="utf-8"))
    conditions = {}
    items = []
    for c in kit["controls"]:
        ev, checks = ATTESTIX.get(c["id"], ([], []))
        cond = []
        for key, (slug, desc) in CONDITIONS.items():
            if key in c.get("condition", ""):
                cond.append(slug)
                conditions[slug] = desc
        first = c["citations"][0]
        src_id = "dpdp-rules-2025" if first.startswith("Rules") else "dpdp-act-2023"
        amended = any("5458" in x for x in c["citations"])
        citation = {"source": src_id, "ref": "; ".join(c["citations"]), "verified": True}
        if amended:
            citation["note"] = "The amended wording (Removal of Difficulties Order S.O. 5458(E)) comes from a source not pinned by hash."
        app = {"roles": [ROLES[r] for r in c["roles"]], "in_force": c["applies_from"]}
        if cond:
            app["conditions"] = cond
        it = {
            "id": c["id"], "group": c["group"], "title": ascii(c["title"]), "citation": citation,
            "obligation": ascii(c["statement"]),
            "evidence": [{"record": r, "fields": f} for r, f in ev],
            "attestix_cannot": PARTIAL if ev else KIT,
            "applicability": app,
            "lawyer_review": bool(c.get("lawyer_review")),
        }
        if checks:
            it["checks"] = checks
        if c.get("lawyer_review"):
            it["lawyer_note"] = ascii(c["lawyer_review"])
        items.append(it)
    by_ref = {s["ref"]: s for s in kit["sources"]}
    pack = {
        "schema": "attestix-regpack/v1", "id": "india-dpdp", "version": "1.0.0",
        "title": "India: Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025",
        "kind": "regulation", "binding": "binding", "jurisdiction": "India",
        "last_reviewed": "2026-12-29",
        "notice": "Statements paraphrase the official texts; the texts govern. Attestix records support evidence for a few of these controls; most are recorded with the DPDP evidence kit. Items marked lawyer_review need legal advice.",
        "scope_note": f"Built from the DPDP evidence kit control set {kit['id']} {kit['version']} ({len(items)} controls) by scripts/regpacks/build_dpdp_pack.py.",
        "roles": {ROLES[k]: ascii(v) for k, v in kit["roles"].items()},
        "conditions": conditions,
        "groups": [{"id": g, "title": g.replace("-", " ").capitalize()} for g in dict.fromkeys(c["group"] for c in kit["controls"])],
        "sources": [
            {"id": "dpdp-act-2023", "title": by_ref["Act"]["title"], "publisher": "Ministry of Electronics and Information Technology",
             "url": by_ref["Act"]["url"], "version_date": "2023-08-11", "retrieved": "2026-12-28", "sha256": by_ref["Act"]["sha256"],
             "verification": "verified", "verification_method": "Official PDF pinned by SHA-256 and read section by section for the DPDP evidence kit (28 Dec 2026)"},
            {"id": "dpdp-rules-2025", "title": ascii(by_ref["Rules"]["title"]), "publisher": "Gazette of India (eGazette)",
             "url": by_ref["Rules"]["url"], "version_date": "2025-11-13", "retrieved": "2026-12-28", "sha256": by_ref["Rules"]["sha256"],
             "verification": "verified", "verification_method": "Official gazette PDF pinned by SHA-256 and read rule by rule for the DPDP evidence kit (28 Dec 2026)"},
            {"id": "dpdp-rod-2026", "title": ascii(by_ref["RoD"]["title"]), "publisher": "Data Protection Board of India",
             "url": by_ref["RoD"]["url"], "version_date": "2026-10-05", "verification": "unverified",
             "note": "Wording used by the kit; the PDF was not pinned by hash."},
        ],
        "items": items,
    }
    OUT.write_text(json.dumps(pack, indent=2, ensure_ascii=True) + "\n", encoding="ascii", newline="\n")
    print(OUT.name, len(items), "items")


if __name__ == "__main__":
    main(sys.argv[1])
