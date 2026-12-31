"""OSCAL 1.2 export of a regulation pack: one catalog and one profile per role.

The catalog's controls are the pack items, grouped as in the pack, with the
citation as label, our obligation summary as the statement, and the Attestix
evidence and limits as guidance. Sources go to back-matter with their SHA-256.
Each profile imports the catalog and selects the items for one role.
"""

import uuid
from typing import Dict

OSCAL_VERSION = "1.2.3"
NS = "https://attestix.io/ns/oscal"
_UUID_NS = uuid.UUID("3b0d3c5e-8f0a-4d7c-9a7e-2c1f6b9d4e21")


def _u(name: str) -> str:
    return str(uuid.uuid5(_UUID_NS, name))


def _meta(pack, title: str) -> dict:
    return {"title": title, "last-modified": f"{pack.data['last_reviewed']}T00:00:00Z",
            "version": pack.version, "oscal-version": OSCAL_VERSION, "remarks": pack.data["notice"]}


def _control(pack, item: dict, res: Dict[str, str]) -> dict:
    cid = item["id"]
    cit = item["citation"]
    ev = "; ".join(f"{e['record']} ({', '.join(e['fields'])})" if e["fields"] else e["record"]
                   for e in item["evidence"]) or "none"
    a = item["applicability"]
    props = [
        {"name": "label", "value": cit["ref"]},
        {"name": "citation-verified", "ns": NS, "value": str(cit["verified"]).lower()},
        {"name": "lawyer-review", "ns": NS, "value": str(item["lawyer_review"]).lower()},
        {"name": "in-force", "ns": NS, "value": a["in_force"]},
        *({"name": "role", "ns": NS, "value": r} for r in a["roles"]),
        *({"name": "risk-class", "ns": NS, "value": r} for r in a.get("risk_classes", [])),
        *({"name": "condition", "ns": NS, "value": c} for c in a.get("conditions", [])),
    ]
    guidance = f"Attestix records that support evidence: {ev}. Attestix cannot: {item['attestix_cannot']}"
    if item["lawyer_review"]:
        guidance += f" Lawyer review: {item['lawyer_note']}"
    return {
        "id": cid, "title": item["title"], "props": props,
        "links": [{"href": "#" + res[cit["source"]], "rel": "reference", "text": cit.get("title", cit["ref"])}],
        "parts": [{"id": f"{cid}_smt", "name": "statement", "prose": item["obligation"]},
                  {"id": f"{cid}_gdn", "name": "guidance", "prose": guidance}],
    }


def catalog_file(pack) -> str:
    return f"{pack.id}-catalog.json"


def to_oscal(pack) -> Dict[str, dict]:
    """Return ``{file name: OSCAL document}``: the catalog and one profile per role."""
    res = {s["id"]: _u(f"{pack.id}:{pack.version}:source:{s['id']}") for s in pack.data["sources"]}
    resources = []
    for s in pack.data["sources"]:
        rlink = {"href": s["url"]}
        if s.get("sha256"):
            rlink["hashes"] = [{"algorithm": "SHA-256", "value": s["sha256"]}]
        resources.append({
            "uuid": res[s["id"]], "title": s["title"],
            "props": [{"name": "verification", "ns": NS, "value": s["verification"]}],
            "rlinks": [rlink], "remarks": s.get("verification_method") or s.get("note", ""),
        })
    names = {g["id"]: g["title"] for g in pack.data.get("groups", [])}
    grouped: Dict[str, list] = {}
    for item in pack.items:
        grouped.setdefault(item.get("group", "items"), []).append(_control(pack, item, res))
    groups = [{"id": g, "title": names.get(g, "Items"), "controls": c} for g, c in grouped.items()]
    meta = _meta(pack, f"{pack.title} (Attestix regulation pack {pack.id} {pack.version})")
    meta["props"] = [{"name": "pack-digest", "ns": NS, "value": pack.digest}]
    if pack.data.get("copyright"):
        meta["remarks"] += " " + pack.data["copyright"]
    docs = {catalog_file(pack): {"catalog": {
        "uuid": _u(f"{pack.id}:{pack.version}:catalog"), "metadata": meta,
        "groups": groups, "back-matter": {"resources": resources}}}}
    for role, desc in pack.data["roles"].items():
        ids = [i["id"] for i in pack.items if role in i["applicability"]["roles"]]
        docs[f"{pack.id}-profile-{role}.json"] = {"profile": {
            "uuid": _u(f"{pack.id}:{pack.version}:profile:{role}"),
            "metadata": _meta(pack, f"{pack.title}: items for {desc}"),
            "imports": [{"href": catalog_file(pack), "include-controls": [{"with-ids": ids}]}],
        }}
    return docs
