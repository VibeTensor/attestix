"""``attestix migrate``: copy every tenant and collection between backends,
then prove nothing changed.

The copy is record for record (no re-encoding of what signatures cover). The
checks after it:

1. Record digests: sha256 over each record's RFC 8785 form, compared in order
   per tenant, document and list (so per-tenant order is checked too).
2. Chain heads: the last ``chain_hash`` of every tenant's audit event chain and
   of every agent's provenance action log.
3. Checkpoints and signatures, with the existing verify functions run against
   the source and then the destination: ``AuditEventEmitter.verify`` per
   tenant, ``ProvenanceService.verify_audit_trail`` per agent,
   ``IdentityService.verify_identity`` and ``CredentialService.verify_credential``
   per record. Each verdict must be the same on both sides.

The source is only read. The destination must be empty.
"""

import json
from typing import Dict

from attestix.storage.repository import (
    DEFAULT_TENANT, DOCUMENTS, JOURNAL_SEQ_KEY, Repository, has_records, record_digest,
)


def _volatile_free(result):
    """A verdict without fields that change between two calls (times)."""
    if isinstance(result, dict):
        return {k: _volatile_free(v) for k, v in result.items()
                if not k.endswith("_at") and k not in ("timestamp", "checked", "now")}
    if isinstance(result, list):
        return [_volatile_free(v) for v in result]
    return result


def _first_difference(a, b) -> int:
    return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))


def compare_records(source: Repository, dest: Repository) -> list:
    """Mismatches between the two stores, by record digest."""
    problems = []
    src, dst = set(source.partitions()), set(dest.partitions())
    for tenant, document in sorted(src | dst):
        a = source.load_partition(tenant, document) if (tenant, document) in src else {}
        b = dest.load_partition(tenant, document) if (tenant, document) in dst else {}
        for key in sorted((set(a) | set(b)) - {JOURNAL_SEQ_KEY}):
            va, vb = a.get(key), b.get(key)
            if isinstance(va, list) or isinstance(vb, list):
                da = [record_digest(r) for r in va or []]
                db = [record_digest(r) for r in vb or []]
                if da != db:
                    problems.append(f"{tenant}/{document}.{key}: {len(da)} records in the source, {len(db)} in the "
                                    f"destination, first difference at position {_first_difference(da, db)}")
            elif record_digest(va if va is not None else {}) != record_digest(vb if vb is not None else {}):
                problems.append(f"{tenant}/{document}.{key}: the value differs")
    return problems


def verdicts(repo: Repository) -> Dict[str, dict]:
    """Chain heads and the verify functions' verdicts for everything in ``repo``."""
    from attestix import config
    from attestix.audit import checkpoint as cp
    from attestix.audit.emitter import AuditEventEmitter
    from attestix.audit.events import verify_chain
    from attestix.services.credential_service import CredentialService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService

    out = {"audit_chains": {}, "provenance_logs": {}, "identities": {}, "credentials": {}}
    with config.use_repository(repo):
        for tenant, document in repo.partitions():
            if document != "audit":
                continue
            part = repo.load_partition(tenant, "audit")
            events, rows = part.get("events", []), part.get("checkpoints", [])
            signer = next((r["checkpoint"].get("signer") for r in rows if isinstance(r.get("checkpoint"), dict)), None)
            if signer:
                v = AuditEventEmitter(repository=repo).verify(tenant, signer_did=signer)
                verdict = {"valid": v["valid"], "checkpoint": v["checkpoint"]["status"], "problems": v["problems"]}
            elif events:
                chain = verify_chain(events)
                verdict = {"valid": chain.valid, "checkpoint": cp.NO_CHECKPOINT, "problems": []}
            else:
                continue
            verdict["events"] = len(events)
            verdict["head"] = events[-1].get("chain_hash") if events else None
            out["audit_chains"][tenant] = verdict

        main = {d: repo.load_partition(DEFAULT_TENANT, d) for d in ("provenance", "identities", "credentials")}
        prov = ProvenanceService()
        for agent in sorted({e.get("agent_id") for e in main["provenance"].get("audit_log", [])} - {None}):
            v = prov.verify_audit_trail(agent)
            out["provenance_logs"][agent] = {
                "valid": v.get("valid"), "status": (v.get("checkpoint") or {}).get("status"),
                "entries": v.get("entries_checked"), "head": v.get("last_chain_hash"),
                "problems": v.get("problems", [])}
        ident = IdentityService()
        for row in main["identities"].get("agents", []):
            if isinstance(row, dict) and row.get("agent_id"):
                out["identities"][row["agent_id"]] = _volatile_free(ident.verify_identity(row["agent_id"]))
        creds = CredentialService()
        for row in main["credentials"].get("credentials", []):
            if isinstance(row, dict) and row.get("id"):
                out["credentials"][row["id"]] = _volatile_free(creds.verify_credential(row["id"]))
    return out


def migrate(source: Repository, dest: Repository) -> dict:
    """Copy ``source`` into the empty ``dest`` and verify; returns the report.
    Raises ValueError when ``dest`` already holds records."""
    if any(has_records(dest.load_partition(t, d)) for t, d in dest.partitions()):
        raise ValueError(f"the destination {dest.describe()} is not empty; migrate into an empty store")
    parts = sorted(source.partitions(), key=lambda p: (p[0] != DEFAULT_TENANT, p))
    records = 0
    for tenant, document in parts:
        data = source.load_partition(tenant, document)
        records += sum(len(v) for k, v in data.items() if k != JOURNAL_SEQ_KEY and isinstance(v, (list, dict)))
        dest.import_partition(tenant, document, data)
    for document in DOCUMENTS:
        dest.invalidate(document)  # verify what is stored, not a cached copy

    mismatches = compare_records(source, dest)
    before, after = verdicts(source), verdicts(dest)
    for kind in before:
        for name in sorted(set(before[kind]) | set(after[kind])):
            a, b = before[kind].get(name), after[kind].get(name)
            if json.dumps(a, sort_keys=True, default=str) != json.dumps(b, sort_keys=True, default=str):
                mismatches.append(f"{kind} {name}: verdict in the source {a!r}, in the destination {b!r}")
    return {
        "from": source.describe(),
        "to": dest.describe(),
        "partitions": len(parts),
        "records": records,
        "ok": not mismatches,
        "mismatches": mismatches,
        "verified": after,
    }
