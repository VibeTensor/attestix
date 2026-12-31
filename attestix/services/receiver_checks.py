"""Receiver-side checks on top of ``DelegationService.verify_delegation``.

``verify_delegation`` answers whether a chain is authentic, unexpired, attenuated
and not revoked in this store. A receiver often needs two more answers:

1. Whose authority is this? The root principal is read from the signed chain
   (the delegator of the root token), never from anything an agent wrote, and can
   be compared with the principal the receiver expects.
2. Did this store actually know every token? A token this store has no record of
   has revocation status unknown. A receiver may choose to refuse such a chain
   instead of accepting it.

Nothing here re-implements verification: the chain is verified first, and only a
verified chain is read for its lineage.
"""

import base64
import json
from typing import Optional

from attestix.config import load_delegations

ACCEPT = "accept"
REFUSE = "refuse"


def _claims(token: str) -> dict:
    """Claims of a token whose signature verify_delegation has already checked."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _lineage(token: str) -> list:
    """Claims from the root token to this one, following the single parent link."""
    chain = []
    while True:
        claims = _claims(token)
        chain.append(claims)
        parents = claims.get("prf") or []
        if not parents:
            return list(reversed(chain))
        if len(parents) != 1:
            raise ValueError("a token with more than one parent has no single root principal")
        token = parents[0]


def _store_status(jtis: list) -> dict:
    data = load_delegations()
    known = {d.get("jti") for d in data.get("delegations", [])}
    revoked = {d.get("jti") for d in data.get("delegations", []) if d.get("revoked")}
    revoked |= set(data.get("revoked_ids", []))
    return {j: ("revoked" if j in revoked else "not_revoked" if j in known else "unknown") for j in jtis}


def check_chain(
    service,
    token: str,
    *,
    expected_audience: Optional[str] = None,
    expected_root: Optional[str] = None,
    on_unknown_revocation: Optional[str] = None,
) -> dict:
    """Verify a delegation chain and apply the receiver's own requirements.

    Returns the ``verify_delegation`` result extended with ``root_principal``,
    ``lineage`` (jtis, root first) and ``chain_revocation_status``. A refusal adds
    ``reason_code``: ``root_principal_mismatch`` or ``revocation_status_indeterminate``.
    ``on_unknown_revocation`` defaults to ``"refuse"`` (fail closed; see
    ``unknown_revocation_mode``); ``"accept"`` is the explicit opt-out.
    """
    from attestix.services.delegation_service import unknown_revocation_mode
    on_unknown_revocation = unknown_revocation_mode(on_unknown_revocation)
    kwargs = {"expected_audience": expected_audience} if expected_audience is not None else {}
    # The unknown-status decision is made here, with the list of unknown tokens.
    result = service.verify_delegation(token, on_unknown_revocation=ACCEPT, **kwargs)
    if not result.get("valid"):
        return result
    try:
        chain = _lineage(token)
    except ValueError as exc:
        return {"valid": False, "reason": str(exc), "reason_code": "multiple_parents"}
    jtis = [c.get("jti") for c in chain]
    status = _store_status(jtis)
    worst = "unknown" if "unknown" in status.values() else "not_revoked"
    out = {
        **result,
        "root_principal": chain[0].get("delegator"),
        "lineage": jtis,
        "chain_revocation_status": worst,
    }
    if on_unknown_revocation == REFUSE and worst == "unknown":
        return {"valid": False, "reason": "Revocation status indeterminate: a token in the chain is unknown to this store",
                "reason_code": "revocation_status_indeterminate", "lineage": jtis,
                "unknown": [j for j, s in status.items() if s == "unknown"]}
    if expected_root is not None and out["root_principal"] != expected_root:
        return {"valid": False, "reason": "Root principal of the chain is not the expected principal",
                "reason_code": "root_principal_mismatch", "root_principal": out["root_principal"],
                "lineage": jtis}
    return out
