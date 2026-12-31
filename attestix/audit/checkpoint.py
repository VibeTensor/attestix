"""Signed checkpoints (signed tree heads) for the hash-chained action log.

A hash chain shows each entry links to the one before it, but a chain with its
newest entries cut off is still a valid chain. A checkpoint closes that gap: it
signs the entry count and the RFC 9162 Merkle root of the entries' ``chain_hash``
values, so a log shorter than its checkpoint (truncation), or one whose covered
entries were deleted, reordered or edited, fails verification. The construction
is the signed tree head of Certificate Transparency and Sigstore Rekor, and the
tree is the one KYA-OS ``audit_merkle`` verifies.

Hashing and verification run in the Rust core (``attestix_core``). Signing stays
behind the :class:`~attestix.signing.Signer` seam, over the same canonical JSON
as every other Attestix signature, so a KMS signer works unchanged and
``auth.crypto.verify_json_signature`` also accepts a checkpoint.

A checkpoint stored next to the log can be deleted together with it. Hand the
latest checkpoint to someone else (``attestix audit --export-checkpoint`` or the
in-toto statement from ``attestix attest``) and later verify against that copy
with ``attestix audit --checkpoint``.
"""

import json
import logging
from datetime import datetime, timezone
from typing import List, Optional, Union
from urllib.parse import quote

import attestix_core

from attestix.auth.crypto import public_key_to_bytes

logger = logging.getLogger("attestix.checkpoint")
_NO_KEY = "the signer's key could not be resolved at the checkpoint's time (details in the log)"
_BAD_HEAD = "the checkpoint does not parse or its signature does not verify (details in the log)"

CHECKPOINT_TYPE = attestix_core.CHECKPOINT_TYPE

#: The log has no checkpoint and nothing says it should (written before 0.5.2).
NO_CHECKPOINT = "none"
#: Entries were written by a checkpointing version, but the checkpoint is gone.
MISSING = "missing"
VERIFIED = "verified"
#: Every status that means the log or its checkpoint cannot be trusted.
FAILED = frozenset({"truncated", "mismatch", "bad_signature", "wrong_log", "malformed", MISSING})

#: Entry field (inside the signed, chained body) that marks a checkpointed log,
#: so removing the stored checkpoint cannot downgrade the log to NO_CHECKPOINT.
REQUIRED_FIELD = "checkpoint_required"
#: Event id prefix (inside the hashed event body) of an audit event that extends
#: a checkpointed chain: the same guard for the audit event chain.
EVENT_ID_PREFIX = "evt:cp:"


def _required(entries: List[dict]) -> bool:
    return any(e.get(REQUIRED_FIELD) or str(e.get("event_id", "")).startswith(EVENT_ID_PREFIX)
               for e in entries)


def log_id_for(entries: List[dict]) -> Optional[str]:
    """Log id of an action log, named after its first entry, not the agent.

    Exported checkpoints and anchors then carry no agent identifier. Printable
    ASCII. None for an empty log (verification then uses the checkpoint's own).
    """
    if not entries:
        return None
    return "provenance/audit_log/" + quote(str(entries[0].get("log_id", "")), safe=":@._-")


def event_log_id_for(events: List[dict]) -> Optional[str]:
    """Log id of a tenant's audit event chain, named after its first event (not
    the tenant, so an exported checkpoint names neither tenant nor agent)."""
    if not events:
        return None
    return "audit/events/" + quote(str(events[0].get("event_id", "")), safe=":@._-")


def find(rows: List[dict], agent_id: str) -> Optional[dict]:
    """Stored checkpoint for ``agent_id``. Rows are a list so ``purge_agent_data``
    removes them with the rest of the agent's records."""
    for row in rows:
        if row.get("agent_id") == agent_id:
            return row.get("checkpoint")
    return None


def put(rows: List[dict], agent_id: str, checkpoint: dict) -> None:
    rows[:] = [r for r in rows if r.get("agent_id") != agent_id]
    rows.append({"agent_id": agent_id, "checkpoint": checkpoint})


def _leaf(entry: dict) -> bytes:
    value = str(entry.get("chain_hash", ""))
    try:
        return bytes.fromhex(value)
    except ValueError:
        return value.encode("utf-8")  # a tampered value still lands in the tree


def leaves(entries: List[dict]) -> List[bytes]:
    return [_leaf(e) for e in entries]


def sign_checkpoint(signer, log_id: str, entries: List[dict]) -> dict:
    """Signed tree head over ``entries`` (oldest first)."""
    return sign_head(signer, log_id, len(entries), attestix_core.merkle_root(leaves(entries)).hex())


def sign_head(signer, log_id: str, tree_size: int, root_hash: str) -> dict:
    """Signed tree head for a root computed elsewhere (e.g. from a compact range)."""
    body = {
        "type": CHECKPOINT_TYPE,
        "log_id": log_id,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "signer": signer.did,
    }
    return {**body, "signature": signer.sign(body)}


def trusted_signer(checkpoint, current_did: str, purpose: str = "log", current_key=None) -> str:
    """The checkpoint's own signer when the key history says it was this
    server's ``purpose`` key at the checkpoint's time, else ``current_did``
    (so an untrusted signer fails as a bad signature, never passes)."""
    from attestix.signing import history

    try:
        c = json.loads(checkpoint) if isinstance(checkpoint, str) else checkpoint
        did = c.get("signer")
        if did and history.trusted_key(did, c.get("timestamp"), purpose, current_did,
                                       current_key=current_key) is not None:
            return did
    except Exception:
        pass
    return current_did


def verify_checkpoint(
    checkpoint: Optional[Union[dict, str]],
    signer_did: str,
    log_id: Optional[str],
    entries: List[dict],
    current_key=None,
    purpose: str = "log",
) -> dict:
    """Check ``entries`` against ``checkpoint``.

    ``checkpoint`` may be a dict or the raw JSON text (pass text for files from
    outside so duplicate keys are rejected). Returns ``{"status", "tree_size",
    "entries", "uncovered_entries", "detail"}``; ``status`` is in :data:`FAILED`
    when the log was tampered with or the checkpoint is not trustworthy.
    """
    n = len(entries)
    if checkpoint is None:
        status = MISSING if _required(entries) else NO_CHECKPOINT
        detail = (
            "entries require a checkpoint but none was found"
            if status == MISSING
            else "log predates signed checkpoints; a removed tail cannot be detected"
        )
        return {"status": status, "tree_size": 0, "entries": n, "uncovered_entries": n, "detail": detail}
    text = checkpoint if isinstance(checkpoint, str) else json.dumps(checkpoint)
    if log_id is None:
        try:
            log_id = str(json.loads(text).get("log_id", ""))
        except (ValueError, AttributeError):
            log_id = ""
    from attestix.signing.history import KeyHistoryError, resolve_did

    # The key valid for this purpose at the checkpoint's own time (hybrids: the whole key).
    try:
        at = json.loads(text).get("timestamp")
        key = resolve_did(signer_did, at=at, purpose=purpose, current_key=current_key)
    except (ValueError, AttributeError, KeyHistoryError) as e:
        logger.warning("checkpoint signer key not resolved: %s", e)
        key, why = None, _NO_KEY
    else:
        why = "no key of the signer is valid for this purpose at the checkpoint's time"
    if key is None:
        return {"status": "bad_signature", "tree_size": 0, "entries": n, "uncovered_entries": 0, "detail": why}
    public_key = public_key_to_bytes(key)
    status, size, detail = attestix_core.check_checkpoint(text, public_key, log_id, leaves(entries))
    uncovered = n - size if status == VERIFIED else 0
    return {"status": status, "tree_size": size, "entries": n, "uncovered_entries": uncovered, "detail": detail}


def frontier_root(frontier: List[str]) -> str:
    """Root (hex) of an RFC 9162 compact range stored as hex subtree hashes."""
    return attestix_core.merkle_frontier_root([bytes.fromhex(h) for h in frontier]).hex()


def extend(frontier: List[str], size: int, entry: dict) -> List[str]:
    """The compact range after appending ``entry`` (O(log n), not O(n))."""
    return [h.hex() for h in attestix_core.merkle_append([bytes.fromhex(h) for h in frontier], size, _leaf(entry))]


def verify_head(checkpoint, signer_did: str, log_id: str, tree_size: int, frontier: List[str],
                current_key=None, purpose: str = "log") -> dict:
    """O(log n) check before an append: the stored signed checkpoint verifies
    and names exactly this log, size and the stored compact range's root.

    Keeps the "never sign over a cut or edited log" rule without reading the
    log: an edited range no longer matches the signed root, and a cut log no
    longer ends at the stored head (the caller checks the last entry)."""
    if checkpoint is None:
        return {"status": MISSING, "detail": "the log has a compact range but no checkpoint"}
    text = checkpoint if isinstance(checkpoint, str) else json.dumps(checkpoint)
    from attestix.signing.history import KeyHistoryError, resolve_did

    try:
        key = resolve_did(signer_did, at=json.loads(text).get("timestamp"), purpose=purpose, current_key=current_key)
    except (ValueError, AttributeError, KeyHistoryError) as e:
        logger.warning("checkpoint signer key not resolved: %s", e)
        return {"status": "bad_signature", "detail": _NO_KEY}
    if key is None:
        return {"status": "bad_signature", "detail": "no key of the signer is valid for this purpose at the checkpoint's time"}
    try:
        size, root, signed_log = attestix_core.checkpoint_head(text, public_key_to_bytes(key))
    except ValueError as e:
        logger.warning("checkpoint head does not verify: %s", e)
        return {"status": "bad_signature", "detail": _BAD_HEAD}
    if signed_log != log_id:
        return {"status": "wrong_log", "detail": f"checkpoint is for {signed_log}, not {log_id}"}
    if size != tree_size or root != frontier_root(frontier):
        return {"status": "mismatch", "detail": "the stored compact range does not match the signed checkpoint"}
    return {"status": VERIFIED, "detail": ""}
