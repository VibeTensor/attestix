"""in-toto Statement v1 attestations over exported evidence, in DSSE envelopes.

The envelope is signed with the Attestix instance key, so a counterparty can
check it with standard tools (cosign ``verify-blob-attestation``, securesystemslib
DSSE) as well as with :func:`verify_envelope`. The predicate carries the signed
log checkpoints current at attestation time, which ties the attested files to a
log state that a later truncation cannot rewrite.
"""

import base64
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional

import attestix_core

from attestix.auth.crypto import (
    canonicalize_json,
    did_key_to_public_key,
    public_key_to_bytes,
    strict_json_loads,
)

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
EVIDENCE_PREDICATE = "https://attestix.io/attestation/evidence-bundle/v1"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def statement(paths: Iterable[Path], attester: str, checkpoints: Optional[List[dict]] = None) -> dict:
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": Path(p).name, "digest": {"sha256": _sha256(Path(p))}} for p in paths],
        "predicateType": EVIDENCE_PREDICATE,
        "predicate": {
            "attester": attester,
            "attestedAt": datetime.now(timezone.utc).isoformat(),
            "checkpoints": checkpoints or [],
        },
    }


def sign_envelope(signer, stmt: dict) -> dict:
    payload = canonicalize_json(stmt)
    sig = signer.sign_bytes(attestix_core.dsse_pae(PAYLOAD_TYPE, payload))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": signer.did, "sig": base64.b64encode(sig).decode("ascii")}],
    }


def verify_envelope(envelope_json: str, signer_did: str) -> dict:
    """Return the statement if the envelope is signed by ``signer_did``; else raise ValueError."""
    public_key = public_key_to_bytes(did_key_to_public_key(signer_did))
    payload_type, payload = attestix_core.dsse_verify(envelope_json, public_key)
    if payload_type != PAYLOAD_TYPE:
        raise ValueError(f"unexpected payloadType {payload_type!r}")
    stmt = strict_json_loads(payload.decode("utf-8"))
    if stmt.get("_type") != STATEMENT_TYPE:
        raise ValueError("payload is not an in-toto Statement v1")
    return stmt


def changed_subjects(stmt: dict, paths: Iterable[Path]) -> List[str]:
    """Names of subjects whose file is missing or whose sha256 differs."""
    have = {Path(p).name: Path(p) for p in paths}
    bad = []
    for s in stmt.get("subject", []):
        p = have.get(s.get("name"))
        if p is None or _sha256(p) != s.get("digest", {}).get("sha256"):
            bad.append(s.get("name"))
    return bad
