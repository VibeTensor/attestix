"""Privacy-preserving action log: redaction, salted commitments, encryption at
rest with crypto-shredding, leak-free anchoring and selective disclosure.

What changes in a log entry (``ProvenanceService.log_action``):

- Redaction (on by default): secrets and personal data in the free-text fields
  are replaced before anything is written (built-in patterns in the Rust core,
  plus ``ATTESTIX_LOG_REDACT_PATTERNS``).
- Private mode (``ATTESTIX_LOG_PRIVATE=1`` or ``PrivacyPolicy(private=True)``):
  the free-text fields and the exact time leave the entry. The entry keeps a
  salted commitment to them and a coarse time bucket; the payload and its salt
  are encrypted under a per-subject key in the private store. Fields named in
  ``clear_fields`` stay in the entry.
- The hash chain, entry signatures and checkpoints cover the commitment, not
  the payload, so deleting a subject's key (``erase_payloads``) makes its
  payloads unreadable while every entry still verifies.

What leaves the machine: ``anchor_tick`` publishes only a Merkle root over salted
commitments to the current checkpoints plus one random leaf, signed by the
instance and co-signed by witnesses. Run it on a fixed schedule so its timing
says nothing about activity.
"""

import base64
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

import attestix_core

from attestix import config
from attestix.auth.crypto import (
    _get_key_encryption_key,
    canonicalize_json,
    did_key_to_public_key,
    public_key_to_bytes,
    verify_json_signature,
)

TEXT_FIELDS = ("input_summary", "output_summary", "decision_rationale")
#: Entry fields a redacted export may show. Free text never, unless asked.
PUBLIC_FIELDS = ("log_id", "action_type", "human_override", "timestamp", "commitment",
                 "prev_hash", "chain_hash", "checkpoint_required", "logged_by")
DISCLOSURE_TYPE = "attestix.disclosure/v1"
EXPORT_TYPE = "attestix.redacted-log/v1"
#: verify_redacted_export verdict for a complete, in-order export: row fields are not bound.
COUNT_AND_ORDER = "count_and_order"
ANCHOR_TYPE = "attestix.anchor/v1"
_PAD = 512  # sealed payloads are padded to this, so their size says little


@dataclass(frozen=True)
class PrivacyPolicy:
    redact: bool = True
    private: bool = False
    clear_fields: frozenset = frozenset()
    patterns: Tuple[str, ...] = ()
    time_bucket: int = 900

    @classmethod
    def from_env(cls) -> "PrivacyPolicy":
        env = os.environ.get
        clear = frozenset(f.strip() for f in env("ATTESTIX_LOG_CLEAR_FIELDS", "").split(",") if f.strip())
        unknown = clear - set(TEXT_FIELDS)
        if unknown:
            raise ValueError(f"ATTESTIX_LOG_CLEAR_FIELDS has unknown fields: {sorted(unknown)}")
        return cls(
            redact=env("ATTESTIX_LOG_REDACT", "1") != "0",
            private=env("ATTESTIX_LOG_PRIVATE", "0") == "1",
            clear_fields=clear,
            patterns=tuple(json.loads(env("ATTESTIX_LOG_REDACT_PATTERNS", "[]"))),
            time_bucket=int(env("ATTESTIX_LOG_TIME_BUCKET", "900")),
        )

    def scrub(self, fields: dict) -> dict:
        if not self.redact:
            return dict(fields)
        return {k: self._scrub_text(str(v)) for k, v in fields.items()}

    def _scrub_text(self, text: str) -> str:
        """Redact text; a JSON object or array stays parseable JSON.

        A plain-text pass would put an unquoted ``[REDACTED:...]`` where a long
        number was, so callers that log structured JSON could no longer parse it.
        JSON input is redacted per string and number value instead (a redacted
        number becomes a string) and re-serialized only if something changed.
        """
        patterns = list(self.patterns)
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if not isinstance(doc, (dict, list)):
            return attestix_core.redact(text, patterns)[0]
        changed = False

        def walk(v):
            nonlocal changed
            if isinstance(v, dict):
                return {walk(k): walk(x) for k, x in v.items()}
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                out = attestix_core.redact(str(v), patterns)[0]
                if out != str(v):
                    changed = True
                    return out
            return v

        doc = walk(doc)
        return json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True) if changed else text

    def bucket(self, iso: str) -> str:
        t = datetime.fromisoformat(iso)
        if self.time_bucket <= 0:
            return iso
        floored = int(t.timestamp()) // self.time_bucket * self.time_bucket
        return datetime.fromtimestamp(floored, timezone.utc).isoformat()


class KeyStore:
    """Per-subject payload keys, in an owner-only file next to the data.

    Keys are wrapped with ATTESTIX_KEY_PASSWORD when it is set. Deleting a key
    (``shred``) is the erasure: the sealed payloads become unreadable.
    """
    # ponytail: local key file; move to KMS envelope keys for shared or defence deployments.

    def __init__(self, path: Optional[Path] = None):
        self.path = path or Path(config.DATA_DIR) / ".log_keys.json"

    def _load(self) -> dict:
        if not self.path.exists():
            return {"keys": {}}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, doc: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        config._atomic_write_json(self.path, doc)

    def key(self, subject: str, create: bool = False) -> Optional[bytes]:
        doc = self._load()
        wrapped = doc["keys"].get(subject)
        kek = _get_key_encryption_key()
        if wrapped is None:
            if not create:
                return None
            raw = secrets.token_bytes(32)
            if kek:
                from cryptography.fernet import Fernet
                wrapped = "fernet:" + Fernet(kek).encrypt(raw).decode("ascii")
            else:
                wrapped = "raw:" + base64.b64encode(raw).decode("ascii")
            doc["keys"][subject] = wrapped
            self._save(doc)
            return raw
        kind, _, value = wrapped.partition(":")
        if kind == "fernet":
            if not kek:
                raise ValueError("log keys are password-protected; set ATTESTIX_KEY_PASSWORD")
            from cryptography.fernet import Fernet
            return Fernet(kek).decrypt(value.encode("ascii"))
        return base64.b64decode(value)

    def shred(self, subject: str) -> bool:
        doc = self._load()
        if doc["keys"].pop(subject, None) is None:
            return False
        self._save(doc)
        return True


def _commit_hex(salt: bytes, payload: dict) -> str:
    return attestix_core.commit(salt, canonicalize_json(payload)).hex()


def seal_payload(keys: KeyStore, subject: str, log_id: str, payload: dict) -> Tuple[str, str]:
    """Return (commitment_hex, sealed_b64). The salt travels inside the ciphertext."""
    salt = secrets.token_bytes(32)
    commitment = _commit_hex(salt, payload)
    inner = canonicalize_json({"salt": salt.hex(), "payload": payload})
    inner += b" " * (-len(inner) % _PAD)
    sealed = attestix_core.seal(keys.key(subject, create=True), inner, log_id.encode() + bytes.fromhex(commitment))
    return commitment, base64.b64encode(sealed).decode("ascii")


def open_payload(keys: KeyStore, subject: str, log_id: str, commitment: str, sealed_b64: str) -> Optional[dict]:
    """``{"salt", "payload"}``, or None when the subject's key was erased.

    Raises ValueError if the ciphertext or its commitment was tampered with.
    """
    key = keys.key(subject)
    if key is None:
        return None
    inner = json.loads(attestix_core.open(key, base64.b64decode(sealed_b64), log_id.encode() + bytes.fromhex(commitment)))
    if _commit_hex(bytes.fromhex(inner["salt"]), inner["payload"]) != commitment:
        raise ValueError(f"payload of {log_id} does not match its commitment")
    return inner


def _configured_log_key(did: str):
    """This instance's log key when it is ``did``'s and a hybrid is configured
    for logs (a hybrid is named by its classical did:key, so the did:key alone
    would downgrade it to the classical half)."""
    try:
        from attestix.signing import resolve_reference, select_signer
        _ref, opts, _scope = resolve_reference("log")
        if not (os.environ.get("ATTESTIX_SIGNER_LOG_PQ") or opts.get("pq")):
            return None
        signer = select_signer(purpose="log")
        return signer.public_key() if signer.did == did else None
    except Exception:  # noqa: BLE001 - no usable configured key: resolve from history or did:key
        return None


def _log_key(did: str, at, slack_seconds: int = 0):
    """The log key of ``did`` at ``at``, resolved as verify_audit_trail does:
    the key history, else this process's key for the DID (a hybrid needs both
    halves), else the did:key. Raises ValueError when none is valid or the
    in-process keys for the DID disagree."""
    from attestix.signing import history

    current = _configured_log_key(did)
    if current is None:
        keys = {public_key_to_bytes(k): k for (p, d, _kid), k in history._current.items()
                if d == did and p == "log"}
        if len(keys) > 1:
            raise ValueError("ambiguous log key for the signer: several keys are registered for this DID")
        current = next(iter(keys.values()), None)
    try:
        key = history.trusted_key(did, at, "log", current_did=did, slack_seconds=slack_seconds,
                                  current_key=current)
    except history.KeyHistoryError as e:
        raise ValueError(f"key history: {e}") from None
    if key is None:
        raise ValueError("no key of the signer is valid for logs at that time")
    return key


def _pk(did: str, checkpoint: Optional[dict] = None) -> bytes:
    at = checkpoint.get("timestamp") if isinstance(checkpoint, dict) else None
    return public_key_to_bytes(_log_key(did, at))


# --- selective disclosure ---------------------------------------------------

def disclose(entries: List[dict], index: int, checkpoint: dict, opening: Optional[dict]) -> dict:
    """One entry, its payload and salt (if private), and its inclusion proof.

    The other entries appear only as sibling hashes in the proof.
    """
    from attestix.audit.checkpoint import leaves

    proof = attestix_core.inclusion_proof(leaves(entries[: checkpoint["tree_size"]]), index)
    return {
        "type": DISCLOSURE_TYPE,
        "entry": entries[index],
        "index": index,
        "proof": [p.hex() for p in proof],
        "checkpoint": checkpoint,
        "salt": opening["salt"] if opening else None,
        "payload": opening["payload"] if opening else None,
    }


def verify_disclosure(disclosure: dict, signer_did: str) -> dict:
    """Check entry hash and signature, payload commitment, inclusion, checkpoint signature."""
    from attestix.services.provenance_service import ProvenanceService

    problems = []
    entry = disclosure["entry"]
    body = {k: v for k, v in entry.items() if k not in ("chain_hash", "signature")}
    if ProvenanceService._chain_hash(entry.get("prev_hash", ""), body) != entry.get("chain_hash"):
        problems.append("entry does not match its chain_hash")
    from attestix.auth.crypto import SUPPORTED_ALGS, canonical_alg, key_alg
    try:
        # The signer's log key at the entry's time, and the entry's alg must be
        # that key's: a hybrid key never verifies with its classical half alone.
        key = _log_key(signer_did, entry.get("timestamp"), 86400 if "commitment" in entry else 0)
        alg = canonical_alg(entry.get("alg", "EdDSA"))
        signed = alg in SUPPORTED_ALGS and alg == key_alg(key) and verify_json_signature(
            key, {**body, "chain_hash": entry.get("chain_hash")}, entry["signature"])
    except Exception:
        signed = False
    if not signed:
        problems.append("entry signature does not verify with the signer's log key and algorithm")
    if "commitment" in entry:
        try:
            ok = _commit_hex(bytes.fromhex(disclosure["salt"]), disclosure["payload"]) == entry["commitment"]
        except (TypeError, ValueError):
            ok = False
        if not ok:
            problems.append("payload does not open the commitment")
    try:
        size, root, _ = attestix_core.checkpoint_head(json.dumps(disclosure["checkpoint"]), _pk(signer_did, disclosure["checkpoint"]))
        included = attestix_core.verify_inclusion(
            bytes.fromhex(entry["chain_hash"]), disclosure["index"], size,
            [bytes.fromhex(p) for p in disclosure["proof"]], bytes.fromhex(root))
        if not included:
            problems.append("entry is not in the checkpointed log")
    except ValueError as e:
        problems.append(f"checkpoint: {e}")
    return {"valid": not problems, "problems": problems}


# --- redacted export --------------------------------------------------------

def redacted_export(entries: List[dict], checkpoint: Optional[dict], policy: PrivacyPolicy,
                    include_fields: Iterable[str] = ()) -> dict:
    """Public view of a log: structure, commitments and chain hashes, no free text.

    Timestamps are coarsened to the policy bucket. The checkpoint lets the
    recipient verify that the export is the whole log, in order.
    """
    keep = set(PUBLIC_FIELDS) | set(include_fields)
    rows = []
    for e in entries:
        row = {k: v for k, v in e.items() if k in keep}
        if "timestamp" in row and "timestamp" not in include_fields:
            row["timestamp"] = policy.bucket(row["timestamp"])
        rows.append(row)
    return {"type": EXPORT_TYPE, "checkpoint": checkpoint,
            "leaves": [e["chain_hash"] for e in entries], "entries": rows}


def verify_redacted_export(export: dict, signer_did: str) -> str:
    """Checkpoint status of the exported leaves: ``count_and_order`` when the
    export is the whole checkpointed log, in order, never ``verified``.

    Row fields (``action_type``, ``human_override``, ``timestamp``) are not
    bound: ``chain_hash`` covers the whole entry, the export keeps only some
    fields and coarsens timestamps, so a row cannot be recomputed. Prove one
    row's contents with :func:`disclose`. ``missing`` when rows carry
    ``checkpoint_required`` but the checkpoint is gone (the marker is itself an
    unbound row field, so stripping it too still reads ``none``).
    """
    from attestix.audit.checkpoint import MISSING, NO_CHECKPOINT, VERIFIED, _required

    c = export.get("checkpoint")
    if c is None:
        return MISSING if _required(export.get("entries", [])) else NO_CHECKPOINT
    if [e.get("chain_hash") for e in export["entries"]] != export["leaves"]:
        return "mismatch"
    status, _, _ = attestix_core.check_checkpoint(
        json.dumps(c), _pk(signer_did, c), c.get("log_id", ""), [bytes.fromhex(h) for h in export["leaves"]])
    # ponytail: binding rows needs a per-row commitment to the omitted fields
    # in the chained body (a log format change); until then, count and order only.
    return COUNT_AND_ORDER if status == VERIFIED else status


# --- anchoring --------------------------------------------------------------

def anchor_tick(signer, checkpoints: List[dict], witnesses=(), now: Optional[str] = None) -> Tuple[dict, dict]:
    """Return (public_record, private_record).

    Leaves are salted commitments to each current checkpoint plus one random
    leaf, so the root is fresh every tick and reveals neither count nor content.
    Only ``public_record`` (root, time, signatures) should leave the machine.
    """
    openings = [{"salt": secrets.token_hex(32), "checkpoint": c} for c in checkpoints]
    leaf_data = [bytes.fromhex(_commit_hex(bytes.fromhex(o["salt"]), o["checkpoint"])) for o in openings]
    leaf_data.append(secrets.token_bytes(32))
    root = attestix_core.merkle_root(leaf_data)
    when = now or datetime.now(timezone.utc).replace(second=0, microsecond=0).isoformat()
    body = {"type": ANCHOR_TYPE, "root": root.hex(), "time": when, "signer": signer.did}
    public = {**body, "signature": signer.sign(body),
              "witnesses": [{"did": w.did, "signature": w.sign(body)} for w in witnesses]}
    for i, o in enumerate(openings):
        o.update(index=i, tree_size=len(leaf_data),
                 proof=[p.hex() for p in attestix_core.inclusion_proof(leaf_data, i)])
    return public, {"anchor": public, "openings": openings}


def verify_anchor(record: dict, signer_did: str, witness_dids: Iterable[str] = ()) -> bool:
    body = {k: record[k] for k in ("type", "root", "time", "signer")}
    if record.get("type") != ANCHOR_TYPE or record.get("signer") != signer_did:
        return False
    sigs = {signer_did: record.get("signature")}
    sigs.update({w.get("did"): w.get("signature") for w in record.get("witnesses", [])})
    for did in [signer_did, *witness_dids]:
        try:
            if not sigs.get(did) or not verify_json_signature(did_key_to_public_key(did), body, sigs[did]):
                return False
        except Exception:
            return False
    return True


def verify_anchor_opening(record: dict, opening: dict) -> bool:
    """True if ``opening["checkpoint"]`` was committed to in ``record``'s root."""
    leaf = bytes.fromhex(_commit_hex(bytes.fromhex(opening["salt"]), opening["checkpoint"]))
    return attestix_core.verify_inclusion(leaf, opening["index"], opening["tree_size"],
                                          [bytes.fromhex(p) for p in opening["proof"]],
                                          bytes.fromhex(record["root"]))
