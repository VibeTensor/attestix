"""Published key history: which key signed for which purpose, and when.

``DATA_DIR/key_history.json`` holds an append-only list of entries::

    {"type": "attestix.key-history/v1", "seq", "prev", "kid", "did", "alg",
     "public_key", "provider", "purposes", "valid_from", "supersedes",
     "signatures": {kid: base64url signature, ...}}

The first entry is signed by its own key. Every later entry is a rotation: it
names the key it supersedes and is signed by both the outgoing and the
incoming key, over the Attestix canonical JSON of the entry without
``signatures``. ``prev`` is the SHA-256 of the previous entry, so an entry
cannot be removed or reordered without breaking the chain. A key is valid for
a purpose from its ``valid_from`` until a later entry supersedes it for that
purpose; that end time is derived, never written.

A verifier that checks "signed by this server" asks :func:`trusted_key` for the
key of a DID at the artifact's own (signed) time and purpose. Without a history
file, only the current signer's DID is trusted, as in 0.6.

Limits: removing the newest entries is not detected by the file alone (pin
``[keys] history_root`` and publish or anchor the file); an artifact's time is
what its signer wrote, so a leaked old key can still sign backdated artifacts.
"""

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

from attestix.auth.crypto import (
    canonicalize_json,
    did_key_to_public_key,
    key_alg,
    public_key_from_alg_bytes,
    public_key_to_bytes,
    public_key_to_did_key,
    verify_raw,
)

HISTORY_TYPE = "attestix.key-history/v1"
PURPOSES = ("log", "delegation", "credentials", "anchoring")
LEGACY_START = "1970-01-01T00:00:00+00:00"


class KeyHistoryError(ValueError):
    """The key history is malformed or was tampered with."""


def history_path() -> Path:
    from attestix import config

    return config.DATA_DIR / "key_history.json"


def _when(value) -> Optional[datetime]:
    """An aware datetime from an ISO string or a Unix time, else None."""
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, tz=timezone.utc)
        if isinstance(value, datetime):
            dt = value
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _body(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "signatures"}


def _digest(entry: dict) -> str:
    return hashlib.sha256(canonicalize_json(entry)).hexdigest()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def _key_of(entry: dict):
    try:
        pk = public_key_from_alg_bytes(entry["alg"], base64.urlsafe_b64decode(entry["public_key"]))
    except Exception as exc:
        raise KeyHistoryError(f"entry {entry.get('seq')}: bad public key or unsupported algorithm") from exc
    if public_key_to_did_key(pk) != entry.get("did"):
        raise KeyHistoryError(f"entry {entry.get('seq')}: DID does not match the public key")
    return pk


def _windows(entries: List[dict]) -> List[tuple]:
    """(entry, purpose, start, end-or-None) for every key and purpose."""
    out = []
    for e in entries:
        for p in e["purposes"]:
            end = None
            for later in entries[e["seq"] + 1:]:
                if later["supersedes"] == e["kid"] and p in later["purposes"]:
                    end = _when(later["valid_from"])
                    break
            out.append((e, p, _when(e["valid_from"]), end))
    return out


def verify_entries(entries: List[dict], root: Optional[str] = None) -> List[dict]:
    """Check the whole chain; raise :class:`KeyHistoryError` on the first problem."""
    if not isinstance(entries, list) or not entries:
        raise KeyHistoryError("key history is empty")
    by_kid = {}
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("type") != HISTORY_TYPE or e.get("seq") != i:
            raise KeyHistoryError(f"entry {i}: wrong type or sequence number")
        if e.get("prev") != (_digest(entries[i - 1]) if i else None):
            raise KeyHistoryError(f"entry {i}: does not chain to the previous entry")
        purposes = e.get("purposes")
        if not isinstance(purposes, list) or not purposes or not set(purposes) <= set(PURPOSES) \
                or len(set(purposes)) != len(purposes):
            raise KeyHistoryError(f"entry {i}: purposes must be a subset of {list(PURPOSES)}")
        start = _when(e.get("valid_from"))
        if start is None or (i and start < _when(entries[i - 1]["valid_from"])):
            raise KeyHistoryError(f"entry {i}: valid_from missing or earlier than the previous entry")
        pk = _key_of(e)
        sigs = e.get("signatures") or {}
        body = canonicalize_json(_body(e))

        def signed_by(kid, key):
            try:
                return verify_raw(key, base64.urlsafe_b64decode(sigs.get(kid, "")), body)
            except Exception:
                return False

        if not signed_by(e["kid"], pk):
            raise KeyHistoryError(f"entry {i}: not signed by its own key")
        if i == 0:
            if e.get("supersedes") is not None:
                raise KeyHistoryError("entry 0 cannot supersede a key")
            if root and e["did"] != root:
                raise KeyHistoryError("entry 0 is not the pinned history root")
        else:
            old = by_kid.get(e.get("supersedes"))
            if old is None:
                raise KeyHistoryError(f"entry {i}: supersedes an unknown key")
            current = {p for (x, p, s, end) in _windows(entries[:i]) if x is old and end is None}
            if not set(purposes) <= current:
                raise KeyHistoryError(f"entry {i}: the superseded key is not current for {purposes}")
            if not signed_by(old["kid"], _key_of(old)):
                raise KeyHistoryError(f"entry {i}: not signed by the outgoing key")
        if e["kid"] in by_kid:
            raise KeyHistoryError(f"entry {i}: key id appears twice")
        by_kid[e["kid"]] = e
    return entries


_cache: dict = {}
_current: dict = {}


def signer_kid(signer) -> str:
    return getattr(signer, "kid", None) or _thumbprint(signer.public_key())


def register_current(purpose: str, signer) -> None:
    """Remember the key a selected signer uses for ``purpose`` (in process), so a
    hybrid key, which a did:key cannot carry, is known without a history. Keyed
    by key id too: a hybrid shares its classical key's DID."""
    _current[(purpose, signer.did, signer_kid(signer))] = signer.public_key()


def resolve_did(did: str, at=None, purpose: Optional[str] = None, current_key=None):
    """The public key of one of this server's DIDs, chosen by purpose and time.

    With a key history: the entry for ``did`` valid for ``purpose`` at ``at``
    (the newest one when ``at`` is None); None when no entry fits, never the
    bare did:key (a hybrid shares its classical DID). Without one:
    ``current_key`` when it is this DID's, else a single in-process signer key
    for (purpose, DID), else the did:key itself. Raises KeyHistoryError when the
    history does not verify.
    """
    entries = load(root=_root()) or []
    if any(e["did"] == did for e in entries):
        when = _when(at) if at is not None else None
        if at is not None and when is None:
            return None
        found = None
        for e, p, start, end in _windows(entries):
            if e["did"] != did or (purpose and p != purpose):
                continue
            if when is None or (start <= when and (end is None or when < end)):
                found = e
        return _key_of(found) if found else None
    if current_key is not None and public_key_to_did_key(current_key) == did:
        return current_key
    keys = {public_key_to_bytes(k): k for (p, d, _kid), k in _current.items()
            if d == did and (purpose is None or p == purpose)}
    return next(iter(keys.values())) if len(keys) == 1 else did_key_to_public_key(did)


def load(path: Optional[Path] = None, root: Optional[str] = None) -> Optional[List[dict]]:
    """The verified entries, or None when no history file exists."""
    p = Path(path) if path else history_path()
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        return None
    key = (str(p), hashlib.sha256(raw).hexdigest(), root)
    if key not in _cache:
        try:
            entries = json.loads(raw)["entries"]
        except (ValueError, KeyError, TypeError) as exc:
            raise KeyHistoryError(f"{p} is not a key history") from exc
        _cache.clear()
        _cache[key] = verify_entries(entries, root)
    return _cache[key]


def _root() -> Optional[str]:
    # A broken [keys] table is an error, never a silently dropped pin.
    from attestix import settings

    return settings.section("keys", _allowed_keys()).get("history_root")


def _allowed_keys():
    from attestix.signing import KEYS_TABLE_KEYS

    return KEYS_TABLE_KEYS


_UNSET = object()
_did_memo: tuple = (None, None)  # (key object, its did:key); keys are immutable


def _did_of(key) -> str:
    global _did_memo
    if _did_memo[0] is not key:
        _did_memo = (key, public_key_to_did_key(key))
    return _did_memo[1]


def snapshot() -> Optional[List[dict]]:
    """The verified history as trusted_key reads it; pass it as ``entries`` to
    check several keys against one read."""
    return load(root=_root())


def trusted_key(did: str, at, purpose: str, current_did: Optional[str] = None, slack_seconds: int = 0,
                current_key=None, entries=_UNSET):
    """The public key of ``did`` if it was this server's ``purpose`` key at ``at``.

    ``slack_seconds`` widens ``at`` to an interval for coarse (bucketed) times.
    Returns None when it was not (or ``at`` cannot be read). Raises
    :class:`KeyHistoryError` when the history itself does not verify.
    """
    if purpose not in PURPOSES:
        raise ValueError(f"unknown key purpose {purpose!r}")
    if entries is _UNSET:
        entries = snapshot()
    if entries is None:
        if not did or did != current_did:
            return None
        # The caller's own key when it is this DID's (a hybrid needs both halves),
        # else the did:key.
        if current_key is not None and _did_of(current_key) == did:
            return current_key
        return did_key_to_public_key(did)
    when = _when(at)
    if when is None:
        return None
    for e, p, start, end in _windows(entries):
        latest = when + timedelta(seconds=slack_seconds)
        if e["did"] == did and p == purpose and start <= latest and (end is None or when < end):
            return _key_of(e)
    return None


def current(purpose: str) -> Optional[dict]:
    """The entry currently valid for ``purpose``, or None without a history."""
    entries = load(root=_root())
    if entries is None:
        return None
    for e, p, _start, end in _windows(entries):
        if p == purpose and end is None:
            return e
    return None


def _entry(signer, seq: int, prev: Optional[str], purposes, valid_from: str, supersedes) -> dict:
    pk = signer.public_key()
    return {
        "type": HISTORY_TYPE,
        "seq": seq,
        "prev": prev,
        "kid": getattr(signer, "kid", None) or _thumbprint(pk),
        "did": signer.did,
        "alg": key_alg(pk),
        "public_key": _b64(public_key_to_bytes(pk)),
        "provider": getattr(signer, "provider", "inprocess"),
        "purposes": list(purposes),
        "valid_from": valid_from,
        "supersedes": supersedes,
    }


def _thumbprint(pk) -> str:
    import attestix_core

    return attestix_core.keys.thumbprint(key_alg(pk), public_key_to_bytes(pk))


def _save(entries: List[dict], path: Path) -> None:
    from attestix.config import _atomic_write_json

    verify_entries(entries)
    _atomic_write_json(path, {"type": HISTORY_TYPE, "entries": entries})


def rotate(old_signer, new_signer, purposes=PURPOSES, at: Optional[datetime] = None,
           path: Optional[Path] = None) -> dict:
    """Append a rotation from ``old_signer`` to ``new_signer`` for ``purposes``.

    The first rotation also writes the genesis entry for the old key, valid for
    every purpose since ``LEGACY_START`` (its real start is not recorded in 0.6).
    Returns the new entry. Both keys must be able to sign now.
    """
    from attestix.config import data_dir_lock

    purposes = list(purposes)
    p = Path(path) if path else history_path()
    with data_dir_lock():
        entries = list(load(p) or [])
        if not entries:
            genesis = _entry(old_signer, 0, None, PURPOSES, LEGACY_START, None)
            genesis["signatures"] = {genesis["kid"]: old_signer.sign(genesis)}
            entries.append(genesis)
        # By key id, newest first: a hybrid and its classical key share one DID.
        old_kid = signer_kid(old_signer)
        old = next((e for e in reversed(entries) if e["kid"] == old_kid), None)
        if old is None:
            raise KeyHistoryError("the outgoing key is not in the key history")
        when = (at or datetime.now(timezone.utc)).isoformat()
        new = _entry(new_signer, len(entries), _digest(entries[-1]), purposes, when, old["kid"])
        if any(e["kid"] == new["kid"] for e in entries):
            raise KeyHistoryError("the incoming key is already in the key history")
        new["signatures"] = {old["kid"]: old_signer.sign(new), new["kid"]: new_signer.sign(new)}
        entries.append(new)
        _save(entries, p)
        return new


def describe(path: Optional[Path] = None) -> List[dict]:
    """Entries with their derived validity per purpose, for display."""
    entries = load(path, root=_root()) or []
    rows = []
    for e, purpose, start, end in _windows(entries):
        rows.append({"kid": e["kid"], "did": e["did"], "alg": e["alg"], "provider": e["provider"],
                     "purpose": purpose, "valid_from": start.isoformat(),
                     "valid_to": end.isoformat() if end else None})
    return rows
