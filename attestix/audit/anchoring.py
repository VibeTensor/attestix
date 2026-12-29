"""Portable anchoring: provider registry, ``anchor_tick`` wiring and the audit report.

Built-in providers (none, witness, rfc3161, evm) live in the Rust core
(``attestix_core.anchor``, part of the attestix-core wheel). Others register
through the ``attestix.anchor_providers`` entry point and are loaded only when
a config names their type. With no config the provider is ``none``: nothing
leaves the host.

What is published is one C2SP signed-note checkpoint (c2sp.org/tlog-checkpoint)
of the deployment log: an RFC 6962 tree whose leaves are the salted tick roots,
one per tick. Per-agent checkpoints stay private inside each tick, and the
checkpoint size counts ticks on a fixed schedule, not log activity. Successive
checkpoints are prefix-consistent, so C2SP witnesses can check them against each
other. Verification uses the receipt and the verifier's own trust file, never
the writer's config, keys or RPC. Config files hold references, never secrets.
"""

import hashlib
import json
import os
import tomllib
from datetime import datetime, timedelta, timezone
from importlib import metadata
from pathlib import Path
from typing import Iterable, List, Optional, Protocol

from attestix import config as _config
from attestix.audit import checkpoint as cp
from attestix.audit import privacy

BUILTIN = ("none", "witness", "rfc3161", "evm")
#: Native providers compiled in only by a cargo feature of attestix-core (crates/attestix-py).
#: Their receipts are plain evm receipts, so verifying never needs them.
OPTIONAL_NATIVE = ("erc4337",)
CONFIG_ENV = "ATTESTIX_ANCHORING_CONFIG"
ENTRY_POINT_GROUP = "attestix.anchor_providers"
_CONFIG_KEYS = {"anchoring", "provider", "verify"}
_TRUST_KEYS = ("log", "witness", "rfc3161", "evm")
_TRUST_VERIFY_KEYS = ("policy", "at_least", "require", "interval")
CHECKPOINT_TYPE = "attestix.anchor-checkpoint/v1"
RECEIPT_TYPE = "attestix.anchor-receipt/v1"
#: Plugin names that would shadow a built-in, the legacy reader or a native trust section.
_RESERVED = set(BUILTIN) | set(OPTIONAL_NATIVE) | set(_TRUST_KEYS) | {"legacy_eas"}
#: Same caps as the native strict parser (attestix-anchor receipt.rs MAX_INPUT).
MAX_RECEIPT = 256 * 1024
#: The native verifier's answer once strict parse, root, log key and inclusion
#: all pass for a provider it has no verifier for: the plugin is asked next.
_NATIVE_LEFT_TO_PLUGIN = ("unsupported", "no verifier for this provider")
_CLOCK_SKEW = timedelta(minutes=5)
STATES = ("VERIFIED", "PENDING", "STALE", "UNVERIFIED", "NOT ANCHORED", "NOT CONFIGURED", "INVALID")


class AnchorProvider(Protocol):
    """Third-party provider, built by its entry point as ``factory(name, table)``.

    ``publish`` and ``verify`` both get ``root`` = SHA-256 of the checkpoint
    body (:func:`checkpoint_digest`). ``publish`` returns ``{"proof": {...},
    "status": "final"|"pending"}``; the framework writes the rest of the
    receipt (tick root, checkpoint, inclusion proof). ``verify`` runs only after
    the native checks pass, only when the verifier's trust file has a top-level
    key named after the plugin type, and must work with ``table == {}``:
    verifying never needs writer config.
    """

    def describe(self) -> dict: ...
    def publish(self, root: bytes, metadata: dict) -> dict: ...
    def verify(self, receipt: dict, root: bytes, trust: dict) -> dict: ...


def _native():
    try:
        from attestix_core import anchor
    except ImportError as e:  # pragma: no cover - exercised only on a broken install
        raise RuntimeError("the native core is missing: reinstall attestix (it depends on attestix-core)") from e
    return anchor


def _is_native(kind) -> bool:
    return kind in BUILTIN or (kind in OPTIONAL_NATIVE and kind in getattr(_native(), "BUILTIN", ()))


def _plugin(kind: str):
    if kind in OPTIONAL_NATIVE:
        raise ValueError(f"anchor provider type {kind!r} is not in this attestix-core build (build it with the {kind} feature)")
    if kind in _RESERVED:
        raise ValueError(f"anchor provider type {kind!r} is reserved (no {ENTRY_POINT_GROUP} entry point may use it)")
    eps = [ep for ep in metadata.entry_points(group=ENTRY_POINT_GROUP) if ep.name == kind]
    if len(eps) > 1:
        raise ValueError(f"{len(eps)} {ENTRY_POINT_GROUP} entry points are named {kind!r}: refusing to pick one")
    if not eps:
        raise ValueError(f"unknown anchor provider type {kind!r} (no {ENTRY_POINT_GROUP} entry point)")
    return eps[0].load()


def _plugin_receipt(name: str, kind: str, bundle: dict, out) -> dict:
    """The framework's receipt around a plugin's ``proof``, in the native v1 shape."""
    proof = out.get("proof", {}) if isinstance(out, dict) else None
    status = out.get("status", "final") if isinstance(out, dict) else None
    if not isinstance(proof, dict) or status not in ("final", "pending"):
        raise ValueError("plugin publish must return {'proof': {...}, 'status': 'final'|'pending'}")
    pb = public_bundle(bundle)
    receipt = {"type": RECEIPT_TYPE, "provider": kind, "provider_version": 1, "instance": name,
               "root": pb["leaf"], "hash_alg": "sha-256", "checkpoint": pb["checkpoint"],
               "inclusion": {"index": pb["index"], "proof": pb["inclusion"]}, "status": status,
               "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "proof": proof}
    if len(json.dumps(receipt)) > MAX_RECEIPT:
        raise ValueError(f"plugin receipt is larger than {MAX_RECEIPT} bytes")
    return receipt


def _dumps(obj) -> str:
    # TOML dates and datetimes become RFC 3339 text; a naive datetime has no
    # offset and is rejected by the Rust parser, never guessed.
    return json.dumps(obj, default=lambda v: v.isoformat())


def config_path(path=None) -> Path:
    return Path(path or os.environ.get(CONFIG_ENV) or _config.DATA_DIR / "anchoring.toml")


def load_config(path=None) -> dict:
    """``anchoring.toml``; a missing default file means provider ``none``."""
    p = config_path(path)
    if not p.exists():
        if path is not None:
            raise FileNotFoundError(f"anchoring config {p} not found")
        return {"anchoring": {"providers": []}, "provider": {}, "verify": {}}
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    unknown = set(cfg) - _CONFIG_KEYS
    if unknown:
        raise ValueError(f"unknown anchoring config sections: {sorted(unknown)}")
    for name in cfg.get("anchoring", {}).get("providers", []):
        if name not in cfg.get("provider", {}):
            raise ValueError(f"provider {name!r} is listed but has no [provider.{name}] table")
    cfg["_dir"] = str(p.parent)
    return cfg


def journal_path(cfg: dict) -> str:
    j = cfg.get("anchoring", {}).get("journal")
    base = Path(cfg.get("_dir") or _config.DATA_DIR)
    return str(base / j) if j else str(_config.DATA_DIR / "anchor-journal.jsonl")


def load_trust(path) -> dict:
    """The verifier's trust file (TOML). TSA ``roots`` may be PEM paths relative to it.

    An optional ``[verify]`` table (``policy``, ``at_least``, ``require``,
    ``interval``) is the verifier's own verify policy."""
    p = Path(path)
    t = tomllib.loads(p.read_text(encoding="utf-8"))
    v = t.get("verify", {})
    unknown = set(v) - set(_TRUST_VERIFY_KEYS) if isinstance(v, dict) else {"(not a table)"}
    if unknown:
        raise ValueError(f"unknown keys in the trust file's [verify]: {sorted(unknown)}")
    if v.get("policy", "any") not in ("any", "all"):
        raise ValueError("trust file [verify] policy must be \"any\" or \"all\"")
    at_least = v.get("at_least", 0)
    if type(at_least) is not int or at_least < 0:
        raise ValueError("trust file [verify] at_least must be a whole number")
    if not isinstance(v.get("require", []), list) or not all(isinstance(x, str) for x in v.get("require", [])):
        raise ValueError("trust file [verify] require must be a list of names")
    if "interval" in v:
        parse_interval(v["interval"])
    for tsa in t.get("rfc3161", []):
        tsa["roots"] = [r if r.lstrip().startswith("-----BEGIN") else (p.parent / r).read_text(encoding="utf-8")
                        for r in tsa.get("roots", [])]
    return t


def _fail(name, kind, detail, error="permanent") -> dict:
    return {"ok": False, "instance": name, "provider": kind, "error": error, "detail": str(detail)[:300]}


def native_available() -> bool:
    try:
        _native()
    except RuntimeError:
        return False
    return True


def origin(signer, cfg: Optional[dict] = None) -> str:
    """The log's origin line (also its key name). Set ``[anchoring] origin`` to a
    stable URL-like name before registering with witnesses."""
    return (cfg or {}).get("anchoring", {}).get("origin") or f"attestix/{signer.did}"


def _ed25519_only(signer) -> None:
    if getattr(signer, "alg", "EdDSA") != "EdDSA":
        raise ValueError(
            f"the deployment log is a C2SP signed note, which Attestix signs with Ed25519 only; "
            f"the log key is {signer.alg}. Configure an EdDSA key for [keys.log] to anchor.")


def log_vkey(signer, cfg: Optional[dict] = None) -> str:
    """C2SP verifier key of the deployment log, for witnesses and trust files."""
    from attestix.auth.crypto import public_key_to_bytes

    _ed25519_only(signer)
    return _native().log_vkey(origin(signer, cfg), public_key_to_bytes(signer.public_key()))


def tick_roots(data: dict) -> List[str]:
    # ponytail: the deployment log is the list of stored ticks; pruning ticks
    # would break it, so log retention must keep tick roots (they are 32 bytes).
    return [t["anchor"]["root"] for t in data.get("anchor_ticks", [])]


def deployment_checkpoint(data: dict, signer, cfg: Optional[dict] = None) -> dict:
    """Sign the deployment checkpoint over every stored tick root. Returns the
    publish input ``{"checkpoint", "index", "leaves"}`` for the newest tick."""
    from attestix.auth.crypto import public_key_to_bytes

    _ed25519_only(signer)
    leaves = tick_roots(data)
    body = _native().checkpoint_body(origin(signer, cfg), leaves)
    note = _native().checkpoint_note(body, public_key_to_bytes(signer.public_key()), signer.sign_bytes(body))
    return {"checkpoint": note, "index": len(leaves) - 1, "leaves": leaves}


def public_bundle(bundle: dict) -> dict:
    """What `attestix anchor -o` writes: the checkpoint and the newest tick's inclusion proof."""
    import attestix_core

    leaves = [bytes.fromhex(x) for x in bundle["leaves"]]
    proof = attestix_core.inclusion_proof(leaves, bundle["index"])
    return {"type": CHECKPOINT_TYPE, "checkpoint": bundle["checkpoint"], "leaf": bundle["leaves"][bundle["index"]],
            "index": bundle["index"], "inclusion": [p.hex() for p in proof]}


def checkpoint_digest(note: str) -> bytes:
    """SHA-256 of the checkpoint body: the value providers anchor."""
    return hashlib.sha256(note.split("\n\n", 1)[0].encode() + b"\n").digest()


def publish(bundle: dict, cfg: Optional[dict] = None) -> List[dict]:
    """Publish the deployment checkpoint to every configured provider, independently.

    Returns one result per provider: ``{"ok", "instance", "provider", "status",
    "receipt"}`` or ``{"ok": False, ..., "error", "detail"}``. One failure never
    blocks another, and nothing here raises for a provider failure.
    """
    cfg = load_config() if cfg is None else cfg
    results = []
    for name in cfg.get("anchoring", {}).get("providers", []):
        table = cfg.get("provider", {}).get(name, {})
        kind = table.get("type")
        try:
            if _is_native(kind):
                out = _native().publish(name, _dumps(table), json.dumps(bundle), journal_path(cfg))
                results.append(json.loads(out))
            else:
                out = _plugin(kind)(name, table).publish(checkpoint_digest(bundle["checkpoint"]), bundle)
                receipt = _plugin_receipt(name, kind, bundle, out)
                results.append({"ok": True, "instance": name, "provider": kind,
                                "status": receipt["status"], "receipt": receipt})
        except Exception as e:  # a broken provider must not stop the others
            results.append(_fail(name, kind, f"{type(e).__name__}: {e}"))
    return results


def refresh(receipt: dict, cfg: Optional[dict] = None) -> dict:
    """Finish a pending receipt (chain finality). Never resubmits."""
    cfg = load_config() if cfg is None else cfg
    name = receipt.get("instance", "")
    table = cfg.get("provider", {}).get(name)
    if table is None or not _is_native(table.get("type")):
        return _fail(name, receipt.get("provider"), "provider is not configured here", "retryable")
    try:
        return json.loads(_native().refresh(name, _dumps(table), json.dumps(receipt), journal_path(cfg)))
    except Exception as e:
        return _fail(name, receipt.get("provider"), f"{type(e).__name__}: {e}")


def verify(receipt: dict, root_hex: str, trust: Optional[dict] = None, offline: bool = False) -> dict:
    """Verify one receipt for ``root_hex`` with the verifier's trust. Never raises.

    Every receipt, built-in or plugin, first goes through the native verifier:
    strict parse (size caps, unknown fields), receipt root equal to the tick
    root, the checkpoint signed by a trusted log key, the inclusion proof. A
    plugin is asked only after that, and only if the trust file names it."""
    trust = trust or {}
    kind = receipt.get("provider") if isinstance(receipt, dict) else None
    try:
        native_trust = {k: trust[k] for k in _TRUST_KEYS if k in trust}
        if kind not in BUILTIN and kind != "legacy_eas" and kind not in trust:
            return {"provider": str(kind), "instance": str(receipt.get("instance", "")), "status": "unsupported",
                    "mode": "offline", "proven_time": None, "time_source": None,
                    "detail": f"provider {str(kind)[:40]!r} is not named in the verifier's trust file"}
        n = json.loads(_native().verify(json.dumps(receipt), root_hex, _dumps(native_trust), offline))
        if kind in BUILTIN or kind == "legacy_eas" or (n["status"], n["detail"]) != _NATIVE_LEFT_TO_PLUGIN:
            return n
        # ponytail: the pass signal is the native detail text; a core with a
        # dedicated binding check (or a plugin hook) should replace this match.
        v = _plugin(kind)(receipt["instance"], {}).verify(receipt, checkpoint_digest(receipt["checkpoint"]), trust)
        status = v.get("status") if v.get("status") in ("verified", "pending", "invalid", "untrusted", "unavailable") else "unsupported"
        detail, when = str(v.get("detail", ""))[:300], v.get("proven_time")
        t = _parse(when) if isinstance(when, str) else None
        if when is not None and (t is None or t.tzinfo is None or t > datetime.now(timezone.utc) + _CLOCK_SKEW):
            status, detail = "invalid", "proven_time is unreadable or in the future"
        return {"provider": kind, "instance": receipt["instance"], "mode": v.get("mode", "online"),
                "proven_time": when, "time_source": v.get("time_source"), "status": status, "detail": detail}
    except Exception as e:
        missing = isinstance(e, RuntimeError) or (isinstance(e, ValueError) and "entry point" in str(e))
        return {"provider": kind or "unknown", "instance": receipt.get("instance", "unknown") if isinstance(receipt, dict) else "unknown",
                "status": "unsupported" if missing else "invalid",
                "mode": "offline", "proven_time": None, "time_source": None, "detail": f"{type(e).__name__}: {e}"[:300]}


def evaluate(verifications: List[dict], policy: Optional[dict] = None) -> dict:
    """Verify policy: ``{"policy": "any"|"all", "at_least": N, "require": [...], "strict": bool}``."""
    return json.loads(_native().evaluate(json.dumps(verifications), json.dumps(policy or {})))


def verify_legacy_anchor(entry: dict, trust: dict, offline: bool = False) -> dict:
    """Verify an ``anchors.json`` entry (EAS on Base) read-only, without its key."""
    try:
        receipt = json.loads(_native().legacy_receipt(json.dumps(entry)))
    except ValueError as e:
        return {"provider": "legacy_eas", "instance": "legacy", "status": "invalid", "mode": "offline",
                "proven_time": None, "time_source": None, "detail": str(e)}
    return verify(receipt, receipt["root"], trust, offline)


def status(cfg: Optional[dict] = None) -> dict:
    """Journal backlog, 24 h budget use and last success per provider."""
    cfg = load_config() if cfg is None else cfg
    path = journal_path(cfg)
    out = json.loads(_native().journal_status(path)) if Path(path).exists() else {}
    for name in cfg.get("anchoring", {}).get("providers", []):
        out.setdefault(name, {"backlog": 0, "failed": 0, "anchors_24h": 0, "max_fee_24h_wei": "0", "last_final": None})
        out[name]["type"] = cfg["provider"][name].get("type")
    return out


# --- audit report -----------------------------------------------------------------

def _parse(t: Optional[str]) -> Optional[datetime]:
    if not t:
        return None
    try:
        return datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        return None


def _latest_per_instance(receipts: Iterable[dict]) -> List[dict]:
    # Receipts are append-only; a later receipt for an instance (finality) supersedes.
    seen = {}
    for r in receipts:
        seen[r.get("instance")] = r
    return list(seen.values())


def parse_interval(text) -> int:
    """``"1h"``, ``"30m"``, ``"1d"`` or seconds, to seconds."""
    t = str(text).strip()
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(t[-1:])
    return int(t[:-1]) * unit if unit else int(t)


def refresh_pending(data: dict, cfg: Optional[dict] = None) -> List[tuple]:
    """``(root, result)`` for each tick whose newest receipt per instance is
    pending and has a configured built-in provider. Never resubmits."""
    out = []
    for tick in data.get("anchor_ticks", []):
        for r in _latest_per_instance(tick.get("receipts", [])):
            if r.get("status") == "pending":
                result = refresh(r, cfg)
                if result.get("ok"):
                    out.append((tick["anchor"]["root"], result))
    return out


def _prefix_matches(data: dict, note: str) -> bool:
    """The anchored checkpoint is a prefix of the local deployment log."""
    import attestix_core

    info = json.loads(_native().checkpoint_info(note))
    leaves = [bytes.fromhex(x) for x in tick_roots(data)[: info["size"]]]
    return len(leaves) == info["size"] and attestix_core.merkle_root(leaves).hex() == info["root"]


def _is_prefix(data: dict, note) -> bool:
    """Fail closed: a receipt whose checkpoint cannot be read counts as forked."""
    try:
        return _prefix_matches(data, note)
    except (RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return False


def audit_report(data: dict, agent_id: str, server_did: str, trust: Optional[dict] = None,
                 offline: bool = False, policy: Optional[dict] = None, interval_s: int = 3600,
                 configured: bool = False, now: Optional[datetime] = None, log_key: Optional[str] = None) -> dict:
    """Anchoring section of ``attestix audit``: find tick openings for this
    agent's log, verify each opening and each receipt, apply the verify policy.

    ``log_key`` (this deployment's log vkey) is trusted when the trust file
    names no log. Every anchored checkpoint must be a prefix of the local
    deployment log, so a rewritten tick history is reported as INVALID."""
    trust = dict(trust or {})
    if log_key and not trust.get("log"):
        trust["log"] = [{"vkey": log_key}]
    entries = [e for e in data.get("audit_log", []) if e.get("agent_id") == agent_id]
    log_id = cp.log_id_for(entries)
    now = now or datetime.now(timezone.utc)
    policy = policy or {}
    problems, ticks = [], []
    for tick in data.get("anchor_ticks", []):
        record = tick.get("anchor", {})
        openings = [o for o in tick.get("openings", []) if log_id and o.get("checkpoint", {}).get("log_id") == log_id]
        if not openings:
            continue
        opening = max(openings, key=lambda o: o["checkpoint"].get("tree_size", 0))
        ok = (privacy.verify_anchor_opening(record, opening) and privacy.verify_anchor(record, server_did)
              and cp.verify_checkpoint(opening["checkpoint"], server_did, log_id, entries)["status"] not in cp.FAILED)
        if not ok:
            problems.append(f"tick {record.get('time')}: opening, record or checkpoint does not verify")
        receipts = _latest_per_instance(tick.get("receipts", []))
        # Every tick receipt carries the checkpoint; one without it counts as forked.
        forked = [r for r in receipts if not _is_prefix(data, r.get("checkpoint"))]
        if forked:
            ok = False
            problems.append(f"tick {record.get('time')}: anchored checkpoint is missing or not a prefix of the local deployment log")
        ticks.append((record, opening["checkpoint"].get("tree_size", 0), ok, receipts))

    # --require-anchor needs the current checkpoint itself: the deployment's newest tick.
    latest = data["anchor_ticks"][-1].get("anchor") if data.get("anchor_ticks") else None
    report = {"state": "NOT ANCHORED" if configured else "NOT CONFIGURED", "policy": policy.get("policy", "any"),
              "entries": len(entries), "covered": 0, "newest_anchored": None, "newest_tick_verified": False,
              "receipts": [], "local_cosignatures": 0, "problems": problems}
    newest = None
    for record, size, ok, receipts in reversed(ticks):
        vs = [verify(r, record["root"], trust, offline) for r in receipts]
        try:
            result = evaluate(vs, policy) if vs else None
        except RuntimeError as e:
            result = None
            problems.append(str(e))
        if newest is None:
            newest = result
            report.update(receipts=vs, local_cosignatures=len(record.get("witnesses", [])))
            if result:
                problems.extend(result["problems"])  # why the newest tick does or does not count
        if ok and result and result["satisfied"]:
            times = [t for t in (_parse(v.get("proven_time")) for v in vs if v["status"] == "verified") if t]
            when = max(times) if times else _parse(record.get("time"))
            report.update(state="VERIFIED", covered=size, newest_anchored=when.isoformat() if when else None,
                          receipts=vs, local_cosignatures=len(record.get("witnesses", [])),
                          newest_tick_verified=record is latest)
            if record is not latest:
                problems.append(f"newest tick {(latest or {}).get('time')} is not covered by a receipt that "
                                "verifies; coverage is from an older tick (--require-anchor fails)")
            if when and (now - when).total_seconds() > 2 * interval_s:
                report["state"] = "STALE"
            break
    else:
        if newest and newest["status"] == "pending":
            report["state"] = "PENDING"
        elif any(receipts for *_, receipts in ticks):
            report["state"] = "UNVERIFIED"
    if (newest and newest["invalid"] and policy.get("strict")) or any(not ok for _, _, ok, _ in ticks):
        report["state"] = "INVALID"
    return report


def format_report(report: dict) -> List[str]:
    lines = [f"Anchoring: {report['state']} (policy {report['policy']})"]
    if report.get("policy_source"):
        lines.append(f"  Policy from: {report['policy_source']}")
    if report["covered"]:
        lines.append(f"  Covers {report['covered']} of {report['entries']} entries; newest anchored {report['newest_anchored']}")
    for v in report["receipts"]:
        when = f"  {v['time_source'].split()[0] if v.get('time_source') else ''} time {v['proven_time']}" if v.get("proven_time") else ""
        lines.append(f"  {v['instance']:<14} {v['provider']:<8} {v['status'].upper():<12} {v.get('mode', '')}{when}")
        if v["status"] not in ("verified",):
            lines.append(f"    {v['detail']}")
    if report["local_cosignatures"]:
        lines.append(f"  {report['local_cosignatures']} local co-signature(s): same host, not independent witnesses")
    uncovered = report["entries"] - report["covered"]
    if report["covered"] and uncovered > 0:
        lines.append(f"  {uncovered} entries not yet anchored")
    lines.extend(f"  {p}" for p in report["problems"])
    return lines
