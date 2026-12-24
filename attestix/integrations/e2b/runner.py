"""Run agent commands in an E2B sandbox and keep offline-checkable evidence.

Every command executed in the sandbox becomes one Article 12 ``log_action``
row in the Attestix hash-chained log (signed by the local server DID). The
run is then exported as an evidence directory:

- ``bundle.tar.gz``: the standard Attestix portability bundle (identities and
  ``audit_events`` chain). Check it with ``attestix import --verify-only``.
- ``evidence.json``: the sandbox id and template, each command with its exit
  code, timestamps, captured stdout/stderr and their SHA-256 hashes, plus the
  provenance log entries.

:func:`verify_evidence` re-checks everything offline: bundle manifest and
table hashes, the ``audit_events`` chain, the provenance chain from genesis,
each entry signature against its ``did:key``, and that every recorded output
hash matches the stored output. No network access and no E2B key are needed
to verify.

The E2B SDK is imported lazily, only when a real sandbox is created, so
``import attestix.integrations.e2b`` works without the optional extra.
Install it with ``pip install 'attestix[e2b]'`` and set ``E2B_API_KEY``.

Do not run commands whose output contains secrets: outputs are stored in
plain text in ``evidence.json`` so a verifier can recompute their hashes.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from attestix.services.identity_service import IdentityService
from attestix.services.provenance_service import ProvenanceService

EVIDENCE_FORMAT = "attestix-e2b-evidence/v1"
DEFAULT_TEMPLATE = "base"
#: Cap on stored output per stream; the hash always covers the full output.
MAX_STORED_OUTPUT = 64 * 1024


class E2BNotConfigured(RuntimeError):
    """Raised when E2B_API_KEY is not set or the e2b extra is missing."""


def e2b_available() -> bool:
    """True when an E2B key is set (the SDK import is checked on use)."""
    return bool(os.environ.get("E2B_API_KEY"))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class CommandRecord:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    stdout_sha256: str
    stderr_sha256: str
    stdout_truncated: bool
    stderr_truncated: bool
    started_at: str
    finished_at: str
    duration_ms: int
    log_id: str = ""


@dataclass
class SandboxRun:
    agent_id: str
    sandbox_id: str
    template: str
    started_at: str
    finished_at: str = ""
    killed: bool = False
    commands: List[CommandRecord] = field(default_factory=list)


def _default_sandbox_factory(template: str, timeout: int) -> Any:
    if not e2b_available():
        raise E2BNotConfigured("E2B_API_KEY is not set")
    try:
        from e2b import Sandbox  # noqa: WPS433 - optional extra, lazy import
    except ImportError as e:  # pragma: no cover - depends on the extra
        raise E2BNotConfigured(
            "the e2b SDK is not installed; pip install 'attestix[e2b]'"
        ) from e
    return Sandbox.create(
        template=template,
        timeout=timeout,
        metadata={"purpose": "attestix-evidence"},
    )


def _run_one(sandbox: Any, command: str, timeout: float) -> tuple:
    """Return (exit_code, stdout, stderr); a non-zero exit is not an error."""
    try:
        result = sandbox.commands.run(command, timeout=timeout)
    except Exception as e:  # e2b raises CommandExitException on exit != 0
        if hasattr(e, "exit_code"):
            return int(e.exit_code), e.stdout or "", e.stderr or ""
        raise
    return int(result.exit_code), result.stdout or "", result.stderr or ""


class E2BEvidenceRunner:
    """Execute commands in one E2B sandbox and log each to Attestix.

    Args:
        agent_id: Existing Attestix agent. If ``None`` an identity is created.
        template: E2B sandbox template (default ``"base"``).
        sandbox_timeout: Sandbox lifetime in seconds; E2B kills it after this
            even if the process dies before :meth:`run` cleans up.
        sandbox_factory: ``(template, timeout) -> sandbox``. Tests inject a fake;
            the default creates a real E2B sandbox and needs ``E2B_API_KEY``.
    """

    def __init__(
        self,
        agent_id: Optional[str] = None,
        *,
        template: str = DEFAULT_TEMPLATE,
        sandbox_timeout: int = 120,
        display_name: str = "E2BSandboxAgent",
        issuer_name: str = "self",
        sandbox_factory: Optional[Callable[[str, int], Any]] = None,
    ) -> None:
        self._identity_svc = IdentityService()
        self._provenance_svc = ProvenanceService()
        self._template = template
        self._sandbox_timeout = sandbox_timeout
        self._factory = sandbox_factory or _default_sandbox_factory
        if agent_id is None:
            agent = self._identity_svc.create_identity(
                display_name=display_name,
                source_protocol="manual",
                capabilities=["sandboxed_execution"],
                description="Runs commands in an isolated E2B sandbox",
                issuer_name=issuer_name,
            )
            agent_id = agent["agent_id"]
        self.agent_id = agent_id

    def run(self, commands: Sequence[str], *, command_timeout: float = 30) -> SandboxRun:
        """Create a sandbox, run ``commands`` in order, always kill it."""
        sandbox = self._factory(self._template, self._sandbox_timeout)
        run = SandboxRun(
            agent_id=self.agent_id,
            sandbox_id=str(getattr(sandbox, "sandbox_id", "")),
            template=self._template,
            started_at=_now(),
        )
        try:
            for command in commands:
                started = _now()
                t0 = time.monotonic()
                code, out, err = _run_one(sandbox, command, command_timeout)
                record = CommandRecord(
                    command=command,
                    exit_code=code,
                    stdout=out[:MAX_STORED_OUTPUT],
                    stderr=err[:MAX_STORED_OUTPUT],
                    stdout_sha256=_sha256(out),
                    stderr_sha256=_sha256(err),
                    stdout_truncated=len(out) > MAX_STORED_OUTPUT,
                    stderr_truncated=len(err) > MAX_STORED_OUTPUT,
                    started_at=started,
                    finished_at=_now(),
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
                entry = self._provenance_svc.log_action(
                    agent_id=self.agent_id,
                    action_type="external_call",
                    input_summary=f"e2b.sandbox {run.sandbox_id} $ {command}",
                    output_summary=(
                        f"exit={code} stdout_sha256={record.stdout_sha256} "
                        f"stderr_sha256={record.stderr_sha256}"
                    ),
                    decision_rationale=json.dumps(
                        {
                            "sandbox_id": run.sandbox_id,
                            "template": run.template,
                            "started_at": record.started_at,
                            "finished_at": record.finished_at,
                            "duration_ms": record.duration_ms,
                        },
                        sort_keys=True,
                    ),
                )
                if "error" in entry:
                    raise RuntimeError(f"audit log write failed: {entry['error']}")
                record.log_id = entry["log_id"]
                run.commands.append(record)
        finally:
            try:
                sandbox.kill()
                run.killed = True
            finally:
                run.finished_at = _now()
        return run

    def export_evidence(self, run: SandboxRun, out_dir: Path) -> Path:
        """Write ``bundle.tar.gz`` and ``evidence.json`` into ``out_dir``."""
        from attestix.portability import write_bundle

        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        bundle_path = out_dir / "bundle.tar.gz"
        result = write_bundle(bundle_path)
        # Storage order is chain order; do not re-sort by timestamp.
        entries = self._provenance_svc.get_audit_trail(agent_id=run.agent_id, limit=10_000)
        if entries and "error" in entries[0]:
            raise RuntimeError(f"audit trail read failed: {entries[0]['error']}")
        evidence = {
            "format": EVIDENCE_FORMAT,
            "run": asdict(run),
            "bundle": {
                "file": bundle_path.name,
                "sha256": hashlib.sha256(bundle_path.read_bytes()).hexdigest(),
                "manifest_sha256": getattr(result, "manifest_sha256", ""),
            },
            "provenance_entries": entries,
        }
        path = out_dir / "evidence.json"
        path.write_text(json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8")
        return path


def _verify_provenance_chain(entries: List[dict]) -> List[str]:
    from attestix.auth.crypto import did_key_to_public_key, verify_json_signature

    problems: List[str] = []
    prev = ProvenanceService.GENESIS_HASH
    for entry in entries:
        lid = entry.get("log_id", "?")
        if entry.get("prev_hash") != prev:
            problems.append(f"{lid}: prev_hash does not link to the previous entry")
        body = {k: v for k, v in entry.items() if k not in ("chain_hash", "signature")}
        if ProvenanceService._chain_hash(entry.get("prev_hash", ""), body) != entry.get("chain_hash"):
            problems.append(f"{lid}: chain_hash does not recompute")
        signable = {k: v for k, v in entry.items() if k != "signature"}
        try:
            key = did_key_to_public_key(entry["logged_by"])
            if not verify_json_signature(key, signable, entry["signature"]):
                problems.append(f"{lid}: signature invalid")
        except Exception as e:  # noqa: BLE001 - report, do not raise
            problems.append(f"{lid}: signature check failed ({e})")
        prev = entry.get("chain_hash", "")
    return problems


def verify_evidence(evidence_dir: Path) -> Dict[str, Any]:
    """Re-check an evidence directory offline. Returns ``{"valid": bool, ...}``."""
    from attestix.portability import Importer, read_bundle
    from attestix.storage import MemoryRepository

    evidence_dir = Path(evidence_dir)
    evidence = json.loads((evidence_dir / "evidence.json").read_text(encoding="utf-8"))
    checks: Dict[str, bool] = {}
    problems: List[str] = []

    checks["format"] = evidence.get("format") == EVIDENCE_FORMAT
    bundle_path = evidence_dir / evidence["bundle"]["file"]
    checks["bundle_file_sha256"] = (
        hashlib.sha256(bundle_path.read_bytes()).hexdigest() == evidence["bundle"]["sha256"]
    )
    bundle = read_bundle(bundle_path)
    ok, bundle_problems = bundle.verify()
    checks["bundle_manifest"] = ok
    problems.extend(bundle_problems)
    audit_rows = list(bundle.iter_rows("audit_events"))
    # Same path as `attestix import --verify-only`, against an empty in-memory
    # store so the caller's local state is never read or written.
    try:
        imported = Importer(repository=MemoryRepository()).run(bundle, verify_only=True)
        checks["audit_events_chain"] = bool(imported.chain_verified) or not audit_rows
    except Exception as e:  # noqa: BLE001 - importer raises on a broken chain
        checks["audit_events_chain"] = False
        problems.append(f"bundle import verification failed: {e}")

    entries = evidence["provenance_entries"]
    chain_problems = _verify_provenance_chain(entries)
    problems.extend(chain_problems)
    checks["provenance_chain_and_signatures"] = not chain_problems

    by_id = {e["log_id"]: e for e in entries}
    audited = {r.get("target_id") for r in audit_rows}
    outputs_ok = True
    for cmd in evidence["run"]["commands"]:
        entry = by_id.get(cmd["log_id"])
        if entry is None or cmd["log_id"] not in audited:
            problems.append(f"{cmd['log_id']}: missing from provenance or audit_events")
            outputs_ok = False
            continue
        expected = (
            f"exit={cmd['exit_code']} stdout_sha256={cmd['stdout_sha256']} "
            f"stderr_sha256={cmd['stderr_sha256']}"
        )
        if entry["output_summary"] != expected or cmd["command"] not in entry["input_summary"]:
            problems.append(f"{cmd['log_id']}: command record does not match the log entry")
            outputs_ok = False
        for stream in ("stdout", "stderr"):
            if not cmd[f"{stream}_truncated"] and _sha256(cmd[stream]) != cmd[f"{stream}_sha256"]:
                problems.append(f"{cmd['log_id']}: {stream} does not match its hash")
                outputs_ok = False
    checks["command_outputs"] = outputs_ok
    checks["sandbox_killed"] = bool(evidence["run"].get("killed"))
    return {"valid": all(checks.values()), "checks": checks, "problems": problems}
