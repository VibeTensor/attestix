"""Export one agent's Attestix records as evidence in OSCAL 1.2 and CycloneDX 1.7 format.

This module only collects records through the existing services (read-only)
and writes files. The conversion runs in the Rust core ``attestix_export``
(``crates/attestix-export``, installed with ``pip install 'attestix[formats]'``).

The output is evidence in OSCAL/CycloneDX format. Each finding is a machine
check over the records; it is not a determination of legal conformity.
"""

import json
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as pkg_version
from pathlib import Path
from typing import Dict

FORMATS = ("oscal", "cyclonedx")
CYCLONEDX_FILE = "attestix-mlbom-cdxa.json"


class ExportFormatError(RuntimeError):
    """Raised when records cannot be collected or converted."""


def _core():
    try:
        import attestix_export
    except ImportError as e:
        raise ExportFormatError(
            "OSCAL/CycloneDX export needs the native core: pip install 'attestix[formats]'"
        ) from e
    return attestix_export


def _attestix_version() -> str:
    try:
        return pkg_version("attestix")
    except PackageNotFoundError:
        return "unknown"


def collect_records(agent_id: str) -> dict:
    """Gather everything Attestix holds for one agent into an ``attestix-records/v1`` document."""
    from attestix.config import load_compliance, load_provenance
    from attestix.portability.bundle_writer import EXPORT_PLAN
    from attestix.services.cache import get_service
    from attestix.services.compliance_service import ComplianceService
    from attestix.services.credential_service import CredentialService
    from attestix.services.delegation_service import DelegationService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService

    ident = get_service(IdentityService)
    agent = ident.get_identity(agent_id)
    if not agent:
        raise ExportFormatError(f"agent not found: {agent_id}")

    prov = get_service(ProvenanceService)
    creds_svc = get_service(CredentialService)
    provenance = load_provenance()
    entries = [e for e in provenance.get("entries", []) if e.get("agent_id") == agent_id]
    profile = get_service(ComplianceService).get_compliance_profile(agent_id)
    # ponytail: list_credentials caps at `limit`; page it if agents hold more than 1000 credentials.
    credentials = creds_svc.list_credentials(agent_id=agent_id, limit=1000)

    return {
        "schema": "attestix-records/v1",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "attestix_version": _attestix_version(),
        "agent": agent,
        "identity_verify": ident.verify_identity(agent_id),
        "delegations": get_service(DelegationService).list_delegations(
            agent_id=agent_id, role="audience", include_expired=True
        ),
        "training_data": [e for e in entries if e.get("entry_type") == "training_data"],
        "model_lineage": [e for e in entries if e.get("entry_type") == "model_lineage"],
        "audit_log": [e for e in provenance.get("audit_log", []) if e.get("agent_id") == agent_id],
        "audit_verify": prov.verify_audit_trail(agent_id),
        "profile": profile,
        "assessments": [
            a for a in load_compliance().get("assessments", []) if a.get("agent_id") == agent_id
        ],
        "status": get_service(ComplianceService).get_compliance_status(agent_id) if profile else None,
        "credentials": credentials,
        "credential_verify": [creds_svc.verify_credential_external(c) for c in credentials],
        "bundle_collections": sorted({t.oss_collection for t in EXPORT_PLAN if t.oss_collection}),
        # Attestix does not yet publish log checkpoints or a retention setting.
        "checkpoints": [],
        "log_retention": None,
    }


def build_documents(agent_id: str, fmt: str) -> Dict[str, str]:
    """Return ``{file name: JSON text}`` for one agent in ``fmt`` (oscal or cyclonedx)."""
    if fmt not in FORMATS:
        raise ExportFormatError(f"unknown format {fmt!r}; choose one of {', '.join(FORMATS)}")
    core = _core()
    records = json.dumps(collect_records(agent_id), indent=2, sort_keys=True, default=str)
    try:
        if fmt == "cyclonedx":
            return {CYCLONEDX_FILE: json.dumps(json.loads(core.to_cyclonedx(records)), indent=2)}
        docs = json.loads(core.to_oscal(records))
    except ValueError as e:
        raise ExportFormatError(str(e)) from e
    out = {name: json.dumps(doc, indent=2) for name, doc in docs.items()}
    # The assessment results hash this file byte for byte, so write it unchanged.
    out[core.RECORDS_FILE] = records
    return out


def write_documents(agent_id: str, fmt: str, output_path: Path, force: bool = False) -> list:
    """Write the documents. OSCAL goes to a directory, CycloneDX to one file. Returns written paths."""
    docs = build_documents(agent_id, fmt)
    output_path = Path(output_path)
    if fmt == "cyclonedx":
        if output_path.is_dir():
            raise ExportFormatError(f"{output_path} is a directory; give a file path for cyclonedx")
        targets = {output_path: next(iter(docs.values()))}
    else:
        if output_path.exists() and not output_path.is_dir():
            raise ExportFormatError(f"{output_path} is a file; give a directory for oscal")
        targets = {output_path / name: text for name, text in docs.items()}
    clash = [str(p) for p in targets if p.exists()]
    if clash and not force:
        raise ExportFormatError(f"refusing to overwrite {', '.join(clash)}; re-run with --force")
    for path, text in targets.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        # Bytes, not write_text: newline translation on Windows would break the records hash.
        path.write_bytes(text.encode("utf-8"))
    return sorted(targets)
