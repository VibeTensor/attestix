"""Attestix CLI - Command-line interface for AI agent attestation infrastructure.

Wraps core Attestix services for interactive use: identity management,
compliance checks, audit trails, credential operations, and system status.
"""

import json
import os
import sys
from importlib.metadata import version as pkg_version, PackageNotFoundError
from pathlib import Path

import click

# Windows: ensure UTF-8 stdout/stderr so progress glyphs (->, arrows, etc.)
# and any unicode in CLI output don't crash under cp1252 (Git Bash inherits
# the legacy console encoding).
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from attestix.config import (
    DATA_DIR,
    load_compliance,
    load_credentials,
    load_identities,
    load_provenance,
)
from attestix.services.cache import get_service
from attestix.services.identity_service import IdentityService
from attestix.services.compliance_service import ComplianceService
from attestix.services.credential_service import (
    CredentialService,
    known_revoked_ids,
    status_revoked,
)
from attestix.services.provenance_service import ProvenanceService


# Valid source protocols for identity creation
SOURCE_PROTOCOLS = [
    "manual", "mcp", "a2a", "oauth2", "did", "api_key", "saml", "openid_connect", "custom",
]


def _print_json(data, indent=2):
    """Pretty-print a dict as JSON to stdout."""
    click.echo(json.dumps(data, indent=indent, default=str))


def _success(msg):
    """Print a success message in green."""
    click.echo(click.style(msg, fg="green"))


def _error(msg):
    """Print an error message in red and exit."""
    click.echo(click.style(f"Error: {msg}", fg="red"), err=True)
    sys.exit(1)


def _warn(msg):
    """Print a warning message in yellow."""
    click.echo(click.style(msg, fg="yellow"), err=True)


def _header(msg):
    """Print a section header in bold cyan."""
    click.echo(click.style(msg, fg="cyan", bold=True))


_UNGATED_COMMANDS = {"authz", "chain", "mcp", "guard-proxy", "decisions"}


class _GuardedGroup(click.Group):
    """Runtime enforcement for the CLI: each command passes the pre-action check.

    Off unless enforcement, a policy file or ATTESTIX_POLICY_GUARD=1 is set.
    Exit 3 means denied, 4 means a person must approve (see attestix authz).
    """

    @staticmethod
    def _prints_help(ctx, name, cmd, rest) -> bool:
        """True only when Click would print help: a --help token that parsing
        reads as the flag, not as the value of an option or an argument
        (``init --name --help`` creates an agent named "--help")."""
        if "--help" not in rest:
            return False
        try:
            sub = cmd.make_context(name, list(rest), parent=ctx, resilient_parsing=True)
        except click.ClickException:
            return False  # the command cannot run anyway; gate it like any other
        values = []
        for v in [*sub.params.values(), *sub.args]:
            values.extend(v if isinstance(v, (list, tuple)) else [v])
        return rest.count("--help") > sum(1 for v in values if v == "--help")

    def resolve_command(self, ctx, args):
        name, cmd, rest = super().resolve_command(ctx, args)
        if name in _UNGATED_COMMANDS or ctx.resilient_parsing or self._prints_help(ctx, name, cmd, rest):
            return name, cmd, rest
        from attestix.services.policy_service import guard_from_env, guarded_call
        guard = guard_from_env()
        if guard is None:
            return name, cmd, rest
        decision = guarded_call(guard, os.environ.get("ATTESTIX_GUARD_SUBJECT", "cli-user"), f"cli.{name}",
                                {"argv": list(rest)}, resource_type="cli",
                                delegation=os.environ.get("ATTESTIX_GUARD_DELEGATION"))
        if not decision.allowed:
            click.echo(json.dumps(decision.response, indent=2), err=True)
            ctx.exit(4 if decision.outcome == "ask" else 3)

        def effect():
            failed = sys.exc_info()[0] not in (None, SystemExit, click.exceptions.Exit)
            guard.after_action(decision, "unknown" if failed else "committed")
        ctx.call_on_close(effect)
        return name, cmd, rest


@click.group(cls=_GuardedGroup)
@click.version_option(package_name="attestix")
def cli():
    """Attestix - Attestation Infrastructure for AI Agents.

    Manage agent identities, compliance profiles, credentials, and
    audit trails from the command line.
    """


@cli.command(name="mcp")
def mcp_command():
    """Run the MCP server over standard input/output."""
    # Keep MCP initialization and its stdout handling out of ordinary CLI use.
    from attestix.main import main

    main()


# ---------------------------------------------------------------------------
# attestix init
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--name", required=True, prompt=True, help="Human-readable agent name.")
@click.option(
    "--protocol",
    default="manual",
    type=click.Choice(SOURCE_PROTOCOLS, case_sensitive=False),
    show_default=True,
    help="Identity source protocol.",
)
@click.option("--description", default="", help="Agent description.")
@click.option(
    "--capabilities",
    default="",
    help="Comma-separated capability list.",
)
@click.option("--identity-token", default="", help="Identity token from the source protocol.")
@click.option("--issuer", default="", help="Name of the identity issuer.")
@click.option("--expiry-days", default=365, type=int, show_default=True, help="Days until identity expires.")
def init(name, protocol, description, capabilities, identity_token, issuer, expiry_days):
    """Create a new agent identity. Use --name flag for non-interactive mode."""
    svc = get_service(IdentityService)

    caps = [c.strip() for c in capabilities.split(",") if c.strip()] if capabilities else []

    result = svc.create_identity(
        display_name=name,
        source_protocol=protocol,
        identity_token=identity_token,
        capabilities=caps,
        description=description,
        issuer_name=issuer,
        expiry_days=expiry_days,
    )

    if "error" in result:
        _error(result["error"])

    _success(f"Agent identity created: {result['agent_id']}")
    _header("\nIdentity Details")
    _print_json(result)


# ---------------------------------------------------------------------------
# attestix verify
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("agent_id")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON (CI/CD). Exits 1 if invalid.")
def verify(agent_id, as_json):
    """Verify an agent identity by its ID.

    Checks existence, revocation status, expiry, and cryptographic signature.
    """
    svc = get_service(IdentityService)
    result = svc.verify_identity(agent_id)

    valid = result.get("valid", False)

    if as_json:
        _print_json(result)
        if not valid:
            sys.exit(1)
        return

    if valid:
        _success(f"Identity {agent_id} is VALID")
    else:
        _warn(f"Identity {agent_id} is INVALID")

    _header("\nVerification Checks")
    for check_name, passed in result.get("checks", {}).items():
        icon = click.style("PASS", fg="green") if passed else click.style("FAIL", fg="red")
        click.echo(f"  {check_name}: {icon}")

    click.echo()
    _print_json(result)

    if not valid:
        sys.exit(1)


# ---------------------------------------------------------------------------
# attestix compliance
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("agent_id")
@click.option("--create", "create_profile", is_flag=True, help="Create a new compliance profile instead of viewing status.")
@click.option("--risk-category", type=click.Choice(["minimal", "limited", "high"], case_sensitive=False), help="EU AI Act risk category (for --create).")
@click.option("--provider-name", default="", help="Provider name (for --create).")
@click.option("--intended-purpose", default="", help="Intended purpose (for --create).")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON (CI/CD). Exits non-zero if the evidence workflow is incomplete.")
def compliance(agent_id, create_profile, risk_category, provider_name, intended_purpose, as_json):
    """Show compliance status for an agent, or create a new compliance profile.

    Without --create, displays the recorded evidence checklist.
    Legal conformity is not assessed by this command.
    With --create, interactively creates a compliance profile.
    """
    svc = get_service(ComplianceService)

    if create_profile:
        if not risk_category:
            risk_category = click.prompt(
                "Risk category",
                type=click.Choice(["minimal", "limited", "high"], case_sensitive=False),
            )
        if not provider_name:
            provider_name = click.prompt("Provider name")
        if not intended_purpose:
            intended_purpose = click.prompt("Intended purpose (optional)", default="")

        result = svc.create_compliance_profile(
            agent_id=agent_id,
            risk_category=risk_category,
            provider_name=provider_name,
            intended_purpose=intended_purpose,
        )
        if "error" in result:
            if as_json:
                _print_json(result)
                sys.exit(1)
            _error(result["error"])

        if as_json:
            _print_json(result)
            return
        _success(f"Compliance profile created: {result['profile_id']}")
        _print_json(result)
        return

    # Default: show compliance status (gap analysis)
    result = svc.get_compliance_status(agent_id)

    if as_json:
        _print_json(result)
        # This gate checks evidence completeness, not legal approval.
        if "error" in result or not result.get("workflow_complete", result.get("compliant", False)):
            sys.exit(1)
        return

    if "error" in result:
        _error(result["error"])

    _header(f"Evidence Workflow Status for {agent_id}")
    click.echo(f"  Risk category : {result.get('risk_category', 'N/A')}")
    complete = result.get("workflow_complete", result.get("compliant", False))
    click.echo(f"  Workflow      : {click.style('COMPLETE', fg='green') if complete else click.style('INCOMPLETE', fg='red')}")
    click.echo("  Legal conformity: NOT ASSESSED")
    click.echo(f"  Completion    : {result.get('completion_pct', 0)}%")

    if result.get("completed"):
        _header("\nRecorded Evidence Checks")
        for item in result["completed"]:
            click.echo(f"  {click.style('*', fg='green')} {item}")

    if result.get("missing"):
        _header("\nMissing Evidence Checks")
        for item in result["missing"]:
            click.echo(f"  {click.style('*', fg='red')} {item}")

    click.echo()
    _print_json(result)


# ---------------------------------------------------------------------------
# attestix audit
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("agent_id")
@click.option("--action-type", default=None, help="Filter by action type (inference, delegation, data_access, external_call).")
@click.option("--limit", default=20, type=int, show_default=True, help="Maximum entries to return.")
@click.option("--checkpoint", "checkpoint_file", default=None, type=click.Path(exists=True, dir_okay=False), help="Also verify against a checkpoint copy kept elsewhere (detects truncation even if the stored checkpoint was removed).")
@click.option("--export-checkpoint", "export_file", default=None, type=click.Path(dir_okay=False, writable=True), help="Write the latest signed checkpoint to this file, to keep a copy off this host.")
@click.option("--export-redacted", "redacted_file", default=None, type=click.Path(dir_okay=False, writable=True), help="Write a redacted export (structure, commitments, chain hashes, checkpoint; no free text).")
@click.option("--trust", "trust_file", default=None, type=click.Path(exists=True, dir_okay=False), help="Verifier trust file for anchor receipts; its [verify] table (policy, at_least, require, interval) sets the verify policy, and the data dir's [verify] is then ignored (default: [verify] trust_file in anchoring.toml).")
@click.option("--policy", "policy_name", default=None, type=click.Choice(["any", "all"]), help="Verify policy: one verified receipt is enough (any) or all must verify (all).")
@click.option("--at-least", "at_least", default=None, type=click.IntRange(min=0), help="At least N receipts must verify.")
@click.option("--require", "require", multiple=True, help="Provider type or instance name that must verify (repeatable).")
@click.option("--interval", "interval", default=None, help="Expected anchor interval (1h, 30m, 1d); anchoring older than twice this is STALE.")
@click.option("--offline", is_flag=True, help="Verify anchor receipts without network access (EVM receipts report UNAVAILABLE).")
@click.option("--require-anchor", is_flag=True, help="Exit 3 unless the newest anchor tick is VERIFIED under the verify policy.")
@click.option("--strict", is_flag=True, help="Fail (exit 1) on any INVALID anchor receipt, even if another verifies.")
@click.option("--json", "as_json", is_flag=True, help="Print the integrity and anchoring reports as JSON.")
def audit(agent_id, action_type, limit, checkpoint_file, export_file, redacted_file, trust_file, policy_name, at_least,
          require, interval, offline, require_anchor, strict, as_json):
    """Show audit trail for an agent.

    Displays the tamper-evident, hash-chained action log recorded
    under EU AI Act Article 12 automatic logging requirements, and checks
    it against its signed checkpoint, so removed newest entries are
    reported. A rollback of the log together with its stored checkpoint
    still verifies; a checkpoint kept off this host (--checkpoint) shows it.
    --require-anchor needs the newest anchor tick to have a receipt that
    verifies under the verify policy.
    """
    svc = get_service(ProvenanceService)
    entries = svc.get_audit_trail(agent_id, action_type=action_type, limit=limit)

    if entries and "error" in entries[0]:
        _error(entries[0]["error"])

    external = Path(checkpoint_file).read_text(encoding="utf-8") if checkpoint_file else None
    report = svc.verify_audit_trail(agent_id, external_checkpoint=external)

    overrides = {"policy": policy_name, "at_least": at_least, "require": list(require) or None, "interval": interval}
    anchoring_report = _anchoring_report(svc, agent_id, trust_file, offline, strict, overrides)
    if as_json:
        out = {"integrity": report, "anchoring": anchoring_report}
        code = _audit_exit(report, anchoring_report, require_anchor, strict)
        if (export_file or redacted_file) and report["valid"]:
            # Same files as the text output; stdout stays one JSON document.
            out["exports"] = _audit_exports(svc, agent_id, export_file, redacted_file)
            if out["exports"].get("error"):
                code = code or 1
        click.echo(json.dumps(out, indent=2))
        sys.exit(code)

    if not entries and report["valid"] and report["checkpoint"]["status"] == "none" and external is None:
        _warn(f"No audit entries found for {agent_id}")
        return

    _header(f"Audit Trail for {agent_id} ({len(entries)} entries)")
    click.echo()

    for entry in entries:
        if "commitment" in entry:
            if entry.get("payload") is None:
                entry = {**entry, "input_summary": "(payload erased)"}
            else:
                entry = {**entry, **entry["payload"]}
        ts = entry.get("timestamp", "N/A")
        action = entry.get("action_type", "N/A")
        log_id = entry.get("log_id", "N/A")
        click.echo(f"  [{ts}] {click.style(action, fg='cyan')}  ({log_id})")
        if entry.get("input_summary"):
            click.echo(f"    Input  : {entry['input_summary']}")
        if entry.get("output_summary"):
            click.echo(f"    Output : {entry['output_summary']}")
        if entry.get("decision_rationale"):
            click.echo(f"    Reason : {entry['decision_rationale']}")
        if entry.get("human_override"):
            click.echo(f"    {click.style('Human override applied', fg='yellow')}")
        click.echo()

    # Always verify the agent's whole chain, whatever filter or limit is shown.
    for problem in report["problems"]:
        click.echo(click.style(f"  {problem}", fg="red"))
    if not report["valid"]:
        click.echo(click.style("Chain integrity: BROKEN", fg="red"), err=True)
        sys.exit(1)
    _success("Chain integrity: VERIFIED")
    click.echo(f"  {report['entries_checked']} entries checked. Last chain hash: {report['last_chain_hash']}")
    for key, label in (("checkpoint", "Checkpoint"), ("external_checkpoint", "External checkpoint")):
        cp_report = report.get(key)
        if cp_report is None:
            continue
        if cp_report["status"] == "none":
            _warn(f"{label}: NONE ({cp_report['detail']})")
            continue
        _success(f"{label}: VERIFIED ({cp_report['tree_size']} of {cp_report['entries']} entries signed)")
        if cp_report["uncovered_entries"]:
            _warn(f"  {cp_report['uncovered_entries']} newer entries are not covered by this checkpoint")
    from attestix.audit.anchoring import format_report
    for i, line in enumerate(format_report(anchoring_report)):
        (_success if i == 0 and anchoring_report["state"] == "VERIFIED" else click.echo)(line)

    exports = _audit_exports(svc, agent_id, export_file, redacted_file)
    if exports.get("error"):
        _error(exports["error"])
    if exports.get("checkpoint"):
        click.echo(f"  Checkpoint written to {export_file}")
    if exports.get("redacted"):
        click.echo(f"  Redacted export written to {redacted_file}")
    code = _audit_exit(report, anchoring_report, require_anchor, strict)
    if code:
        sys.exit(code)


def _audit_exports(svc, agent_id, export_file, redacted_file) -> dict:
    """Write the requested export files; report what was written, or the error."""
    done = {}
    if export_file:
        latest = svc.latest_checkpoint(agent_id)
        if latest is None:
            return {**done, "error": "No checkpoint to export: this log has none yet."}
        Path(export_file).write_text(json.dumps(latest, indent=2), encoding="utf-8")
        done["checkpoint"] = export_file
    if redacted_file:
        Path(redacted_file).write_text(json.dumps(svc.export_redacted(agent_id), indent=2), encoding="utf-8")
        done["redacted"] = redacted_file
    return done


def _anchoring_report(svc, agent_id, trust_file, offline, strict, overrides=None):
    from attestix.audit import anchoring

    # With --trust the verifier owns the policy: the data dir's [verify] is never read.
    flags = {k: v for k, v in (overrides or {}).items() if v is not None}
    try:
        cfg = anchoring.load_config()
        if trust_file:
            trust = anchoring.load_trust(trust_file)
            verify_cfg, interval, where = trust.get("verify", {}), "1h", f"trust file {trust_file}"
        else:
            verify_cfg = cfg.get("verify", {})
            trust_path = verify_cfg.get("trust_file")
            trust = anchoring.load_trust(Path(cfg.get("_dir", ".")) / trust_path) if trust_path else {}
            interval = cfg.get("anchoring", {}).get("interval", "1h")
            where = f"writer config {anchoring.config_path()} (not verifier-owned; pass --trust)"
        verify_cfg = {**verify_cfg, **flags}
        interval_s = anchoring.parse_interval(verify_cfg.get("interval", interval))
    except Exception as e:
        _error(f"Anchoring config or trust file: {e}")
    policy = {k: verify_cfg[k] for k in ("policy", "at_least", "require") if k in verify_cfg}
    policy["strict"] = strict
    report = anchoring.audit_report(
        load_provenance(), agent_id, svc._server_did, trust, offline, policy, interval_s,
        configured=bool(cfg.get("anchoring", {}).get("providers")),
        log_key=anchoring.log_vkey(svc._signer, cfg) if anchoring.native_available() else None)
    report["policy_source"] = ", ".join([f"--{k.replace('_', '-')}" for k in flags] + [where])
    return report


def _audit_exit(report, anchoring_report, require_anchor, strict):
    """1: integrity failure, or --strict with an invalid receipt; 3: --require-anchor unmet
    (anchoring not VERIFIED, or the newest tick not covered by a verifying receipt)."""
    if not report["valid"] or (strict and anchoring_report["state"] == "INVALID"):
        return 1
    if require_anchor and (anchoring_report["state"] != "VERIFIED" or not anchoring_report["newest_tick_verified"]):
        return 3
    return 0


@cli.command(name="audit-events")
@click.option("--checkpoint", "checkpoint_file", default=None, type=click.Path(exists=True, dir_okay=False), help="Also verify against a checkpoint copy kept elsewhere.")
@click.option("--export-checkpoint", "export_file", default=None, type=click.Path(dir_okay=False, writable=True), help="Write the latest signed checkpoint to this file, to keep a copy off this host.")
@click.option("--strict", is_flag=True, help="Fail when an erased event is not bound to an erasure record.")
def audit_events(checkpoint_file, export_file, strict):
    """Verify the structured audit event chain (audit.json) and its signed checkpoint."""
    from attestix.audit import AuditEventEmitter

    emitter = AuditEventEmitter()
    external = Path(checkpoint_file).read_text(encoding="utf-8") if checkpoint_file else None
    report = emitter.verify(external_checkpoint=external, require_bound_erasure=strict)
    for problem in report["problems"]:
        click.echo(click.style(f"  {problem}", fg="red"))
    if not report["valid"]:
        click.echo(click.style("Audit event chain: BROKEN", fg="red"), err=True)
        sys.exit(1)
    erased = f", {report['erased_events']} erased" if report["erased_events"] else ""
    _success(f"Audit event chain: VERIFIED ({report['events_checked']} events{erased})")
    if report["erased_unbound"]:
        _warn(f"{report['erased_unbound']} erased events are not bound to an erasure record "
              "(erased by 0.6.0, or edited by hand); --strict fails on them")
    for key, label in (("checkpoint", "Checkpoint"), ("external_checkpoint", "External checkpoint")):
        cp_report = report.get(key)
        if cp_report is None:
            continue
        if cp_report["status"] == "none":
            _warn(f"{label}: NONE ({cp_report['detail']})")
        else:
            _success(f"{label}: VERIFIED ({cp_report['tree_size']} of {cp_report['entries']} events signed)")
    if export_file:
        latest = emitter.latest_checkpoint()
        if latest is None:
            _error("No checkpoint to export: the chain has none yet.")
        Path(export_file).write_text(json.dumps(latest, indent=2), encoding="utf-8")
        click.echo(f"  Checkpoint written to {export_file}")


@cli.command()
@click.argument("agent_id")
@click.argument("log_id")
@click.option("-o", "--output", required=True, type=click.Path(dir_okay=False, writable=True), help="Where to write the disclosure (JSON).")
def disclose(agent_id, log_id, output):
    """Disclose one action-log entry to an auditor.

    Writes the entry, its payload and salt (private logs) and an inclusion
    proof against the signed checkpoint. Other entries appear only as hashes.
    Verify with ``attestix.audit.privacy.verify_disclosure``.
    """
    result = get_service(ProvenanceService).disclose_entry(agent_id, log_id)
    if "error" in result:
        _error(result["error"])
    Path(output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    _success(f"Disclosure of {log_id} written to {output}")


@cli.command()
@click.option("-o", "--output", default=None, type=click.Path(dir_okay=False, writable=True), help="Where to write the public anchor record (JSON). Required unless --status.")
@click.option("--witness-key", "witness_keys", multiple=True, type=click.Path(exists=True, dir_okay=False), help="PEM Ed25519 private key of a co-signing witness on this host (repeatable). A local co-signature, not an independent witness.")
@click.option("--chain", is_flag=True, help="Also anchor through the legacy EAS service (publishes a tick id). Prefer an evm provider in anchoring.toml.")
@click.option("--config", "config_file", default=None, type=click.Path(exists=True, dir_okay=False), help="Anchoring config (default DATA_DIR/anchoring.toml; none means provider none).")
@click.option("--status", "show_status", is_flag=True, help="Show journal backlog, 24 h budget use and last success per provider, then exit.")
def anchor(output, witness_keys, chain, config_file, show_status):
    """Anchor every log's current checkpoint. Run on a fixed schedule.

    Appends this tick's salted root to the deployment log and publishes only
    its signed C2SP checkpoint (origin, tick count, root). Per-agent
    checkpoints stay on this host. Run it from a timer at a fixed interval
    whether or not anything was logged, so neither its timing nor its size
    carries an activity signal. Publishes to every provider in anchoring.toml;
    one failure never blocks another, and the checkpoint file is written
    before anything is published.
    """
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    from attestix.audit import anchoring
    from attestix.auth.crypto import public_key_to_did_key
    from attestix.signing import InProcessSigner

    try:
        cfg = anchoring.load_config(config_file)
    except Exception as e:
        _error(f"Anchoring config: {e}")
    if show_status:
        click.echo(json.dumps(anchoring.status(cfg), indent=2))
        return
    if not output:
        _error("--output is required")

    witnesses = []
    for path in witness_keys:
        key = load_pem_private_key(Path(path).read_bytes(), password=None)
        witnesses.append(InProcessSigner(private_key=key, did=public_key_to_did_key(key.public_key())))

    svc = get_service(ProvenanceService)
    record = svc.anchor_tick(witnesses)
    # The tick is stored. Publish only the deployment checkpoint (C2SP), and
    # write it before any provider runs, so a failure never loses it.
    bundle = None
    if anchoring.native_available():
        bundle = anchoring.deployment_checkpoint(load_provenance(), svc._signer, cfg)
        Path(output).write_text(json.dumps(anchoring.public_bundle(bundle), indent=2), encoding="utf-8")
        anchored = anchoring.checkpoint_digest(bundle["checkpoint"]).hex()
        _success(f"Checkpoint written to {output}")
        click.echo(f"  Tick {bundle['index']}: {record['root']}  Log key: {anchoring.log_vkey(svc._signer, cfg)}")
    else:
        if cfg.get("anchoring", {}).get("providers"):
            _error("the native core is missing: reinstall attestix (it depends on attestix-core)")
        Path(output).write_text(json.dumps(record, indent=2), encoding="utf-8")
        anchored = record["root"]
        _success(f"Anchor record written to {output}")

    for root, result in anchoring.refresh_pending(load_provenance(), cfg):
        svc.attach_receipts({"root": root}, [result])
    results = anchoring.publish(bundle, cfg) if bundle else []
    if chain:
        import uuid

        from attestix.services.blockchain_service import BlockchainService

        legacy = BlockchainService().anchor_artifact(
            artifact_hash=anchored, artifact_type="audit_batch",
            artifact_id=f"tick:{uuid.uuid4().hex}")
        results.append({"ok": "error" not in legacy, "instance": "chain", "provider": "legacy_eas",
                        "status": "final", "error": "permanent", "detail": legacy.get("error", "")})
    svc.attach_receipts(record, results)
    if not results:
        click.echo("  Anchoring: provider none (nothing published)")
    for r in results:
        if r.get("ok"):
            _success(f"  {r['instance']} ({r['provider']}): {r['status'].upper()}")
        else:
            _warn(f"  {r['instance']} ({r.get('provider')}): FAILED, {r.get('error')}: {r.get('detail')}")
    if any(not r.get("ok") for r in results):
        sys.exit(1)


# ---------------------------------------------------------------------------
# attestix attest
# ---------------------------------------------------------------------------

@cli.command()
@click.argument("subjects", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("-o", "--output", required=True, type=click.Path(dir_okay=False, writable=True), help="Where to write the DSSE envelope (JSON).")
@click.option("--agent-id", "agent_ids", multiple=True, help="Put this agent's latest signed log checkpoint in the predicate (repeatable).")
@click.option("--public-key-out", default=None, type=click.Path(dir_okay=False, writable=True), help="Also write the signing public key as PEM, for DSSE verifiers.")
def attest(subjects, output, agent_ids, public_key_out):
    """Sign an in-toto Statement over exported evidence files.

    Writes a DSSE envelope (payloadType application/vnd.in-toto+json) whose
    subjects are the given files and whose predicate carries the signed log
    checkpoints of the given agents. Verify with
    ``attestix.audit.intoto.verify_envelope``.
    """
    from attestix.audit import intoto

    svc = get_service(ProvenanceService)
    checkpoints = []
    for agent in agent_ids:
        latest = svc.latest_checkpoint(agent)
        if latest is None:
            _error(f"No checkpoint for {agent}: log an action first.")
        checkpoints.append(latest)
    signer = svc._signer
    stmt = intoto.statement([Path(p) for p in subjects], signer.did, checkpoints)
    try:
        envelope = intoto.sign_envelope(signer, stmt)
    except NotImplementedError as e:
        _error(str(e))
    Path(output).write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    if public_key_out:
        from cryptography.hazmat.primitives import serialization

        pem = signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        Path(public_key_out).write_bytes(pem)
    _success(f"Attestation written to {output}")
    click.echo(f"  Subjects: {len(stmt['subject'])}  Checkpoints: {len(checkpoints)}  Signer: {signer.did}")


# ---------------------------------------------------------------------------
# attestix credential
# ---------------------------------------------------------------------------

@cli.command()
@click.option("--issue", "do_issue", is_flag=True, help="Issue a new credential.")
@click.option("--verify-cred", "cred_id_to_verify", default=None, help="Verify a credential by its ID.")
@click.option("--list", "do_list", is_flag=True, help="List credentials for an agent.")
@click.option("--revoke", "cred_id_to_revoke", default=None, help="Revoke a credential by its ID.")
@click.option("--agent-id", default=None, help="Agent ID (for --issue or --list).")
@click.option("--type", "credential_type", default="AgentIdentityCredential", show_default=True, help="Credential type (for --issue).")
@click.option("--issuer", default="", help="Issuer name (for --issue).")
@click.option("--claims", default="{}", help="JSON string of claims (for --issue).")
@click.option("--vc-version", type=click.Choice(["2.0", "1.1"]), default="2.0", show_default=True, help="VC data model for --issue; 1.1 is the legacy Ed25519Signature2020 form.")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON (CI/CD). --verify-cred exits 1 if invalid.")
def credential(do_issue, cred_id_to_verify, do_list, cred_id_to_revoke, agent_id, credential_type, issuer, claims, vc_version, as_json):
    """Issue, verify, list, or revoke W3C Verifiable Credentials.

    Examples:

        attestix credential --issue --agent-id attestix:abc123 --issuer "Acme Corp"

        attestix credential --verify-cred urn:uuid:some-id

        attestix credential --list --agent-id attestix:abc123

        attestix credential --revoke urn:uuid:some-id
    """
    svc = get_service(CredentialService)

    if do_issue:
        if not agent_id:
            agent_id = click.prompt("Agent ID (subject)")
        if not issuer:
            issuer = click.prompt("Issuer name")

        try:
            from attestix.auth.crypto import strict_json_loads
            parsed_claims = strict_json_loads(claims)
        except json.JSONDecodeError:
            _error("Invalid JSON for --claims. Provide a valid JSON string.")

        result = svc.issue_credential(
            subject_id=agent_id,
            credential_type=credential_type,
            issuer_name=issuer,
            claims=parsed_claims,
            vc_version=vc_version,
        )
        if as_json:
            _print_json(result)
            if "error" in result:
                sys.exit(1)
            return
        if "error" in result:
            _error(result["error"])

        _success(f"Credential issued: {result.get('id')}")
        _print_json(result)

    elif cred_id_to_verify:
        result = svc.verify_credential(cred_id_to_verify)
        valid = result.get("valid", False)

        if as_json:
            _print_json(result)
            # Preserve verify-style CI semantics: exit 1 when invalid.
            if not valid:
                sys.exit(1)
            return

        if valid:
            _success(f"Credential {cred_id_to_verify} is VALID")
        else:
            _warn(f"Credential {cred_id_to_verify} is INVALID")

        _header("\nVerification Checks")
        for check_name, passed in result.get("checks", {}).items():
            if isinstance(passed, bool):
                icon = click.style("PASS", fg="green") if passed else click.style("FAIL", fg="red")
                click.echo(f"  {check_name}: {icon}")

        click.echo()
        _print_json(result)

        # CI/CD gate: exit 1 on invalid credential (parity with `verify`).
        if not valid:
            sys.exit(1)

    elif do_list:
        if not agent_id:
            agent_id = click.prompt("Agent ID (optional, leave blank to list all)", default="")
            if not agent_id:
                agent_id = None
        results = svc.list_credentials(agent_id=agent_id)
        if results and "error" in results[0]:
            if as_json:
                _print_json(results[0])
                sys.exit(1)
            _error(results[0]["error"])

        if as_json:
            _print_json({"agent_id": agent_id, "count": len(results), "credentials": results})
            return

        if not results:
            _warn(f"No credentials found{' for ' + agent_id if agent_id else ''}.")
            return

        _header(f"Credentials{' for ' + agent_id if agent_id else ''} ({len(results)} found)")
        for cred in results:
            cred_id = cred.get("id", "N/A")
            cred_types = ", ".join(cred.get("type", []))
            subject = cred.get("credentialSubject", {}).get("id", "N/A")
            revoked = status_revoked(cred)
            status_str = click.style("REVOKED", fg="red") if revoked else click.style("ACTIVE", fg="green")
            click.echo(f"  {cred_id}")
            click.echo(f"    Type    : {cred_types}")
            click.echo(f"    Subject : {subject}")
            click.echo(f"    Status  : {status_str}")
            click.echo()

    elif cred_id_to_revoke:
        reason = "" if as_json else click.prompt("Revocation reason (optional)", default="")
        result = svc.revoke_credential(cred_id_to_revoke, reason=reason)
        if as_json:
            _print_json(result)
            if "error" in result:
                sys.exit(1)
            return
        if "error" in result:
            _error(result["error"])
        _success(f"Credential revoked: {cred_id_to_revoke}")
        _print_json(result)

    else:
        click.echo(click.get_current_context().get_help())


# ---------------------------------------------------------------------------
# attestix status
# ---------------------------------------------------------------------------


@cli.command(name="migrate")
@click.option("--from", "source", required=True,
              help="Source storage: a .toml file with a [storage] table, or a URL (file:///dir, "
                   "sqlite:///path.db, postgres://user@host/db, s3://bucket/prefix, az://container/prefix, "
                   "gs://bucket/prefix). Only read, never modified.")
@click.option("--to", "dest", required=True, help="Destination storage, same forms. Must be empty.")
def migrate_command(source, dest):
    """Copy every collection and tenant to another storage backend, then verify.

    Checks record digests (sha256 of the RFC 8785 form) in per-tenant order,
    chain heads, checkpoints and signatures on both sides. Prints a JSON report
    and exits 1 on any mismatch (2 when a store cannot be opened). Passwords
    belong in a TOML file as env: references, never on the command line.
    """
    from attestix.storage import open_spec
    from attestix.storage.migrate import migrate

    try:
        report = migrate(open_spec(source, read_only=True), open_spec(dest))
    except (ValueError, RuntimeError, OSError) as e:
        click.echo(click.style(f"Error: {e}", fg="red"), err=True)
        sys.exit(2)
    _print_json(report)
    sys.exit(0 if report["ok"] else 1)


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON (CI/CD).")
def status(as_json):
    """Show system status: data directory, version, and resource counts."""
    # Version
    try:
        ver = pkg_version("attestix")
    except PackageNotFoundError:
        try:
            from attestix import __version__
            ver = __version__
        except ImportError:
            ver = "unknown"

    if not as_json:
        _header("Attestix System Status")
        click.echo(f"  Version    : {ver}")
        click.echo(f"  Data dir   : {DATA_DIR}")
        click.echo()

    # Count resources
    identities = load_identities()
    agents = identities.get("agents", [])
    active_agents = [a for a in agents if not a.get("revoked")]
    revoked_agents = [a for a in agents if a.get("revoked")]

    credentials = load_credentials()
    creds = credentials.get("credentials", [])
    revoked_creds = known_revoked_ids(credentials)
    active_creds = [c for c in creds if c.get("id") not in revoked_creds]

    compliance_data = load_compliance()
    profiles = compliance_data.get("profiles", [])
    declarations = compliance_data.get("declarations", [])

    provenance_data = load_provenance()
    prov_entries = provenance_data.get("entries", [])

    # Audit chain (v0.4.0+) is persisted in audit.json with schema
    # {"events": [...]}. Previously this read provenance.json["audit_log"],
    # which silently reported 0 after every `attestix import` because the
    # importer writes to audit.json.
    audit_data: dict = {}
    try:
        from attestix import config as _config
        audit_data = _config._repo().load_document("audit")
    except (ValueError, OSError):
        audit_data = {}
    audit_entries = audit_data.get("events", [])

    if as_json:
        _print_json({
            "version": ver,
            "data_dir": str(DATA_DIR),
            "agents_active": len(active_agents),
            "agents_revoked": len(revoked_agents),
            "credentials": len(creds),
            "credentials_active": len(active_creds),
            "compliance_profiles": len(profiles),
            "declarations": len(declarations),
            "provenance_entries": len(prov_entries),
            "audit_log_entries": len(audit_entries),
        })
        return

    _header("Resource Counts")
    click.echo(f"  Agents (active)    : {len(active_agents)}")
    click.echo(f"  Agents (revoked)   : {len(revoked_agents)}")
    click.echo(f"  Credentials        : {len(creds)} ({len(active_creds)} active)")
    click.echo(f"  Compliance profiles: {len(profiles)}")
    click.echo(f"  Declarations       : {len(declarations)}")
    click.echo(f"  Provenance entries : {len(prov_entries)}")
    click.echo(f"  Audit log entries  : {len(audit_entries)}")


# ---------------------------------------------------------------------------
# attestix list
# ---------------------------------------------------------------------------

@cli.command(name="list")
@click.option("--protocol", default=None, help="Filter by source protocol.")
@click.option("--include-revoked", is_flag=True, help="Include revoked identities.")
@click.option("--limit", default=50, type=int, show_default=True, help="Maximum entries to return.")
@click.option("--risk-category", default=None, type=click.Choice(["minimal", "limited", "high", "unacceptable"], case_sensitive=False), help="Filter by EU AI Act risk category (joins compliance profiles).")
@click.option("--name-contains", default=None, help="Case-insensitive substring filter on display name.")
@click.option("--status", "status_filter", default=None, type=click.Choice(["active", "revoked", "expired"], case_sensitive=False), help="Filter by lifecycle status.")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON (CI/CD).")
def list_identities(protocol, include_revoked, limit, risk_category, name_contains, status_filter, as_json):
    """List all agent identities."""
    svc = get_service(IdentityService)
    agents = svc.list_identities(
        source_protocol=protocol,
        include_revoked=include_revoked,
        limit=limit,
        risk_category=risk_category,
        name_contains=name_contains,
        status=status_filter,
    )

    if as_json:
        _print_json({"count": len(agents), "agents": agents})
        return

    if not agents:
        _warn("No agent identities found.")
        return

    _header(f"Agent Identities ({len(agents)} found)")
    click.echo()

    for agent in agents:
        aid = agent.get("agent_id", "N/A")
        name = agent.get("display_name", "N/A")
        proto = agent.get("source_protocol", "N/A")
        revoked = agent.get("revoked", False)
        status_str = click.style("REVOKED", fg="red") if revoked else click.style("ACTIVE", fg="green")
        rep = agent.get("reputation_score")
        rep_str = f"{rep}" if rep is not None else "N/A"

        click.echo(f"  {click.style(aid, bold=True)}")
        click.echo(f"    Name       : {name}")
        click.echo(f"    Protocol   : {proto}")
        click.echo(f"    Status     : {status_str}")
        click.echo(f"    Reputation : {rep_str}")
        click.echo()

    # Show risk-category summary from compliance profiles
    compliance_data = load_compliance()
    profiles = compliance_data.get("profiles", [])
    agent_ids = {a.get("agent_id") for a in agents}
    risk_counts = {"minimal": 0, "limited": 0, "high": 0, "unacceptable": 0}
    for profile in profiles:
        if profile.get("agent_id") in agent_ids:
            cat = profile.get("risk_category", "").lower()
            if cat in risk_counts:
                risk_counts[cat] += 1

    _header("Risk Category Summary")
    for category in ("minimal", "limited", "high", "unacceptable"):
        count = risk_counts[category]
        color = {"minimal": "green", "limited": "yellow", "high": "red", "unacceptable": "magenta"}[category]
        click.echo(f"  {click.style(category.capitalize(), fg=color):30s}: {count}")
    click.echo()


# ---------------------------------------------------------------------------
# attestix import (M6 portability bundle ingest)
# ---------------------------------------------------------------------------

@cli.command(name="import")
@click.argument("bundle_path", type=click.Path(exists=True, dir_okay=False, readable=True))
@click.option("--force", is_flag=True, help="Allow import even if local data is non-empty (rows are appended, not merged).")
@click.option("--workspace", default=None, help="Target local workspace label (defaults to the bundle's workspace slug).")
@click.option("--verify-only", is_flag=True, help="Verify bundle integrity (manifest + per-table sha + chain) and report; do not write.")
def import_cmd(bundle_path, force, workspace, verify_only):
    """Import an Attestix portability bundle (M6 cloud export) into local OSS storage.

    Reads the gzipped USTAR bundle at BUNDLE_PATH, verifies the manifest +
    per-table SHA-256 + audit-chain end-to-end, and writes every row into the
    local Attestix storage (``~/.attestix/``) through the v0.4.0 Repository
    boundary. By default the command refuses if any local identities,
    credentials, or audit events already exist; pass --force to override.
    """
    # Local import: keep the CLI startup path snappy when this command is not used.
    from attestix.portability import (
        BundleError,
        BundleSchemaTooNewError,
        Importer,
        LocalDataExistsError,
        read_bundle,
    )

    # 1) Parse the bundle.
    try:
        bundle = read_bundle(bundle_path)
    except BundleError as e:
        _error(str(e))

    target_tenant = workspace or bundle.workspace.get("slug") or "default"
    importer = Importer(tenant_id=target_tenant)

    # 2) Refuse on non-empty unless --force.
    if not force and not verify_only and not importer.local_data_is_empty():
        summary = importer.local_data_summary()
        non_empty = [f"{k}={v}" for k, v in summary.items() if v]
        _error(
            "local Attestix storage is not empty ("
            + ", ".join(non_empty)
            + "). Re-run with --force to import alongside the existing rows, or "
            + "with --verify-only to inspect the bundle without writing."
        )

    _header(f"Attestix bundle: {bundle.path.name}")
    click.echo(f"  Format       : {bundle.bundle_format}")
    click.echo(f"  Manifest ver : {bundle.manifest_version}")
    click.echo(f"  Workspace    : {bundle.workspace.get('slug', '?')} ({bundle.workspace.get('id', '?')})")
    click.echo(f"  Region       : {bundle.workspace.get('region', '?')} / residency={bundle.workspace.get('data_residency', '?')}")
    click.echo(f"  Exported at  : {bundle.exported_at}")
    click.echo(f"  Exported by  : {bundle.exported_by.get('email') or bundle.exported_by.get('user_id') or '?'}")
    click.echo(f"  Core version : {bundle.core_version}")
    click.echo(f"  DB migration : {bundle.db_migration_max}")
    click.echo(f"  Target tenant: {target_tenant}")
    if target_tenant != bundle.workspace.get("slug", target_tenant):
        click.echo(
            f"  (audit_events stay under their original tenant "
            f"{bundle.workspace.get('slug')!r} so the chain hash remains valid)"
        )
    click.echo()

    # 3) Run the import (which also re-verifies schema + sha + chain).
    try:
        result = importer.run(bundle, force=force, verify_only=verify_only)
    except BundleSchemaTooNewError as e:
        _error(str(e))
    except LocalDataExistsError as e:
        _error(str(e))
    except BundleError as e:
        _error(str(e))

    _header("Tables")
    for t in result.tables:
        if t.oss_collection is None:
            note = click.style("skipped", fg="yellow")
            label = f"{t.name:<24}"
            click.echo(f"  [-] {label} {t.rows_seen} rows  {note} (cloud-only)")
            continue
        check = click.style("OK", fg="green")
        label = f"{t.name:<24}"
        sha_short = t.sha256[:12] + "…" if t.sha256 else ""
        click.echo(f"  [{check}] {label} {t.rows_written} rows  sha256:{sha_short}")
    click.echo()

    if result.chain_verified:
        _success("Audit chain reconciliation: VERIFIED")
    else:
        click.echo("  (no audit_events in bundle — nothing to chain-verify)")

    if verify_only:
        _success("\nVerify-only mode: bundle is intact. No data written.")
        return

    _success(f"\nImport complete. {result.total_written} rows written under tenant {result.target_tenant!r}.")
    click.echo()
    _header("Next steps")
    click.echo("  attestix list                # see imported identities")
    click.echo("  attestix audit <agent_id>    # verify the imported audit chain")
    click.echo("  attestix status              # confirm aggregate counts")


# ---------------------------------------------------------------------------
# attestix export (OSS portability bundle export)
# ---------------------------------------------------------------------------

@cli.command(name="export")
@click.argument("output_path", type=click.Path(writable=True))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["bundle", "oscal", "cyclonedx"], case_sensitive=False),
    default="bundle",
    show_default=True,
    help="bundle: portability tarball. oscal: OSCAL 1.2 documents into the OUTPUT_PATH directory. "
    "cyclonedx: one CycloneDX 1.7 ML-BOM with a CDXA declaration. oscal and cyclonedx need --agent-id.",
)
@click.option("--agent-id", default=None, help="Agent whose records to export (oscal, cyclonedx).")
@click.option(
    "--workspace",
    default=None,
    help="Only export rows tagged with this local workspace tenant (default: every row).",
)
@click.option(
    "--include-anchors/--no-include-anchors",
    default=True,
    show_default=True,
    help="Include the anchors collection in the bundle.",
)
@click.option(
    "--include-audit/--no-include-audit",
    default=True,
    show_default=True,
    help="Include the audit_events collection in the bundle.",
)
@click.option(
    "--force",
    is_flag=True,
    help="Overwrite output_path if it already exists.",
)
@click.option(
    "--no-pretty",
    is_flag=True,
    help="Suppress the per-table progress lines (JSON-only summary at the end).",
)
def export_cmd(output_path, fmt, agent_id, workspace, include_anchors, include_audit, force, no_pretty):
    """Export local OSS state as an Attestix portability bundle (M6-compatible),
    or one agent's records as evidence in OSCAL 1.2 / CycloneDX 1.7 format.

    Writes a USTAR + gzip tarball at OUTPUT_PATH containing one JCS-canonical
    JSONL file per table, a ``manifest.json``, and a side-car
    ``manifest.sha256`` — the exact format the cloud worker emits and the
    importer (``attestix import``) accepts.

    The output is byte-stable across re-runs against the same OSS state:
    members are sorted alphabetically, tar mtimes are pinned to 0, and the
    gzip header carries mtime=0. Two consecutive exports of the same data
    produce identical bytes — useful for diffing audit-chain drift across
    backups.
    """
    fmt = fmt.lower()
    if fmt != "bundle":
        from attestix.services.evidence_export import ExportFormatError, write_documents

        if not agent_id:
            _error(f"--format {fmt} needs --agent-id")
        try:
            paths = write_documents(agent_id, fmt, Path(output_path), force=force)
        except ExportFormatError as e:
            _error(str(e))
        if not no_pretty:
            for p in paths:
                click.echo(f"  wrote {p}")
        _success(
            f"exported {len(paths)} file(s): evidence in {fmt.upper() if fmt == 'oscal' else 'CycloneDX'} "
            f"format, not a conformity determination"
        )
        return

    from attestix.portability import BundleWriteError, write_bundle

    out = Path(output_path)
    if out.is_dir():
        _error(f"{out!s} is a directory; the bundle needs a file path")
    if out.exists() and not force:
        _error(
            f"refusing to overwrite existing file {out!s}. "
            f"Re-run with --force to replace it."
        )

    if not no_pretty:
        _header(f"Attestix export → {out}")
        if workspace:
            click.echo(f"  Workspace filter : {workspace}")
        else:
            click.echo(f"  Workspace filter : (every tenant)")
        click.echo(f"  Include anchors  : {include_anchors}")
        click.echo(f"  Include audit    : {include_audit}")
        click.echo()

    try:
        result = write_bundle(
            out,
            workspace=workspace,
            include_anchors=include_anchors,
            include_audit=include_audit,
        )
    except BundleWriteError as e:
        _error(str(e))

    if not no_pretty:
        _header("Tables")
        for t in result.tables:
            check = click.style("OK", fg="green")
            label = f"{t.name:<24}"
            sha_short = t.sha256[:12] + "…"
            click.echo(
                f"  [{check}] {label} {t.row_count} rows  sha256:{sha_short}"
            )
        click.echo()

    _success(
        f"wrote {result.path}  {result.bytes} bytes  manifest_sha256={result.manifest_sha256}"
    )


# --- Delegation v2 chains (keys stay on the client) ------------------------

@cli.group()
def chain():
    """Delegation v2: hops signed by each delegator's own key, checked offline."""


@chain.command(name="keygen")
@click.option("--out", "out", required=True, type=click.Path(dir_okay=False), help="Private key file to write (0600 PEM).")
@click.option("--alg", type=click.Choice(["EdDSA", "ES256"]), default="EdDSA", show_default=True)
def chain_keygen(out, alg):
    """Create a principal or agent key; prints its did:key."""
    from attestix.services import chain_delegation as cd
    key, did = cd.generate_key(alg)
    cd.save_key(key, out)
    click.echo(did)


@chain.command(name="delegate")
@click.option("--key", "key_file", required=True, type=click.Path(exists=True, dir_okay=False), help="Delegator's private key.")
@click.option("--audience", required=True, help="did:key of the agent receiving the grant.")
@click.option("--capability", "capabilities", multiple=True, required=True, help="Action name, or AuthZEN JSON {\"action\":{\"name\"},\"resource\":{...}}.")
@click.option("--constraints", default=None, help="Constraint set JSON (max_amount, payees, not_after, purpose, budget).")
@click.option("--parent", default=None, help="Parent token (omit at the root).")
@click.option("--ttl", default=3600, type=int, show_default=True, help="Seconds; clamped to the parent's expiry.")
def chain_delegate(key_file, audience, capabilities, constraints, parent, ttl):
    """Sign one hop; prints the token."""
    from attestix.services import chain_delegation as cd
    caps = [json.loads(c) if c.lstrip().startswith("{") else c for c in capabilities]
    try:
        click.echo(cd.delegate(cd.load_key(key_file), audience, caps, parent=parent,
                               constraints=json.loads(constraints) if constraints else None, ttl_seconds=ttl))
    except ValueError as e:
        _error(str(e))
        sys.exit(1)


@chain.command(name="revoke")
@click.option("--key", "key_file", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--jti", required=True, help="jti of the hop to revoke (its children fall with it).")
def chain_revoke(key_file, jti):
    """Sign a revocation statement; prints it."""
    from attestix.services import chain_delegation as cd
    click.echo(cd.revoke(cd.load_key(key_file), jti))


@chain.command(name="verify")
@click.argument("token")
@click.option("--trust", "trust_file", required=True, type=click.Path(exists=True, dir_okay=False), help="Verifier trust file ([delegation] root_principals).")
@click.option("--revocations", "rev_file", default=None, type=click.Path(exists=True, dir_okay=False), help="File of revocation statements, one per line.")
@click.option("--audience", default=None, help="Agent presenting the token.")
def chain_verify(token, trust_file, rev_file, audience):
    """Verify a chain offline with only the trust file; exits 1 if invalid."""
    from attestix.services import chain_delegation as cd
    trust = cd.load_trust(trust_file)
    revs = [ln for ln in Path(rev_file).read_text().split("\n") if ln.strip()] if rev_file else None
    result = cd.verify_chain(token, trust["root_principals"], revocations=revs, expected_audience=audience)
    _print_json(result)
    sys.exit(0 if result["valid"] else 1)


# --- Pre-action check --------------------------------------------------------

@cli.group()
def authz():
    """Pre-action check (AuthZEN): allow, deny or ask before a call runs."""


@authz.command(name="evaluate")
@click.option("--request", "request_file", required=True, type=click.Path(exists=True, dir_okay=False), help="AuthZEN evaluation request JSON.")
def authz_evaluate(request_file):
    """Evaluate and record; exit 0 when the call may run (always in record-only mode), else 1 deny, 2 ask."""
    from attestix.auth.crypto import strict_json_loads
    from attestix.services.policy_service import PolicyService
    resp = get_service(PolicyService).evaluate(strict_json_loads(Path(request_file).read_text()))
    _print_json(resp)
    sys.exit(0 if resp["decision"] else {"ask": 2}.get(resp["context"].get("outcome"), 1))


@authz.command(name="effect")
@click.argument("evaluation_id")
@click.option("--effect-token", required=True, help="context.effect_token from `attestix authz evaluate`.")
@click.option("--outcome", type=click.Choice(["committed", "not_run", "unknown"]), default="committed", show_default=True)
def authz_effect(evaluation_id, effect_token, outcome):
    """Record the effect of an allowed call (once)."""
    from attestix.services.policy_service import PolicyService
    try:
        _print_json(get_service(PolicyService).after_action(evaluation_id, outcome, effect_token=effect_token))
    except ValueError as e:
        _error(str(e))
        sys.exit(1)


@authz.command(name="approve")
@click.option("--key", "key_file", required=True, type=click.Path(exists=True, dir_okay=False), help="Approver's private key.")
@click.option("--access-request", "ar_file", required=True, type=click.Path(exists=True, dir_okay=False), help="context.access_request JSON from an ask.")
@click.option("--ttl", default=600, type=int, show_default=True)
def authz_approve(key_file, ar_file, ttl):
    """Sign a single-use approval for exactly that call; prints context.approval JSON."""
    from attestix.services import chain_delegation as cd
    from attestix.services.policy_service import approve
    try:
        _print_json(approve(cd.load_key(key_file), json.loads(Path(ar_file).read_text()), ttl_seconds=ttl))
    except (ValueError, KeyError) as e:
        _error(str(e))
        sys.exit(1)


@authz.command(name="submit-approval")
@click.argument("approval_file", type=click.Path(exists=True, dir_okay=False))
def authz_submit_approval(approval_file):
    """Store a signed approval so the call it covers runs once when made again."""
    from attestix.services.policy_service import PolicyService
    try:
        _print_json(get_service(PolicyService).add_approval(json.loads(Path(approval_file).read_text())))
    except ValueError as e:
        _error(str(e))
        sys.exit(1)


# --- Operator view of the decision log ----------------------------------------

def _since(text):
    import re
    import time as _t
    from datetime import datetime as _dt
    if not text:
        return 0
    m = re.fullmatch(r"(\d+)([smhd])", text)
    if m:
        return int(_t.time()) - int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return int(_dt.fromisoformat(text.replace("Z", "+00:00")).timestamp())


@cli.group()
def decisions():
    """What the pre-action check decided, read from the signed log (not from any agent)."""


def _decision_rows(since):
    from attestix.services.policy_service import PolicyService
    svc = get_service(PolicyService)
    rows = [r for r in svc.records() if r.get("kind") == "decision" and r["time"] >= since]
    return svc, rows


@decisions.command(name="tail")
@click.option("-n", "count", default=20, show_default=True, help="How many decisions.")
@click.option("--since", default=None, help="Only after this time: 30m, 2h, 1d or an ISO time.")
def decisions_tail(count, since):
    """The latest decisions, one line each."""
    from datetime import datetime as _dt, timezone as _tz
    svc, rows = _decision_rows(_since(since))
    for r in rows[-count:]:
        req = r.get("request") or {}
        click.echo(f"{_dt.fromtimestamp(r['time'], _tz.utc):%Y-%m-%dT%H:%M:%SZ}  {r['result'].upper():5}  "
                   f"{(req.get('action') or {}).get('name')}  agent={(r.get('parties') or {}).get('agent')}  "
                   f"session={req.get('session')}  reason={r['reason_code']}  decision={r['id']}")


@decisions.command(name="summary")
@click.option("--since", default=None, help="Only after this time: 30m, 2h, 1d or an ISO time.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
def decisions_summary(since, as_json):
    """Per session: calls allowed, refused and asked, with every refused call listed.

    Shows what an agent did not tell you: the log is signed and verified here.
    Exits 1 when the log does not verify.
    """
    from collections import defaultdict
    svc, rows = _decision_rows(_since(since))
    verdict = svc.verify_log()
    sessions = defaultdict(lambda: {"agent": None, "allow": 0, "deny": 0, "ask": 0, "replay_refused": 0, "not_run": []})
    for r in rows:
        req = r.get("request") or {}
        s = sessions[req.get("session") or "(no session)"]
        s["agent"] = (r.get("parties") or {}).get("agent")
        s[r["result"]] += 1
        if r["reason_code"] == "approval_used":
            s["replay_refused"] += 1
        if r["result"] != "allow":
            s["not_run"].append({"time": r["time"], "action": (req.get("action") or {}).get("name"),
                                 "result": r["result"], "reason": r["reason_code"], "decision": r["id"]})
    out = {"log_valid": verdict["valid"], "log_problem": verdict.get("problem"), "sessions": dict(sessions)}
    if as_json:
        _print_json(out)
    else:
        click.echo(f"decision log: {'VERIFIED' if verdict['valid'] else 'FAILED ' + str(verdict.get('problem'))}")
        for sid, s in out["sessions"].items():
            click.echo(f"session {sid}  agent={s['agent']}  allowed={s['allow']}  refused={s['deny']}  "
                       f"asked={s['ask']}  replay_refused={s['replay_refused']}")
            for b in s["not_run"]:
                click.echo(f"    NOT RUN  {b['action']}  {b['result']}  {b['reason']}  decision={b['decision']}")
    sys.exit(0 if verdict["valid"] else 1)


@cli.command(name="guard-proxy", context_settings={"ignore_unknown_options": True})
@click.option("--url", default=None, help="Upstream streamable-HTTP MCP endpoint, instead of a command.")
@click.option("--subject", default=None, help="Agent id the calls are evaluated for (default ATTESTIX_GUARD_SUBJECT).")
@click.option("--delegation", default=None, help="Delegation v2 chain presented with every call.")
@click.option("--session", default=None, help="Session id for alerts and `attestix decisions summary`.")
@click.option("--env", "env_allow", multiple=True,
              help="Environment variable to pass to the upstream (repeatable); ATTESTIX_ names are refused.")
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
def guard_proxy(url, subject, delegation, session, env_allow, command):
    """MCP Guard: serve an upstream MCP server's tools on stdio, each call checked first.

    attestix guard-proxy -- python my_server.py   |   attestix guard-proxy --url http://host/mcp
    """
    import asyncio
    from attestix.guard import run_proxy
    if not url and not command:
        _error("give an upstream command after -- or --url")
        sys.exit(2)
    if any(n.upper().startswith("ATTESTIX_") for n in env_allow):
        _error("--env: Attestix settings and secrets are never passed to the upstream")
    asyncio.run(run_proxy(list(command) or None, url, subject=subject, delegation=delegation, session=session,
                          env_allow=env_allow))


@authz.command(name="verify-log")
@click.option("--operator", "operators", multiple=True, help="Trusted operator did:key (default: this instance).")
def authz_verify_log(operators):
    """Verify the decision log offline; exits 1 if it fails."""
    from attestix.services.policy_service import PolicyService
    result = get_service(PolicyService).verify_log(list(operators) or None)
    _print_json(result)
    sys.exit(0 if result["valid"] else 1)


# --- keys (docs/keys.md) ---


@cli.group()
def keys():
    """Signing keys: show, upgrade the key file, rotate, key history."""


@keys.command(name="show")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
def keys_show(as_json):
    """The key each purpose signs with (no private material is read out)."""
    from attestix.signing import PURPOSES, resolve_reference, select_signer

    rows = []
    for purpose in PURPOSES:
        ref = resolve_reference(purpose)[0]
        try:
            s = select_signer(purpose=purpose)
            info = s.describe() if hasattr(s, "describe") else {"did": s.did, "alg": s.alg, "provider": "inprocess"}
            rows.append({"purpose": purpose, "reference": ref, **info})
        except Exception as e:
            rows.append({"purpose": purpose, "reference": ref, "error": str(e)})
    if as_json:
        _print_json(rows)
        return
    for r in rows:
        click.echo(f"  {r['purpose']:<12} {r['reference']:<28} {r.get('alg', ''):<6} {r.get('did') or r.get('error')}")


@keys.command(name="upgrade")
@click.option("--path", "key_path", default=None, help="Key file (default: the signing key file).")
def keys_upgrade(key_path):
    """Rewrite a local key file in the v2 format (Argon2id, random salt).

    The new file must decrypt to the same key before it replaces the old one.
    Needs ATTESTIX_KEY_PASSWORD (or [keys] password)."""
    import attestix_core
    from attestix import config
    from attestix.signing import _password, _tables

    path = key_path or str(config.SIGNING_KEY_FILE)
    password = _password(_tables(None)[0])
    if not password:
        _error("set ATTESTIX_KEY_PASSWORD (or [keys] password) first")
    try:
        with config.data_dir_lock():
            changed = attestix_core.keys.upgrade_local(path, password)
    except RuntimeError as e:
        _error(str(e))
    _success(f"{path}: upgraded to v2" if changed else f"{path}: already v2, nothing to do")


@keys.command(name="rotate")
@click.option("--purpose", "purposes", multiple=True, help="Purpose(s) to rotate (default: all).")
@click.option("--to", "new_ref", required=True, help="Provider reference of the new key, e.g. local:/path/new.json.")
@click.option("--alg", default="EdDSA", type=click.Choice(["EdDSA", "ES256"]), show_default=True,
              help="Algorithm when a new local key file is created.")
def keys_rotate(purposes, new_ref, alg):
    """Rotate to a new key: the history entry is signed by the outgoing and the
    incoming key. Then point the purpose's configuration at the new reference."""
    from attestix.signing import PURPOSES, select_signer
    from attestix.signing import history

    purposes = list(purposes) or list(PURPOSES)
    try:
        olds = {p: select_signer(purpose=p) for p in purposes}
        if len({o.did for o in olds.values()}) != 1:
            _error("these purposes use different keys now; rotate them one at a time")
        from attestix.signing import ProviderSigner, _open, resolve_reference

        ref, opts, _ = resolve_reference(None, {"signer": new_ref})
        new = ProviderSigner(_open(ref, {**opts, "alg": alg}, None, "config"), reference=ref)
        entry = history.rotate(next(iter(olds.values())), new, purposes)
    except Exception as e:
        _error(str(e))
    _success(f"rotated {', '.join(purposes)} to {entry['did']} ({entry['alg']}) from {entry['valid_from']}")
    _warn(f"now set the key reference for {', '.join(purposes)} to {new_ref!r} "
          "(ATTESTIX_SIGNER[_PURPOSE] or [keys.<purpose>] provider)")


@keys.command(name="history")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
def keys_history(as_json):
    """The published key history, verified (signatures and chain)."""
    from attestix.signing import history

    try:
        rows = history.describe()
    except history.KeyHistoryError as e:
        _error(f"key history does not verify: {e}")
    if as_json:
        _print_json(rows)
        return
    if not rows:
        click.echo("  no key history yet (one key for every purpose)")
    for r in rows:
        click.echo(f"  {r['purpose']:<12} {r['alg']:<6} {r['provider']:<14} {r['valid_from']} -> "
                   f"{r['valid_to'] or 'now'}  {r['did']}")


# ---------------------------------------------------------------------------
# attestix packs (regulation packs)
# ---------------------------------------------------------------------------


def _conditions(pairs):
    """Parse NAME=yes|no options into {name: bool}."""
    out = {}
    for pair in pairs:
        name, _, value = pair.partition("=")
        if value.lower() not in ("yes", "no", "true", "false"):
            raise click.BadParameter(f"{pair!r}: use NAME=yes or NAME=no", param_hint="--condition")
        out[name] = value.lower() in ("yes", "true")
    return out


def _load_pack_or_exit(ref, did=(), allow_unsigned=False):
    from attestix.packs import PackError, load_pack

    try:
        return load_pack(ref, dids=did, require_signature=not allow_unsigned)
    except PackError as e:
        _error(str(e))
        sys.exit(1)


@cli.group()
def packs():
    """Regulation packs: map regulations and standards to Attestix evidence."""


@packs.command(name="list")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON.")
def packs_list(as_json):
    """List the built-in packs (each is signed and checked on load)."""
    from attestix.packs import builtin_ids

    rows = [_load_pack_or_exit(i).summary() for i in builtin_ids()]
    if as_json:
        _print_json(rows)
        return
    for r in rows:
        click.echo(f"  {r['id']:<24} {r['version']:<7} {r['items']:>3} items  {r['binding']:<21} {r['title']}")


@packs.command(name="show")
@click.argument("pack")
@click.option("--item", "item_id", default=None, help="Show one item.")
@click.option("--did", multiple=True, help="Extra trusted signer DID (repeatable).")
@click.option("--allow-unsigned", is_flag=True, help="Load a pack file that has no .sig file.")
def packs_show(pack, item_id, did, allow_unsigned):
    """Show a pack (built-in id or path to a pack file) as JSON."""
    p = _load_pack_or_exit(pack, did, allow_unsigned)
    if item_id:
        try:
            _print_json(p.item(item_id))
        except KeyError:
            _error(f"no item {item_id!r} in {p.id}")
            sys.exit(1)
        return
    _print_json({**p.summary(), "sources": p.data["sources"], "items": [i["id"] for i in p.items]})


@packs.command(name="report")
@click.argument("pack")
@click.option("--agent", "agent_id", required=True, help="Agent whose records are checked.")
@click.option("--role", "roles", multiple=True, help="Your role under the pack (repeatable); default: all roles.")
@click.option("--risk-class", default=None, help="Risk class; default: from the agent's compliance profile.")
@click.option("--condition", "conditions", multiple=True, help="NAME=yes|no for a pack condition (repeatable).")
@click.option("--format", "fmt", type=click.Choice(["json", "markdown"]), default="markdown", show_default=True)
@click.option("--output", default=None, type=click.Path(dir_okay=False, writable=True), help="Write to a file.")
@click.option("--did", multiple=True, help="Extra trusted signer DID (repeatable).")
@click.option("--allow-unsigned", is_flag=True, help="Load a pack file that has no .sig file.")
def packs_report(pack, agent_id, roles, risk_class, conditions, fmt, output, did, allow_unsigned):
    """Gap report: which records support evidence for each pack item.

    The report lists recorded evidence only. It is not a legal assessment.
    """
    from attestix.packs import gap_report, report_markdown

    p = _load_pack_or_exit(pack, did, allow_unsigned)
    report = gap_report(p, agent_id=agent_id, roles=roles or None, risk_class=risk_class,
                        conditions=_conditions(conditions))
    text = json.dumps(report, indent=2) + "\n" if fmt == "json" else report_markdown(report)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        _success(f"wrote {output}")
    else:
        click.echo(text, nl=False)


@packs.command(name="verify")
@click.argument("path", type=click.Path(exists=True, dir_okay=False))
@click.option("--did", multiple=True, help="Trusted signer DID (repeatable); the release key is always trusted.")
def packs_verify(path, did):
    """Validate a pack file and check its .sig signature."""
    p = _load_pack_or_exit(path, did)
    _success(f"{p.id} {p.version}: valid, signed by {p.signed_by}, sha256 {p.digest}")


@packs.command(name="sign")
@click.argument("path", type=click.Path(exists=True, dir_okay=False))
def packs_sign(path):
    """Sign a pack file with this instance's key (writes PATH.sig)."""
    from attestix.packs import PackError, sign_pack
    from attestix.signing import InProcessSigner

    signer = InProcessSigner()
    try:
        out = sign_pack(Path(path), signer)
    except PackError as e:
        _error(str(e))
        sys.exit(1)
    _success(f"wrote {out}; verify with: attestix packs verify {path} --did {signer.did}")


@packs.command(name="oscal")
@click.argument("pack")
@click.option("--output", "output_dir", required=True, type=click.Path(file_okay=False), help="Directory for the OSCAL files.")
@click.option("--did", multiple=True, help="Extra trusted signer DID (repeatable).")
@click.option("--allow-unsigned", is_flag=True, help="Load a pack file that has no .sig file.")
def packs_oscal(pack, output_dir, did, allow_unsigned):
    """Write the pack as an OSCAL 1.2 catalog plus one profile per role."""
    from attestix.packs import to_oscal

    p = _load_pack_or_exit(pack, did, allow_unsigned)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, doc in to_oscal(p).items():
        (out / name).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        click.echo(f"  wrote {out / name}")


if __name__ == "__main__":
    cli()
