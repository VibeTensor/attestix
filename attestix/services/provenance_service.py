"""Provenance service for Attestix.

Manages training data provenance, model lineage tracking, and
Article 12 EU AI Act automatic action logging (audit trail).
"""

from attestix.config import storage_transaction, storage_transactional

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from attestix.audit import AuditEventEmitter, resolve_emitter, safe_emit
from attestix.audit import checkpoint as cp
from attestix.audit import privacy
from attestix import config as config_module
from attestix.config import apply_ops, load_provenance
from attestix.storage.repository import ConflictError
from attestix.auth import crypto as crypto_algs
from attestix.auth.crypto import key_alg, verify_json_signature
from attestix.signing import history as key_history
from attestix.errors import ErrorCategory, log_and_format_error
from attestix.signing import Signer, select_signer
from attestix.storage.repository import DEFAULT_TENANT


#: Attempts at extending an action log when another writer extends it first.
from attestix.storage.repository import CAS_RETRIES as _CHAIN_RETRIES, backoff  # noqa: E402

VALID_ACTION_TYPES = {"inference", "delegation", "data_access", "external_call"}
# Entry v2 fields (design review 5.3 item 1); v1 entries carry none of them.
ENTRY_V2_FIELDS = {"grant", "principal", "tool", "args_digest", "result_digest", "decision",
                   "trace_id", "span_id", "parent_entry"}
_NAMESPACED_TYPE = re.compile(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)+")


class ProvenanceService:
    """Manages training data provenance, model lineage, and audit trails."""

    # Genesis hash for the first entry in a chain
    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        signer: Optional[Signer] = None,
        emitter: Optional[AuditEventEmitter] = None,
        tenant_id: str = DEFAULT_TENANT,
        privacy_policy: Optional[privacy.PrivacyPolicy] = None,
    ):
        # v0.4.0: sign through the pluggable Signer seam (default = in-process
        # Ed25519, byte-for-byte identical to v0.3.0).
        self._signer = signer or select_signer(purpose="log")
        self._server_did = self._signer.did
        # v0.4.0 (T033/T034): per-service audit emitter + tenant context. NOTE:
        # this service keeps its OWN hash-chained `audit_log` (Article 12) intact;
        # the shared AuditEvent emission here is the additive structured-audit
        # side channel and does not replace the existing provenance chain.
        self._emitter = resolve_emitter(emitter, signer)
        self._tenant_id = tenant_id
        self._privacy = privacy_policy or privacy.PrivacyPolicy.from_env()

    @staticmethod
    def _chain_hash(previous_hash: str, entry_data: dict) -> str:
        """Compute SHA-256 hash linking this entry to the previous one.

        Creates a tamper-evident chain: modifying any earlier entry
        invalidates all subsequent hashes.
        """
        canonical = json.dumps(entry_data, sort_keys=True, separators=(",", ":"))
        combined = f"{previous_hash}:{canonical}"
        return hashlib.sha256(combined.encode("utf-8")).hexdigest()

    def _get_last_chain_hash(self, audit_log: list, agent_id: str) -> str:
        """Get the chain_hash of the last audit entry for this agent."""
        for entry in reversed(audit_log):
            if entry["agent_id"] == agent_id and "chain_hash" in entry:
                return entry["chain_hash"]
        return self.GENESIS_HASH

    @storage_transactional
    def record_training_data(
        self,
        agent_id: str,
        dataset_name: str,
        source_url: str = "",
        license: str = "",
        data_categories: Optional[List[str]] = None,
        contains_personal_data: bool = False,
        data_governance_measures: str = "",
        dataset_version: str = "",
        source: str = "",
    ) -> dict:
        """Record a training data source for an agent (Article 10 compliance).

        Args:
            source_url: Canonical URL of the dataset source. ``source`` is
                accepted as an alias (issue #39); if both are supplied,
                ``source_url`` wins.
            dataset_version: Optional dataset version string (issue #39),
                stored verbatim in the provenance entry.
            source: Alias for ``source_url`` (issue #39). Many callers pass
                ``source=`` intuitively; it is folded into ``source_url``.
        """
        try:
            # Issue #39: alias resolution. ``source_url`` is canonical; ``source``
            # is the common-sense alias researchers reach for. If only ``source``
            # is given, use it; if both are given, ``source_url`` wins.
            if not source_url and source:
                source_url = source

            entry_id = f"prov:{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc).isoformat()

            entry = {
                "entry_id": entry_id,
                "entry_type": "training_data",
                "agent_id": agent_id,
                "dataset_name": dataset_name,
                "dataset_version": dataset_version,
                "source_url": source_url,
                "license": license,
                "data_categories": data_categories or [],
                "contains_personal_data": contains_personal_data,
                "data_governance_measures": data_governance_measures,
                "recorded_at": now,
                "recorded_by": self._server_did,
            }

            signable = {k: v for k, v in entry.items() if k != "signature"}
            entry["signature"] = self._signer.sign(signable)

            apply_ops("provenance", [["append", "entries", entry]])

            safe_emit(
                self._emitter,
                action="provenance.record_training_data",
                target_id=entry_id,
                target_collection="provenance",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"entry_id": entry_id, "agent_id": agent_id,
                       "entry_type": "training_data"},
            )

            return entry
        except Exception as e:
            msg = log_and_format_error(
                "record_training_data", e, ErrorCategory.PROVENANCE,
                agent_id=agent_id, dataset_name=dataset_name,
            )
            return {"error": msg}

    @storage_transactional
    def record_model_lineage(
        self,
        agent_id: str,
        base_model: str,
        base_model_provider: str = "",
        fine_tuning_method: str = "",
        evaluation_metrics: Optional[Dict] = None,
        training_config: Optional[Dict] = None,
    ) -> dict:
        """Record model lineage chain for an agent (Article 11 compliance).

        Args:
            evaluation_metrics: Post-training evaluation metrics (accuracy,
                F1, etc.), stored verbatim.
            training_config: Optional training hyper-parameters (epochs, lr,
                etc.) (issue #39), stored verbatim alongside the metrics.
                Researchers frequently pass ``training_config=``; it is now
                an accepted first-class param rather than a TypeError.
        """
        try:
            entry_id = f"prov:{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc).isoformat()

            entry = {
                "entry_id": entry_id,
                "entry_type": "model_lineage",
                "agent_id": agent_id,
                "base_model": base_model,
                "base_model_provider": base_model_provider,
                "fine_tuning_method": fine_tuning_method,
                "evaluation_metrics": evaluation_metrics or {},
                "training_config": training_config or {},
                "recorded_at": now,
                "recorded_by": self._server_did,
            }

            signable = {k: v for k, v in entry.items() if k != "signature"}
            entry["signature"] = self._signer.sign(signable)

            apply_ops("provenance", [["append", "entries", entry]])

            safe_emit(
                self._emitter,
                action="provenance.record_model_lineage",
                target_id=entry_id,
                target_collection="provenance",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"entry_id": entry_id, "agent_id": agent_id,
                       "entry_type": "model_lineage"},
            )

            return entry
        except Exception as e:
            msg = log_and_format_error(
                "record_model_lineage", e, ErrorCategory.PROVENANCE,
                agent_id=agent_id, base_model=base_model,
            )
            return {"error": msg}

    def _log_state(self, repo, agent_id: str, row) -> dict:
        """Where the agent's log stands: ``frontier``, ``size``, ``log_id`` and
        ``prev_hash``, or ``{"error"...}`` when it fails its checkpoint."""
        mine = self._signer.public_key()

        def failed(status, detail):
            return {
                "error": f"The action log of {agent_id} fails its checkpoint "
                         f"({status.upper()}: {detail}); nothing was written. "
                         "Restore the log and its checkpoint from a backup, then run attestix audit.",
                "checkpoint_status": status,
            }

        if row and all(k in row for k in ("frontier", "size", "head", "log_id")):
            checkpoint = row.get("checkpoint")
            signer = cp.trusted_signer(checkpoint, self._server_did, current_key=mine)
            head = cp.verify_head(checkpoint, signer, row["log_id"], row["size"], row["frontier"], current_key=mine)
            if head["status"] != cp.VERIFIED:
                return failed(head["status"], head["detail"])
            if row.get("last_log_id"):
                # Indexed: the entry the row says is the newest one.
                hits = [e for e in repo.lookup("provenance_audit_log", row["last_log_id"], id_field="log_id")
                        if e.get("agent_id") == agent_id]
                newest = hits[-1] if hits else None
            else:  # rows written before last_log_id was kept
                newest = repo.find_last("provenance_audit_log", {"agent_id": agent_id})
            if (newest or {}).get("chain_hash") != row["head"]:
                # The entry and its row are written together, so a newer entry
                # with an unchanged row is a cut or edited log; a changed row is
                # another writer that appended between the two reads.
                if repo.get("provenance_checkpoints", agent_id, id_field="agent_id") != row:
                    return {"retry": True}
                return failed("truncated", "the log no longer ends at the entry its checkpoint covers")
            return {"frontier": row["frontier"], "size": row["size"], "log_id": row["log_id"],
                    "prev_hash": row["head"]}
        # No compact range yet (a new log, or one written before 0.7.0): read the
        # log once, check it against its checkpoint, and build the range.
        data = repo.peek_document("provenance")
        agent_log = [e for e in data.get("audit_log", []) if e.get("agent_id") == agent_id]
        prior = cp.find(data.get("checkpoints", []), agent_id)
        stored = cp.verify_checkpoint(prior, cp.trusted_signer(prior, self._server_did, current_key=mine),
                                      cp.log_id_for(agent_log), agent_log, current_key=mine)
        if stored["status"] in cp.FAILED:
            return failed(stored["status"], stored["detail"])
        frontier: list = []
        for size, entry in enumerate(agent_log):
            frontier = cp.extend(frontier, size, entry)
        return {"frontier": frontier, "size": len(agent_log), "log_id": cp.log_id_for(agent_log),
                "prev_hash": self._get_last_chain_hash(agent_log, agent_id)}

    @storage_transactional
    def _log_keys(self) -> list:
        """The lists one action-log append writes (for its locked section)."""
        keys = [("provenance", "audit_log"), ("provenance", "checkpoints"), ("provenance", "payloads")]
        if self._emitter is not None:
            keys += [("audit", "events", self._tenant_id), ("audit", "checkpoints", self._tenant_id)]
        return keys

    def log_action(
        self,
        agent_id: str,
        action_type: str,
        input_summary: str = "",
        output_summary: str = "",
        decision_rationale: str = "",
        human_override: bool = False,
        **v2,
    ) -> dict:
        """Log an agent action for Article 12 audit trail.

        Entry v2 (optional, all signed and chained): ``grant`` (``{"jti",
        "chain_digest"}`` of the delegation chain), ``principal``, ``tool``
        (``{"name", "server"?}``), ``args_digest``, ``result_digest``,
        ``decision`` (decision record id), ``trace_id``, ``span_id`` and
        ``parent_entry``. With any of them the entry carries
        ``entry_version: 2`` and ``action_type`` may be a namespaced type such
        as ``tool.call``. Without them the entry is a v1 entry, byte for byte.
        """
        try:
            v2 = {k: v for k, v in v2.items() if v is not None}
            unknown = set(v2) - ENTRY_V2_FIELDS
            if unknown:
                return {"error": f"Unknown entry fields: {', '.join(sorted(unknown))}"}
            if action_type not in VALID_ACTION_TYPES and not (v2 and _NAMESPACED_TYPE.fullmatch(action_type)):
                return {
                    "error": f"Invalid action_type '{action_type}'. "
                    f"Must be one of: {', '.join(sorted(VALID_ACTION_TYPES))}"
                }

            for attempt in range(_CHAIN_RETRIES):
                repo = config_module._repo()
                # One locked section per attempt (Postgres): the state is read and the
                # entry, its checkpoint, its audit event and the event's checkpoint are
                # written under the locks of those lists, so writers queue first come,
                # first served instead of losing compare-and-sets (no starved replica).
                try:
                    with repo.locked(self._log_keys()):
                        # O(log n) per append: the agent's checkpoint row carries the log's
                        # compact range; it must still match the signed checkpoint and end
                        # at the log's newest entry, or nothing is signed (a cut or edited
                        # log is never signed into validity).
                        row = repo.get("provenance_checkpoints", agent_id, id_field="agent_id")
                        state = self._log_state(repo, agent_id, row)
                        if "error" in state:
                            return state
                        if state.get("retry"):
                            backoff(attempt)
                            continue
                        log_id = f"audit:{uuid.uuid4().hex[:12]}"
                        now = datetime.now(timezone.utc).isoformat()

                        policy = self._privacy
                        text = policy.scrub({
                            "input_summary": input_summary,
                            "output_summary": output_summary,
                            "decision_rationale": decision_rationale,
                        })
                        log_entry = {
                            "log_id": log_id,
                            "agent_id": agent_id,
                            "action_type": action_type,
                            "human_override": human_override,
                            "timestamp": now,
                            "logged_by": self._server_did,
                            **({"alg": self._signer.alg} if self._signer.alg != "EdDSA" else {}),
                            cp.REQUIRED_FIELD: True,
                        }
                        if v2:
                            log_entry.update(v2, entry_version=2)
                        payload = sealed = None
                        if policy.private:
                            # Free text and exact time go to the encrypted store; the entry
                            # keeps a salted commitment and a coarse time bucket.
                            payload = {k: v for k, v in text.items() if k not in policy.clear_fields}
                            payload["timestamp"] = now
                            log_entry.update({k: v for k, v in text.items() if k in policy.clear_fields})
                            log_entry["timestamp"] = policy.bucket(now)
                            log_entry["commitment"], sealed = privacy.seal_payload(
                                privacy.KeyStore(), agent_id, log_id, payload)
                        else:
                            log_entry.update(text)

                        # Hash-chain: link this entry to the previous one for tamper evidence.
                        prev_hash = state["prev_hash"]
                        log_entry["prev_hash"] = prev_hash
                        log_entry["chain_hash"] = self._chain_hash(prev_hash, log_entry)

                        signable = {k: v for k, v in log_entry.items() if k != "signature"}
                        log_entry["signature"] = self._signer.sign(signable)

                        # Extend the compact range by this one leaf and sign the new head,
                        # so cutting the newest entry off is detected (the chain alone cannot).
                        frontier = cp.extend(state["frontier"], state["size"], log_entry)
                        log_name = state["log_id"] or cp.log_id_for([log_entry])
                        new_row = {"agent_id": agent_id,
                                   "checkpoint": cp.sign_head(self._signer, log_name, state["size"] + 1,
                                                              cp.frontier_root(frontier)),
                                   "log_id": log_name, "size": state["size"] + 1, "frontier": frontier,
                                   "head": log_entry["chain_hash"], "last_log_id": log_id}
                        ops = [["append", "audit_log", log_entry]]
                        if sealed is not None:
                            ops.append(["append", "payloads", {"log_id": log_id, "agent_id": agent_id, "sealed": sealed}])
                        ops.append(["put_by", "checkpoints", {"agent_id": agent_id}, new_row])
                        # Conditional on this agent's checkpoint row being exactly as read:
                        # another writer on the same agent makes it lose (retry), writers
                        # on other agents never conflict.
                        guard = {"row": "checkpoints", "match": {"agent_id": agent_id}, "expected": row}
                        emitter = self._emitter
                        if emitter is not None and emitter._repo is repo and repo.atomic_batches:
                            # The entry, its checkpoint, its audit event and the event's
                            # checkpoint as ONE durable record (one WAL line or one SQL
                            # transaction, one fsync): all of it is stored, or none.
                            try:
                                event, event_ops, event_guards = emitter.prepare(
                                    action="provenance.log_action", target_id=log_id, target_collection="provenance",
                                    actor=self._server_did, tenant_id=self._tenant_id,
                                    after={"log_id": log_id, "agent_id": agent_id, "action_type": action_type})
                                repo.apply_many([("provenance", ops, guard, None),
                                                 ("audit", event_ops, event_guards, self._tenant_id)])
                            except ConflictError:
                                if attempt + 1 == _CHAIN_RETRIES:
                                    raise
                                backoff(attempt)
                                continue  # re-read both heads and chain again
                            emitter.forward(event)
                            return {**log_entry, "payload": payload} if payload is not None else log_entry
                        try:
                            repo.apply_ops("provenance", ops, guard=guard)
                        except ConflictError:
                            if attempt + 1 == _CHAIN_RETRIES:
                                raise
                            backoff(attempt)
                            continue  # re-read the head and chain again
                        # The action log is itself the audit record: its audit.json event
                        # must exist too, so if the event cannot be written (a full disk can
                        # let the small journal line through), the entry is taken back out.
                        if self._emitter is not None:
                            try:
                                self._emitter.emit(
                                    action="provenance.log_action",
                                    target_id=log_id,
                                    target_collection="provenance",
                                    actor=self._server_did,
                                    tenant_id=self._tenant_id,
                                    after={"log_id": log_id, "agent_id": agent_id,
                                           "action_type": action_type},
                                )
                            except Exception:
                                undo = [["del_by", "audit_log", {"log_id": log_id}],
                                        ["del_by", "payloads", {"log_id": log_id}],
                                        ["put_by", "checkpoints", {"agent_id": agent_id}, row] if row
                                        else ["del_by", "checkpoints", {"agent_id": agent_id}]]
                                # Only while this entry is still the agent's newest one (guarded).
                                try:
                                    repo.apply_ops("provenance", undo, guard={"row": "checkpoints", "match": {"agent_id": agent_id},
                                                                              "expected": new_row})
                                except ConflictError:
                                    pass  # a newer entry follows it: it stays, without its event
                                raise

                        return {**log_entry, "payload": payload} if payload is not None else log_entry
                except ConflictError:
                    if attempt + 1 == _CHAIN_RETRIES:
                        raise
                    backoff(attempt)
                    continue

        except Exception as e:
            msg = log_and_format_error(
                "log_action", e, ErrorCategory.PROVENANCE,
                agent_id=agent_id, action_type=action_type,
            )
            return {"error": msg}

    def get_provenance(self, agent_id: str) -> dict:
        """Get full provenance record for an agent (training data + model lineage + audit summary).

        v0.4.0-rc.3 (P0 #5 of the rc.2 RC validation): ``audit_log_count`` now
        reflects BOTH the legacy ``provenance.json::audit_log`` chain (written
        by :meth:`log_action`) AND the new ``audit.json::events`` chain
        (written by every ``record_*`` / ``create_*`` / ``issue_*`` / ``revoke_*``
        service method via the per-service audit emitter, plumbed through the
        Identity / Compliance / Credential / Reputation / Provenance / DID /
        AgentCard / Delegation / Blockchain services in #84).

        Cross-referencing audit events to a specific ``agent_id`` walks the
        owning collection (``identities`` / ``compliance`` / ``credentials`` /
        ``provenance`` / ``delegations`` / ``reputation`` / ``anchors``) to
        translate ``target_id`` into the underlying agent, because the audit
        event itself stores only the SHA-256 ``change_digest`` of the
        before/after diff — never the raw fields (cf.
        ``attestix/audit/events.py`` for the rationale; the digest is the
        tamper-evidence anchor and is NOT a queryable index).

        Previously the documented GRC quickstart ran the full workflow but
        reported ``audit_log_count: 0`` because nothing it called wrote to
        the legacy chain.
        """
        try:
            data = load_provenance()

            training_data = [
                e for e in data["entries"]
                if e["agent_id"] == agent_id and e["entry_type"] == "training_data"
            ]
            model_lineage = [
                e for e in data["entries"]
                if e["agent_id"] == agent_id and e["entry_type"] == "model_lineage"
            ]
            audit_entries = [
                e for e in data["audit_log"]
                if e["agent_id"] == agent_id
            ]

            # v0.4.0-rc.3 (P0 #5): also count rows in the new audit collection
            # that pertain to this agent. Resolve ``target_id`` through each
            # owning collection so events like ``compliance.create_profile``
            # (target_id = profile_id) and ``credential.issue`` (target_id =
            # credential id) still attribute back to the correct agent.
            #
            # The whole block is wrapped in try/except so a missing /
            # unreadable audit.json never makes get_provenance fail — the
            # legacy chain remains the conservative fallback count.
            audit_events_count = 0
            audit_events_latest: list = []
            try:
                from attestix.config import (
                    load_compliance,
                    load_credentials,
                )

                # Build per-collection lookups (target_id -> agent_id) up-front
                # so each event is O(1) to attribute.
                related_target_ids: set = {agent_id}
                comp_data = load_compliance()
                for prof in comp_data.get("profiles", []):
                    if prof.get("agent_id") == agent_id:
                        related_target_ids.add(prof.get("profile_id", ""))
                for assess in comp_data.get("assessments", []):
                    if assess.get("agent_id") == agent_id:
                        related_target_ids.add(assess.get("assessment_id", ""))
                for decl in comp_data.get("declarations", []):
                    if decl.get("agent_id") == agent_id:
                        related_target_ids.add(decl.get("declaration_id", ""))
                cred_data = load_credentials()
                for cred in cred_data.get("credentials", []):
                    subj = (cred.get("credentialSubject") or {}).get("id")
                    if subj == agent_id:
                        related_target_ids.add(cred.get("id", ""))
                for entry in data.get("entries", []):
                    if entry.get("agent_id") == agent_id:
                        related_target_ids.add(entry.get("entry_id", ""))
                for ent in data.get("audit_log", []):
                    if ent.get("agent_id") == agent_id:
                        related_target_ids.add(ent.get("log_id", ""))
                related_target_ids.discard("")

                audit_doc = config_module._repo().peek_document("audit")
                for ev in audit_doc.get("events", []):
                    if ev.get("target_id") in related_target_ids:
                        audit_events_count += 1
                        audit_events_latest.append(ev)
            except Exception:
                pass

            total = len(audit_entries) + audit_events_count
            latest = (audit_entries + audit_events_latest)[-5:]
            return {
                "agent_id": agent_id,
                "training_data": training_data,
                "model_lineage": model_lineage,
                "audit_log_count": total,
                "audit_chain_count_legacy": len(audit_entries),
                "audit_events_count": audit_events_count,
                "latest_audit_entries": latest,
            }
        except Exception as e:
            msg = log_and_format_error(
                "get_provenance", e, ErrorCategory.PROVENANCE,
                agent_id=agent_id,
            )
            return {"error": msg}

    def latest_checkpoint(self, agent_id: str) -> Optional[dict]:
        """The stored signed checkpoint for an agent's action log, if any."""
        return cp.find(load_provenance().get("checkpoints", []), agent_id)

    def _entries(self, data: dict, agent_id: str) -> List[dict]:
        return [e for e in data["audit_log"] if e.get("agent_id") == agent_id]

    def _openings(self, data: dict, agent_id: str) -> Dict[str, Optional[dict]]:
        """log_id -> {"salt", "payload"} (None once the subject's key is erased)."""
        keys = privacy.KeyStore()
        commitments = {e["log_id"]: e.get("commitment") for e in self._entries(data, agent_id)}
        out = {}
        for row in data.get("payloads", []):
            if row.get("agent_id") == agent_id and commitments.get(row.get("log_id")):
                out[row["log_id"]] = privacy.open_payload(
                    keys, agent_id, row["log_id"], commitments[row["log_id"]], row["sealed"])
        return out

    def erase_payloads(self, agent_id: str) -> dict:
        """Crypto-shred an agent's private payloads (DPDP / GDPR erasure).

        Deletes the agent's payload key and ciphertexts. Entries, chain and
        checkpoints stay and still verify; only commitments remain.
        """
        with storage_transaction():
            data = load_provenance()
            removed = sum(1 for r in data.get("payloads", []) if r.get("agent_id") == agent_id)
            apply_ops("provenance", [["del_by", "payloads", {"agent_id": agent_id}]])
        return {"agent_id": agent_id, "key_deleted": privacy.KeyStore().shred(agent_id),
                "payloads_deleted": removed}

    def disclose_entry(self, agent_id: str, log_id: str) -> dict:
        """Selective disclosure of one entry for an auditor (see privacy.disclose)."""
        data = load_provenance()
        entries = self._entries(data, agent_id)
        index = next((i for i, e in enumerate(entries) if e.get("log_id") == log_id), None)
        checkpoint = cp.find(data.get("checkpoints", []), agent_id)
        if index is None or checkpoint is None or index >= checkpoint["tree_size"]:
            return {"error": f"{log_id} is not a checkpointed entry of {agent_id}"}
        opening = self._openings(data, agent_id).get(log_id)
        if "commitment" in entries[index] and opening is None:
            return {"error": f"payload of {log_id} was erased"}
        return privacy.disclose(entries, index, checkpoint, opening)

    def export_redacted(self, agent_id: str, include_fields=()) -> dict:
        data = load_provenance()
        return privacy.redacted_export(self._entries(data, agent_id),
                                       cp.find(data.get("checkpoints", []), agent_id),
                                       self._privacy, include_fields)

    def anchor_tick(self, witnesses=(), publish=None) -> dict:
        """Anchor all current checkpoints; call on a fixed schedule (cron/timer).

        Only the returned public record (a root of salted commitments, a
        minute-precision time and signatures) leaves the machine, through
        ``publish`` (a witness or transparency service, or the chain). The
        openings stay in the private store for later proofs.
        """
        # ponytail: one tick record per run kept forever; prune with log retention.
        with storage_transaction():
            data = load_provenance()
            checkpoints = [r["checkpoint"] for r in data.get("checkpoints", [])]
            # The pre-action check's ledger (Postgres, object storage): its newest
            # signed tenant checkpoints too, so deleting them is detected.
            from attestix.services.policy_service import policy_checkpoint_heads
            try:
                checkpoints += policy_checkpoint_heads(config_module._repo())
            except (AttributeError, NotImplementedError):  # a backend without partitions has no policy ledger
                pass
            # Any other error fails the tick: a tick that silently left the ledger's
            # heads out would stop pinning them, so deleting them would go unnoticed.
            public, private = privacy.anchor_tick(self._signer, checkpoints, witnesses)
            apply_ops("provenance", [["append", "anchor_ticks", private]])
        if publish is not None:
            results = publish(public)
            if isinstance(results, list):
                self.attach_receipts(public, results)
        return public

    def attach_receipts(self, record: dict, results: list) -> None:
        """Store anchor receipts with their tick (append-only; failures are not stored)."""
        receipts = [r["receipt"] for r in results if isinstance(r, dict) and r.get("receipt")]
        if not receipts:
            return
        with storage_transaction():
            data = load_provenance()
            for tick in reversed(data.get("anchor_ticks", [])):
                if tick["anchor"]["root"] == record["root"]:
                    new = {**tick, "receipts": [*tick.get("receipts", []), *receipts]}
                    apply_ops("provenance", [["swap", "anchor_ticks", tick, new]])
                    break

    def verify_audit_trail(self, agent_id: str, external_checkpoint=None) -> dict:
        """Verify every action-log entry for an agent: links, hashes, signatures,
        and the signed checkpoint (entry count + Merkle root).

        The chain alone cannot show that the newest entries were removed; the
        checkpoint can. ``external_checkpoint`` (dict or JSON text) is a copy kept
        elsewhere, checked in addition to the stored one, because a stored
        checkpoint can be deleted together with the log. Logs written before
        checkpoints existed report checkpoint status ``none`` and are otherwise
        verified as before.
        """
        problems = []
        prev = self.GENESIS_HASH
        # Verify what is on disk, not a cached copy (an out-of-band edit must show).
        getattr(config_module._repo(), "invalidate", lambda _c: None)("provenance")
        data = load_provenance()
        entries = self._entries(data, agent_id)
        mine = self._signer.public_key()
        for i, entry in enumerate(entries):
            where = f"entry {i} ({entry.get('log_id', 'N/A')})"
            body = {k: v for k, v in entry.items() if k not in ("chain_hash", "signature")}
            if entry.get("prev_hash") != prev:
                problems.append(f"Chain break at {where}")
            if self._chain_hash(entry.get("prev_hash", ""), body) != entry.get("chain_hash"):
                problems.append(f"Hash mismatch at {where}")
            alg = crypto_algs.canonical_alg(entry.get("alg", "EdDSA"))
            if alg not in crypto_algs.SUPPORTED_ALGS:
                # Never "valid" for a signature this verifier cannot check.
                problems.append(f"Unsupported signature algorithm {alg} at {where}")
                prev = entry.get("chain_hash")
                continue
            try:
                # The key this server used for logs at the entry's time (key history).
                public_key = key_history.trusted_key(
                    entry.get("logged_by"), entry.get("timestamp"), "log", self._server_did,
                    current_key=mine,
                    # private entries carry a floored time bucket
                    slack_seconds=86400 if "commitment" in entry else 0)
                signed = public_key is not None and alg == key_alg(public_key) \
                    and verify_json_signature(
                        public_key, {**body, "chain_hash": entry.get("chain_hash")}, entry["signature"]
                    )
            except Exception:
                signed = False
            if not signed:
                problems.append(f"Invalid signature at {where}")
            prev = entry.get("chain_hash")
        log_id = cp.log_id_for(entries)
        stored_cp = cp.find(data.get("checkpoints", []), agent_id)
        stored = cp.verify_checkpoint(
            stored_cp, cp.trusted_signer(stored_cp, self._server_did, current_key=mine), log_id, entries,
            current_key=mine,
        )
        result = {"checkpoint": stored}
        if external_checkpoint is not None:
            result["external_checkpoint"] = cp.verify_checkpoint(
                external_checkpoint, cp.trusted_signer(external_checkpoint, self._server_did, current_key=mine),
                log_id, entries, current_key=mine
            )
        for name, report in result.items():
            if report["status"] in cp.FAILED:
                label = "Checkpoint" if name == "checkpoint" else "External checkpoint"
                problems.append(f"{label} {report['status'].upper()}: {report['detail']}")
        # Private payloads must still open their commitments; erased ones are fine.
        erased = 0
        try:
            openings = self._openings(data, agent_id)
            erased = sum(1 for e in entries if e.get("commitment") and openings.get(e["log_id"]) is None)
        except ValueError as e:
            problems.append(f"Private payload store: {e}")
        result["payloads_erased"] = erased
        return {
            "valid": not problems,
            "entries_checked": len(entries),
            "last_chain_hash": prev,
            "problems": problems,
            **result,
        }

    def get_audit_trail(
        self,
        agent_id: str,
        action_type: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        limit: int = 50,
    ) -> List[dict]:
        """Query audit trail with filters. Private payloads are attached as
        ``payload`` (None once erased)."""
        try:
            data = load_provenance()
            openings = self._openings(data, agent_id) if data.get("payloads") else {}
            results = []

            for entry in data["audit_log"]:
                if entry["agent_id"] != agent_id:
                    continue
                if action_type and entry.get("action_type") != action_type:
                    continue
                if start_date:
                    if entry["timestamp"] < start_date:
                        continue
                if end_date:
                    if entry["timestamp"] > end_date:
                        continue
                if "commitment" in entry:
                    opened = openings.get(entry["log_id"])
                    entry = {**entry, "payload": opened["payload"] if opened else None}
                results.append(entry)
                if len(results) >= limit:
                    break

            return results
        except Exception as e:
            msg = log_and_format_error(
                "get_audit_trail", e, ErrorCategory.PROVENANCE,
                agent_id=agent_id,
            )
            return [{"error": msg}]
