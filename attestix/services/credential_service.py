"""Credential service for Attestix.

Issues, verifies, and manages W3C Verifiable Credentials (VC Data Model 1.1)
with Ed25519Signature2020 proofs.
"""

from attestix.config import storage_transactional

import logging
import uuid
import warnings
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

from attestix.auth.crypto import (
    did_key_fragment,
    verify_json_signature,
    did_key_to_public_key,
)
from attestix.audit import AuditEventEmitter, resolve_emitter, safe_emit
from attestix.config import (
    CLOCK_TOLERANCE_SECONDS, append_credential, load_credentials, save_credentials,
)
from attestix.errors import ErrorCategory, log_and_format_error
from attestix.signing import InProcessSigner, Signer
from attestix.storage.repository import DEFAULT_TENANT


# W3C VC contexts
VC_CONTEXT = [
    "https://www.w3.org/2018/credentials/v1",
    "https://w3id.org/security/suites/ed25519-2020/v1",
]

# Standard credential types
CREDENTIAL_TYPES = {
    "EUAIActComplianceCredential",
    "ConformityAssessmentCredential",
    "TransparencyObligationCredential",
    "TrainingDataProvenanceCredential",
    "AgentIdentityCredential",
}


# Storage metadata on imported rows is not part of the signed VC.
_STORAGE_FIELDS = ("_cloud_id", "_cloud_workspace_id", "tenant_id")


def not_before_ok(credential: dict) -> bool:
    """False when ``issuanceDate`` or ``validFrom`` is still in the future.

    Same clock tolerance as the ``nbf`` of a delegation, in every Attestix SDK.
    """
    latest = datetime.now(timezone.utc) + timedelta(seconds=CLOCK_TOLERANCE_SECONDS)
    # A date that is present but null or malformed raises, so verify fails closed.
    return all(
        datetime.fromisoformat(credential[key]) <= latest
        for key in ("issuanceDate", "validFrom")
        if key in credential
    )


def status_revoked(credential: dict) -> bool:
    """Whether this copy of a credential carries a revoked status."""
    status = credential.get("credentialStatus")
    entries = status if isinstance(status, list) else [status]
    return any(isinstance(entry, dict) and bool(entry.get("revoked")) for entry in entries)


def known_revoked_ids(data: dict) -> set:
    """Every credential id known here to be revoked.

    An import can add a second row for an id, and erasing an agent keeps only
    the id, so one row alone never answers whether a credential is revoked.
    """
    return {i for i in data.get("revoked_ids", []) if isinstance(i, str)} | {
        c["id"] for c in data["credentials"]
        if isinstance(c.get("id"), str) and status_revoked(c)
    }


def _stored_view(row: dict, revoked_ids: set) -> dict:
    """The credential in a stored row, with its status as known to the store."""
    credential = {k: v for k, v in row.items() if k not in _STORAGE_FIELDS}
    if credential.get("id") in revoked_ids and not status_revoked(credential):
        status = credential.get("credentialStatus")
        credential["credentialStatus"] = {
            **(status if isinstance(status, dict) else {}), "revoked": True,
        }
    return credential


class CredentialService:
    """Manages W3C Verifiable Credentials with Ed25519 proofs."""

    # Fields excluded from signing (mutable after issuance)
    MUTABLE_FIELDS = {"proof", "credentialStatus"}

    def __init__(
        self,
        signer: Optional[Signer] = None,
        emitter: Optional[AuditEventEmitter] = None,
        tenant_id: str = DEFAULT_TENANT,
    ):
        # v0.4.0: sign through the pluggable Signer seam (default = in-process
        # Ed25519, byte-for-byte identical to v0.3.0). An injected Signer (e.g.
        # KMS) swaps the backend with no change to public method signatures.
        self._signer = signer or InProcessSigner()
        self._server_did = self._signer.did
        # v0.4.0 (T033/T034): per-service audit emitter + tenant context (side
        # channel; tenant defaults to "default" for v0.3.0 parity).
        self._emitter = resolve_emitter(emitter, self._signer)
        self._tenant_id = tenant_id

    @storage_transactional
    def issue_credential(
        self,
        subject_id: Optional[str] = None,
        credential_type: str = "",
        issuer_name: str = "",
        claims: Optional[Dict] = None,
        expiry_days: int = 365,
        *,
        agent_id: Optional[str] = None,
    ) -> dict:
        """Issue a W3C Verifiable Credential with Ed25519Signature2020 proof.

        Args:
            agent_id: Preferred parameter - the agent DID or identifier for the
                credential subject.
            subject_id: Deprecated alias for agent_id. Kept for backward
                compatibility; will be removed in a future release.
            credential_type: W3C VC credential type string.
            issuer_name: Name of the issuing authority.
            claims: Dict of credential claims to embed.
            expiry_days: Days until the credential expires (default 365).
        """
        # Resolve agent_id / subject_id alias (agent_id takes priority)
        resolved_subject = agent_id or subject_id
        if subject_id and not agent_id:
            warnings.warn(
                "subject_id is deprecated in issue_credential; use agent_id instead.",
                DeprecationWarning,
                stacklevel=2,
            )
            logger.info(
                "Deprecation: subject_id passed to issue_credential - "
                "migrate callers to agent_id"
            )
        if not resolved_subject:
            return {"error": "Either agent_id or subject_id must be provided"}
        if claims is None:
            claims = {}

        subject_id = resolved_subject
        try:
            cred_id = f"urn:uuid:{uuid.uuid4()}"
            now = datetime.now(timezone.utc)
            expires = now + timedelta(days=expiry_days)

            vc_type = credential_type
            credential = {
                "@context": VC_CONTEXT,
                "id": cred_id,
                "type": ["VerifiableCredential", vc_type],
                "issuer": {
                    "id": self._server_did,
                    "name": issuer_name,
                },
                "issuanceDate": now.isoformat(),
                "expirationDate": expires.isoformat(),
                "credentialSubject": {
                    "id": subject_id,
                    **claims,
                },
                "credentialStatus": {
                    "id": f"{cred_id}#status",
                    "type": "RevocationList2021Status",
                    "revoked": False,
                    "revocation_reason": None,
                    "revoked_at": None,
                },
            }

            # Create Ed25519Signature2020 proof (exclude mutable fields)
            proof_payload = {k: v for k, v in credential.items() if k not in self.MUTABLE_FIELDS}
            signature = self._signer.sign(proof_payload)

            credential["proof"] = {
                "type": "Ed25519Signature2020",
                "created": now.isoformat(),
                "verificationMethod": f"{self._server_did}{did_key_fragment(self._server_did)}",
                "proofPurpose": "assertionMethod",
                "proofValue": signature,
            }

            # Append-only write (issue #108): avoid the O(N) load+copy+rewrite of
            # the whole credential store on every issuance. The on-disk shape is
            # unchanged. revoke_credential still uses load/save (it mutates an
            # existing record), so the read-modify-write path is untouched.
            append_credential(credential)

            safe_emit(
                self._emitter,
                action="credential.issue",
                target_id=cred_id,
                target_collection="credentials",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"id": cred_id, "type": credential["type"],
                       "subject": subject_id},
            )

            return credential
        except Exception as e:
            msg = log_and_format_error(
                "issue_credential", e, ErrorCategory.CREDENTIAL,
                subject_id=subject_id, credential_type=credential_type,
            )
            return {"error": msg}

    def verify_credential(self, credential_id: str) -> dict:
        """Verify a credential: check signature, expiry, and revocation status."""
        try:
            cred = self._find_credential(credential_id)
            if not cred:
                return {"valid": False, "credential_id": credential_id, "checks": {"exists": False}}

            checks = {"exists": True}

            # Check revocation
            checks["not_revoked"] = not status_revoked(cred)

            checks["not_before"] = not_before_ok(cred)

            # Check expiry
            exp_str = cred.get("expirationDate")
            if exp_str:
                exp_dt = datetime.fromisoformat(exp_str)
                checks["not_expired"] = datetime.now(timezone.utc) < exp_dt
            else:
                checks["not_expired"] = True

            # Check signature
            proof = cred.get("proof", {})
            proof_value = proof.get("proofValue")
            if proof_value:
                proof_payload = {k: v for k, v in cred.items() if k not in self.MUTABLE_FIELDS}
                try:
                    checks["signature_valid"] = self._verify_proof_bound(
                        self._issuer_did(cred), proof, proof_payload
                    )
                except Exception:
                    checks["signature_valid"] = False
            else:
                checks["signature_valid"] = False

            valid = all(v for v in checks.values() if isinstance(v, bool))
            return {
                "valid": valid,
                "credential_id": credential_id,
                "type": cred.get("type", []),
                "subject": cred.get("credentialSubject", {}).get("id"),
                "checks": checks,
            }
        except Exception as e:
            msg = log_and_format_error(
                "verify_credential", e, ErrorCategory.CREDENTIAL,
                credential_id=credential_id,
            )
            return {"error": msg}

    @storage_transactional
    def revoke_credential(self, credential_id: str, reason: str = "") -> dict:
        """Revoke a credential."""
        try:
            data = load_credentials()
            for cred in data["credentials"]:
                if cred.get("id") == credential_id:
                    cred["credentialStatus"] = {
                        "id": f"{credential_id}#status",
                        "type": "RevocationList2021Status",
                        "revoked": True,
                        "revocation_reason": reason,
                        "revoked_at": datetime.now(timezone.utc).isoformat(),
                    }
                    save_credentials(data)
                    safe_emit(
                        self._emitter,
                        action="credential.revoke",
                        target_id=credential_id,
                        target_collection="credentials",
                        actor=self._server_did,
                        tenant_id=self._tenant_id,
                        after={"id": credential_id, "revoked": True},
                    )
                    return {
                        "revoked": True,
                        "credential_id": credential_id,
                        "reason": reason,
                    }
            return {"error": f"Credential {credential_id} not found"}
        except Exception as e:
            msg = log_and_format_error(
                "revoke_credential", e, ErrorCategory.CREDENTIAL,
                credential_id=credential_id,
            )
            return {"error": msg}

    def get_credential(self, credential_id: str) -> Optional[dict]:
        """Get a credential by ID."""
        return self._find_credential(credential_id)

    def list_credentials(
        self,
        agent_id: Optional[str] = None,
        credential_type: Optional[str] = None,
        valid_only: bool = False,
        limit: int = 50,
    ) -> List[dict]:
        """List credentials with optional filters."""
        try:
            data = load_credentials()
            revoked_ids = known_revoked_ids(data)
            results = []

            for row in data["credentials"]:
                cred = _stored_view(row, revoked_ids)
                if agent_id:
                    subject = cred.get("credentialSubject", {}).get("id")
                    if subject != agent_id:
                        continue
                if credential_type:
                    if credential_type not in cred.get("type", []):
                        continue
                if valid_only:
                    if status_revoked(cred):
                        continue
                    exp_str = cred.get("expirationDate")
                    if exp_str:
                        exp_dt = datetime.fromisoformat(exp_str)
                        if datetime.now(timezone.utc) >= exp_dt:
                            continue

                results.append(cred)
                if len(results) >= limit:
                    break

            return results
        except Exception as e:
            msg = log_and_format_error(
                "list_credentials", e, ErrorCategory.CREDENTIAL,
            )
            return [{"error": msg}]

    def create_verifiable_presentation(
        self,
        agent_id: str,
        credential_ids: List[str],
        audience_did: str = "",
        challenge: str = "",
    ) -> dict:
        """Bundle multiple VCs into a Verifiable Presentation for a verifier."""
        try:
            credentials = []
            for cid in credential_ids:
                cred = self._find_credential(cid)
                if not cred:
                    return {"error": f"Credential {cid} not found"}
                # Verify the credential belongs to this agent
                subject = cred.get("credentialSubject", {}).get("id")
                if subject != agent_id:
                    return {"error": f"Credential {cid} does not belong to agent {agent_id}"}
                credentials.append(cred)

            vp_id = f"urn:uuid:{uuid.uuid4()}"
            now = datetime.now(timezone.utc)

            vp = {
                "@context": VC_CONTEXT,
                "id": vp_id,
                "type": ["VerifiablePresentation"],
                "holder": agent_id,
                "verifiableCredential": credentials,
            }

            if audience_did:
                vp["domain"] = audience_did
            if challenge:
                vp["challenge"] = challenge

            # Sign the presentation (includes challenge/domain for replay protection)
            proof_payload = {k: v for k, v in vp.items() if k != "proof"}
            signature = self._signer.sign(proof_payload)

            vp["proof"] = {
                "type": "Ed25519Signature2020",
                "created": now.isoformat(),
                "verificationMethod": f"{self._server_did}{did_key_fragment(self._server_did)}",
                "proofPurpose": "authentication",
                "proofValue": signature,
            }
            if challenge:
                vp["proof"]["challenge"] = challenge
            if audience_did:
                vp["proof"]["domain"] = audience_did

            return vp
        except Exception as e:
            msg = log_and_format_error(
                "create_verifiable_presentation", e, ErrorCategory.CREDENTIAL,
                agent_id=agent_id,
            )
            return {"error": msg}

    @staticmethod
    def _issuer_did(obj: dict) -> str:
        """Issuer DID of a credential, accepting ``issuer`` as a string or ``{id}``."""
        issuer = obj.get("issuer")
        if isinstance(issuer, dict):
            return issuer.get("id", "")
        return issuer or ""

    def _verify_proof_bound(self, expected_did: str, proof: dict, payload: dict) -> bool:
        """Verify ``proof.proofValue`` over ``payload`` against ``expected_did``.

        ``expected_did`` is the trust anchor -- a credential's ``issuer.id`` or
        a presentation's legitimate signer. The verifying key is decoded from
        ``expected_did``, never from ``proof.verificationMethod``: that field
        lives outside the signed payload and is attacker-controlled, so
        trusting it lets a self-signed object masquerade as a trusted issuer
        (key substitution). If ``verificationMethod`` is present it MUST
        reference the same DID as ``expected_did`` or verification fails.
        """
        if not expected_did:
            return False
        proof_value = proof.get("proofValue")
        if not proof_value:
            return False
        vm = proof.get("verificationMethod", "")
        if vm and vm.split("#")[0] != expected_did:
            return False
        pub_key = did_key_to_public_key(expected_did)
        return verify_json_signature(pub_key, payload, proof_value)

    def verify_presentation(
        self, presentation: dict, *, expected_challenge: Optional[str] = None,
        expected_domain: Optional[str] = None,
    ) -> dict:
        """Verify the server-signed presentation and its contained credentials.

        Expected context must be supplied by the verifier, not the presenter.
        Challenge consumption is the verifier's responsibility; this method
        checks binding but does not implement a single-use nonce store.
        """
        try:
            checks = {}

            # Check VP structure
            vp_types = presentation.get("type", [])
            if "VerifiablePresentation" not in vp_types:
                return {"valid": False, "reason": "Not a VerifiablePresentation"}

            checks["structure_valid"] = True
            holder = presentation.get("holder", "")

            # Verify VP proof/signature
            proof = presentation.get("proof", {})
            proof_value = proof.get("proofValue")
            if proof_value:
                proof_payload = {k: v for k, v in presentation.items() if k != "proof"}
                try:
                    # Presentations are signed by the server on behalf of the
                    # holder; the server DID is the trust anchor, not the
                    # attacker-controlled verificationMethod.
                    checks["vp_signature_valid"] = self._verify_proof_bound(
                        self._server_did, proof, proof_payload
                    )
                except Exception:
                    checks["vp_signature_valid"] = False
            else:
                checks["vp_signature_valid"] = False

            # Only signed top-level values can bind the presentation context.
            for field, expected in (("challenge", expected_challenge),
                                    ("domain", expected_domain)):
                signed_value = presentation.get(field)
                proof_value = proof.get(field)
                if signed_value:
                    checks[field + "_present"] = True
                checks[field + "_consistent"] = (
                    proof_value is None or proof_value == signed_value
                )
                if expected is not None:
                    checks[field + "_matches"] = (
                        isinstance(expected, str) and bool(expected)
                        and signed_value == expected
                    )
            checks["replay_protection"] = (
                "context_checked" if expected_challenge is not None
                and expected_domain is not None else "unchecked"
            )

            # Verify each contained credential
            credentials = presentation.get("verifiableCredential", [])
            checks["credential_count"] = len(credentials)
            # Nothing to check is not a pass.
            checks["credentials_valid"] = bool(credentials)

            for i, cred in enumerate(credentials):
                # Reuse the complete verifier so bundling cannot bypass expiry
                # or local revocation checks while retaining issuer key binding.
                if not self.verify_credential_external(cred).get("valid", False):
                    checks["credentials_valid"] = False

                # Check credential subject matches holder
                subject = cred.get("credentialSubject", {}).get("id")
                if subject != holder:
                    checks["holder_matches_subjects"] = False

            if "holder_matches_subjects" not in checks:
                checks["holder_matches_subjects"] = True

            valid = all(
                v for v in checks.values()
                if isinstance(v, bool)
            )
            return {
                "valid": valid,
                "holder": holder,
                "credential_count": len(credentials),
                "checks": checks,
            }
        except Exception as e:
            msg = log_and_format_error(
                "verify_presentation", e, ErrorCategory.CREDENTIAL,
            )
            return {"error": msg}

    def verify_credential_external(self, credential: dict) -> dict:
        """Verify a credential provided as raw JSON (for external verifiers).

        Does not require the credential to be in local storage.
        """
        try:
            checks = {}

            # Check structure
            vc_types = credential.get("type", [])
            if "VerifiableCredential" not in vc_types:
                return {"valid": False, "reason": "Not a VerifiableCredential"}
            checks["structure_valid"] = True

            # Revoked if the presented copy says so, the local record says so, or
            # the id was kept when a revoked record was erased. An unknown id is
            # reported as unknown, not as "not revoked": only the issuer can
            # answer for it, and ``valid`` then covers signature and dates only.
            cred_id = credential.get("id")
            data = load_credentials()
            known = bool(cred_id) and any(c.get("id") == cred_id for c in data["credentials"])
            revoked = status_revoked(credential) or (
                isinstance(cred_id, str) and cred_id in known_revoked_ids(data)
            )
            checks["not_revoked"] = False if revoked else (True if known else None)

            checks["not_before"] = not_before_ok(credential)

            # Check expiry
            exp_str = credential.get("expirationDate")
            if exp_str:
                exp_dt = datetime.fromisoformat(exp_str)
                checks["not_expired"] = datetime.now(timezone.utc) < exp_dt
            else:
                checks["not_expired"] = True

            # Verify signature
            proof = credential.get("proof", {})
            proof_value = proof.get("proofValue")
            if proof_value:
                proof_payload = {
                    k: v for k, v in credential.items() if k not in self.MUTABLE_FIELDS
                }
                try:
                    # Bind the verifying key to issuer.id (the trust anchor),
                    # rejecting any proof.verificationMethod that names a
                    # different DID (prevents issuer key-substitution).
                    checks["signature_valid"] = self._verify_proof_bound(
                        self._issuer_did(credential), proof, proof_payload
                    )
                except Exception:
                    checks["signature_valid"] = False
            else:
                checks["signature_valid"] = False

            valid = all(v for v in checks.values() if isinstance(v, bool))
            return {
                "valid": valid,
                "credential_id": cred_id,
                "type": vc_types,
                "issuer": self._issuer_did(credential),
                "subject": credential.get("credentialSubject", {}).get("id"),
                "revocation_status": (
                    "revoked" if revoked else "not_revoked" if known else "unknown"
                ),
                "checks": checks,
            }
        except Exception as e:
            msg = log_and_format_error(
                "verify_credential_external", e, ErrorCategory.CREDENTIAL,
            )
            return {"error": msg}

    def _find_credential(self, credential_id: str) -> Optional[dict]:
        """Look up a credential by ID."""
        data = load_credentials()
        for cred in data["credentials"]:
            if cred.get("id") == credential_id:
                return _stored_view(cred, known_revoked_ids(data))
        return None
