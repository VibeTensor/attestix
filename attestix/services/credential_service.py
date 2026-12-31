"""Credential service for Attestix.

Issues, verifies, and manages W3C Verifiable Credentials. Since 0.6.0 the
default is VC Data Model 2.0 with a signed Bitstring Status List entry and a
``DataIntegrityProof`` (``eddsa-jcs-2022``); an Ed25519Signature2020 proof over
JCS is the other 2.0 option. The earlier VC 1.1 form (Ed25519Signature2020 over
the payload without ``credentialStatus``) is the legacy suite: it is issued only
when asked for (``vc_version="1.1"``) and always verified. The VC 2.0 path
runs in the Rust core (``attestix_core.vc``).
"""

from attestix.config import storage_transactional

import hashlib
import json
import logging
import re
import secrets
import time
import uuid
import warnings
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

from attestix.auth.crypto import (
    did_key_fragment,
    verify_json_signature,
    did_key_to_public_key,
)
from attestix.audit import AuditEventEmitter, resolve_emitter, safe_emit
from attestix import config
from attestix.config import (
    CLOCK_TOLERANCE_SECONDS, append_credential, load_credentials, load_status_list,
)
from attestix.errors import ErrorCategory, log_and_format_error
from attestix.signing import Signer, select_signer
from attestix.storage.repository import DEFAULT_TENANT


# W3C VC contexts
VC_CONTEXT = [
    "https://www.w3.org/2018/credentials/v1",
    "https://w3id.org/security/suites/ed25519-2020/v1",
]

VC2_CONTEXT = ["https://www.w3.org/ns/credentials/v2"]
ED25519_2020_CONTEXT = "https://w3id.org/security/suites/ed25519-2020/v1"
EDDSA_JCS_2022 = "eddsa-jcs-2022"
# W3C vc-di-ecdsa with P-256: used automatically when the credentials key is ES256.
ECDSA_JCS_2019 = "ecdsa-jcs-2019"
ED25519_SIGNATURE_2020 = "Ed25519Signature2020"
VC2_PROOF_TYPES = (EDDSA_JCS_2022, ED25519_SIGNATURE_2020, ECDSA_JCS_2019)
DATA_INTEGRITY_SUITES = (EDDSA_JCS_2022, ECDSA_JCS_2019)
# Status entries whose bit lives in a signed list, so the entry itself is signed.
LIST_ENTRY_TYPES = {"BitstringStatusListEntry", "StatusList2021Entry"}
# ponytail: one revocation list of the W3C minimum size per instance; add list
# rotation when an instance issues more than 131,072 VC 2.0 credentials.
STATUS_LIST_BITS = 131_072
MAX_SAFE_INTEGER = 2**53 - 1
# Every ASCII digit byte to "d", every other byte to " ": a run of 16 digits in
# the JSON text is then one substring search (C speed, no regex, no walk).
_DIGIT_BYTES = bytes(100 if 48 <= b <= 57 else 32 for b in range(256))
_SIXTEEN_DIGITS = b"d" * 16


def _may_hold_unsafe_integer(text: str) -> bool:
    """False only when ``text`` has no run of 16 digits, so no integer in it can
    exceed 2^53 - 1 (json.dumps writes an int as plain digits)."""
    return _SIXTEEN_DIGITS in text.encode("utf-8", "surrogatepass").translate(_DIGIT_BYTES)


def _vc():
    try:
        from attestix_core import vc
    except ImportError as e:  # pragma: no cover - exercised only on a broken install
        raise RuntimeError("the native core is missing: reinstall attestix (it depends on attestix-core)") from e
    return vc


def _json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


def _exact_integers(obj) -> bool:
    """I-JSON (RFC 7493): JCS writes numbers as ES6 doubles, so an integer beyond
    2^53 - 1 would sign the same bytes as its neighbours (VC 2.0 only)."""
    if isinstance(obj, dict):
        return all(_exact_integers(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return all(_exact_integers(v) for v in obj)
    return not isinstance(obj, int) or abs(obj) <= MAX_SAFE_INTEGER


def uses_status_list(credential: dict) -> bool:
    """Whether the credential's status is a bit in a signed list (and so is signed itself)."""
    status = credential.get("credentialStatus")
    return isinstance(status, dict) and status.get("type") in LIST_ENTRY_TYPES


def _vc2_data_integrity(credential: dict) -> bool:
    """A VC 2.0 credential with no status entry and a Data Integrity proof (signed whole)."""
    context = credential.get("@context")
    first = context[0] if isinstance(context, list) and context else context
    proof = credential.get("proof")
    return (first == VC2_CONTEXT[0] and "credentialStatus" not in credential
            and isinstance(proof, dict) and proof.get("type") == "DataIntegrityProof")


# Top-level terms of the VC 2.0 base context; all are @protected there.
_BASE_TERMS = frozenset((
    "BitstringStatusList BitstringStatusListCredential BitstringStatusListEntry DataIntegrityProof "
    "EnvelopedVerifiableCredential EnvelopedVerifiablePresentation JsonSchema JsonSchemaCredential "
    "VerifiableCredential VerifiablePresentation _sd _sd_alg aud cnf description digestMultibase "
    "digestSRI exp iat id iss jku kid mediaType name nbf sub type x5u"
).split())
_DATETIME_STAMP = re.compile(r"-?\d{4,}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")
_SRI = re.compile(r"sha(256|384|512)-[A-Za-z0-9+/]+={0,2}")
_MULTIBASE = re.compile(r"u[A-Za-z0-9_-]+|z[1-9A-HJ-NP-Za-km-z]+")
_MISSING = object()
_TYPED_ENTRIES = ("credentialStatus", "credentialSchema", "refreshService", "termsOfUse", "evidence")


_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")


def _is_url(value) -> bool:
    """scheme ":" non-empty rest, no whitespace; linear time on any input."""
    if not isinstance(value, str) or len(value) > 8192 or any(c.isspace() for c in value):
        return False
    scheme, sep, rest = value.partition(":")
    return bool(sep and rest and _SCHEME.fullmatch(scheme))


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def _language_value_ok(value) -> bool:
    """A string, a language value object (11.1), or a non-empty list of these."""
    def one(v):
        return isinstance(v, str) or (
            isinstance(v, dict) and isinstance(v.get("@value"), str)
            and v.keys() <= {"@value", "@language", "@direction"})
    if isinstance(value, list):
        return bool(value) and all(one(v) for v in value)
    return one(value)


def _vc2_data_model_errors(credential: dict, own_status_urls=()) -> List[str]:
    """VC Data Model 2.0 checks that need no network and no JSON-LD processor.

    ``own_status_urls`` are this instance's status list URLs: whatever
    ATTESTIX_STATUS_LIST_URL was (0.6.0 took any value), its list and entries
    need only a string id there.

    ponytail: context terms are checked syntactically (protected-term
    redefinition, unmapped types under a null @vocab); a JSON-LD expansion and
    a fetch of relatedResource digests are 0.7.0.
    """
    errors = []
    context = _as_list(credential.get("@context"))
    if not context or context[0] != VC2_CONTEXT[0]:
        errors.append(f"@context must start with {VC2_CONTEXT[0]}")
    defined, protected, vocab_null, remote = {}, set(_BASE_TERMS), False, False
    for item in context[1:]:
        if isinstance(item, str):
            remote = True
            if not _is_url(item):
                errors.append(f"@context entry {item!r} is not a URL")
            continue
        if not isinstance(item, dict):
            errors.append("@context entries must be URLs or objects")
            continue
        vocab_null = vocab_null or ("@vocab" in item and item["@vocab"] is None)
        for term, definition in item.items():
            if term.startswith("@"):
                continue
            iri = definition.get("@id") if isinstance(definition, dict) else definition
            if isinstance(iri, str) and re.search(r"\s", iri):
                errors.append(f"@context maps {term!r} to an invalid IRI")
            if term in protected and defined.get(term, _MISSING) != definition:
                errors.append(f"@context redefines the protected term {term!r}")
            if item.get("@protected") is True:
                protected.add(term)
            defined[term] = definition

    types = _as_list(credential.get("type"))
    if "VerifiableCredential" not in types:
        errors.append("type must include VerifiableCredential")
    elif vocab_null and not remote:
        unmapped = [t for t in types if isinstance(t, str) and ":" not in t
                    and t not in _BASE_TERMS and t not in defined]
        if unmapped:
            errors.append(f"type terms {unmapped} are not defined by @context")

    if "id" in credential and not _is_url(credential["id"]) and credential["id"] not in own_status_urls:
        errors.append("id must be a single URL")
    issuer = credential.get("issuer")
    if not _is_url(issuer.get("id") if isinstance(issuer, dict) else issuer):
        errors.append("issuer must be a URL or an object whose id is a URL")
    for owner, where in ((credential, ""), (issuer if isinstance(issuer, dict) else {}, "issuer.")):
        for key in ("name", "description"):
            if key in owner and not _language_value_ok(owner[key]):
                errors.append(f"{where}{key} must be a string or a language value object")

    subjects = _as_list(credential.get("credentialSubject"))
    if not subjects or not all(isinstance(s, dict) and s for s in subjects):
        errors.append("credentialSubject must be one or more non-empty objects")
    # ponytail: subject ids need only be single strings, as Attestix issues to bare agent ids.
    elif any("id" in s and not isinstance(s["id"], str) for s in subjects):
        errors.append("credentialSubject.id must be a single identifier")

    for key in ("validFrom", "validUntil"):
        if key in credential and not (isinstance(credential[key], str)
                                      and _DATETIME_STAMP.fullmatch(credential[key])):
            errors.append(f"{key} must be an XML Schema dateTimeStamp")

    for key in _TYPED_ENTRIES:
        if key not in credential:
            continue
        for entry in _as_list(credential[key]):
            entry_types = _as_list(entry.get("type")) if isinstance(entry, dict) else []
            if not entry_types or not all(isinstance(t, str) and t for t in entry_types):
                errors.append(f"every {key} entry must be an object with a type")
            elif ("id" in entry or key == "credentialSchema") and not _is_url(entry.get("id")) and not (
                    key == "credentialStatus" and isinstance(entry.get("id"), str)
                    and entry.get("statusListCredential") in own_status_urls):
                errors.append(f"{key}.id must be a single URL")

    if "relatedResource" in credential:
        resources = _as_list(credential["relatedResource"])
        ids = [r.get("id") for r in resources if isinstance(r, dict)]
        if len(ids) != len(resources) or not all(_is_url(i) for i in ids):
            errors.append("relatedResource entries must be objects with a URL id")
        elif len(set(ids)) != len(ids):
            errors.append("relatedResource ids must be unique")
        for r in resources if len(ids) == len(resources) else []:
            sri, multibase = r.get("digestSRI"), r.get("digestMultibase")
            if sri is None and multibase is None:
                errors.append("relatedResource needs digestSRI or digestMultibase")
            if sri is not None and not (isinstance(sri, str) and _SRI.fullmatch(sri)):
                errors.append("relatedResource.digestSRI is malformed")
            if multibase is not None and not (isinstance(multibase, str) and _MULTIBASE.fullmatch(multibase)):
                errors.append("relatedResource.digestMultibase is malformed")
    return errors


def _utc(text: str) -> datetime:
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"{text} has no time zone")
    return dt


def _stamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# Standard credential types
CREDENTIAL_TYPES = {
    "EUAIActComplianceCredential",
    "ConformityAssessmentCredential",
    "TransparencyObligationCredential",
    "TrainingDataProvenanceCredential",
    "AgentIdentityCredential",
}


# Storage metadata on imported rows is not part of the signed VC.
_STORAGE_FIELDS = ("_cloud_id", "_cloud_workspace_id", "_cloud_revoked", "tenant_id")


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
        if isinstance(c.get("id"), str) and (status_revoked(c) or c.get("_cloud_revoked") is True)
    }


@lru_cache(maxsize=4096)
def _assertion_key(issuer: str, method: str, document: Optional[str]):
    """The issuer's assertion key for this method (pure: cached by its inputs)."""
    return _vc().assertion_key(issuer, method, document)


def _revoked_indexes() -> list:
    """This instance's revoked status-list indexes, read page by page (no lock)."""
    repo, out, cursor = config._repo(), [], None
    while True:
        page, cursor = repo.scan("status_list_revoked", cursor=cursor, limit=1000)
        out += page
        if cursor is None:
            return out


#: (url, proof type, validity, issuer, revoked digest) -> (signed at, list credential).
_LIST_CACHE: dict = {}
#: Re-sign a cached own status list after this long, so validUntil stays fresh.
LIST_CACHE_SECONDS = 300


def _store_status(cred_id) -> tuple:
    """(known, revoked) for one credential id, as known_revoked_ids answers it.

    Two indexed lookups of only this id (its stored rows and the kept revoked
    ids), with no storage lock: the file backend answers from its cache while
    the files are unchanged (a stat call), so a revocation by any process is
    seen by the next verify; SQL backends read the indexed rows.
    """
    if not isinstance(cred_id, str) or not cred_id:
        return False, False
    repo = config._repo()
    rows = repo.lookup("credentials", cred_id, id_field="id")
    revoked = bool(repo.lookup("credential_revoked_ids", cred_id, id_field=None)) or any(
        status_revoked(c) or c.get("_cloud_revoked") is True for c in rows
    )
    return bool(rows), revoked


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
        status_list_url: Optional[str] = None,
    ):
        # v0.4.0: sign through the pluggable Signer seam (default = in-process
        # Ed25519, byte-for-byte identical to v0.3.0). An injected Signer (e.g.
        # KMS) swaps the backend with no change to public method signatures.
        self._signer = signer or select_signer(purpose="credentials")
        self._server_did = self._signer.did
        # v0.4.0 (T033/T034): per-service audit emitter + tenant context (side
        # channel; tenant defaults to "default" for v0.3.0 parity).
        self._emitter = resolve_emitter(emitter, signer)
        self._tenant_id = tenant_id
        # Where outsiders fetch this instance's signed revocation list.
        self.status_list_url = status_list_url or config.STATUS_LIST_URL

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
        vc_version: str = "2.0",
        proof_type: Optional[str] = None,
    ) -> dict:
        """Issue a W3C Verifiable Credential (VC 2.0, eddsa-jcs-2022 by default).

        Args:
            agent_id: Preferred parameter - the agent DID or identifier for the
                credential subject.
            subject_id: Deprecated alias for agent_id. Kept for backward
                compatibility; will be removed in a future release.
            credential_type: W3C VC credential type string.
            issuer_name: Name of the issuing authority.
            claims: Dict of credential claims to embed.
            expiry_days: Days until the credential expires (default 365).
            vc_version: "2.0" (default) or "1.1" (legacy). A 2.0 credential
                carries a BitstringStatusListEntry in this instance's list and
                is signed whole, ``credentialStatus`` included. Use "1.1" for
                verifiers that read only Ed25519Signature2020 over VC 1.1, such
                as the Attestix 0.4/0.5 SDKs.
            proof_type: For 2.0: "eddsa-jcs-2022" (default, W3C Data Integrity)
                or "Ed25519Signature2020" (JCS form, read by KYA-OS verifiers).
        """
        if vc_version not in ("1.1", "2.0"):
            return {"error": f"Unsupported vc_version {vc_version!r}"}
        if vc_version == "2.0" and (proof_type or EDDSA_JCS_2022) not in VC2_PROOF_TYPES:
            return {"error": f"Unsupported proof_type {proof_type!r}"}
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
            if vc_version == "2.0":
                credential = self._issue_vc2(
                    cred_id, vc_type, issuer_name, subject_id, claims,
                    now, expires, proof_type or EDDSA_JCS_2022,
                )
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
            signature = self._eddsa_signer().sign(proof_payload)

            credential["proof"] = {
                "type": "Ed25519Signature2020",
                "created": now.isoformat(),
                "verificationMethod": f"{self._server_did}{did_key_fragment(self._server_did)}",
                "proofPurpose": "assertionMethod",
                "proofValue": signature,
            }

            # Append-only write (issue #108): avoid the O(N) load+copy+rewrite of
            # the whole credential store on every issuance. The on-disk shape is
            # unchanged. Revocation replaces the one record (put_by).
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

            if uses_status_list(cred):
                result = self.verify_credential_external(self._stored_row(credential_id))
                return {**result, "credential_id": credential_id,
                        "checks": {"exists": True, **result.get("checks", {})}}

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
            rows = config._repo().lookup("credentials", credential_id, id_field="id")
            if rows and uses_status_list(rows[0]):
                return self._revoke_listed(rows[0], reason)

            def revoke(cred):
                cred["credentialStatus"] = {
                    "id": f"{credential_id}#status",
                    "type": "RevocationList2021Status",
                    "revoked": True,
                    "revocation_reason": reason,
                    "revoked_at": datetime.now(timezone.utc).isoformat(),
                }
                return cred

            # Compare-and-swap of the one record: a concurrent write cannot undo it.
            if rows and config.update_record("credentials", credential_id, revoke, id_field="id"):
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
                    exp_str = cred.get("expirationDate") or cred.get("validUntil")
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
            signature = self._eddsa_signer().sign(proof_payload)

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

    def _eddsa_signer(self) -> Signer:
        """The signer, refused loudly unless it is Ed25519. VC 1.1 and
        presentations are labelled Ed25519Signature2020, so an ES256 signature
        there would be mislabelled; VC 2.0 uses ecdsa-jcs-2019 for ES256."""
        if self._signer.alg != "EdDSA":
            raise ValueError(
                f"credentials need an EdDSA key here: the configured credentials key is {self._signer.alg}. "
                "VC 1.1 and presentations are Ed25519Signature2020 only; issue VC 2.0 (ecdsa-jcs-2019 for "
                "ES256) or configure an Ed25519 key for [keys.credentials].")
        return self._signer

    def _vc2_suite(self, proof_type: str) -> str:
        """The VC 2.0 suite for this signer: eddsa-jcs-2022 (the default) becomes
        ecdsa-jcs-2019 with an ES256 key; a suite that does not fit the key is refused."""
        alg = self._signer.alg
        if alg == "ES256" and proof_type in (EDDSA_JCS_2022, ECDSA_JCS_2019):
            return ECDSA_JCS_2019
        if alg == "EdDSA" and proof_type != ECDSA_JCS_2019:
            return proof_type
        raise ValueError(f"proof type {proof_type!r} does not fit the credentials key ({alg})")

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
            # type and holder may each be a single value or a list/object (VC 2.0 4.13).
            if "VerifiablePresentation" not in _as_list(presentation.get("type")):
                return {"valid": False, "reason": "Not a VerifiablePresentation"}
            context = _as_list(presentation.get("@context"))
            if (context[0] not in (VC_CONTEXT[0], VC2_CONTEXT[0])
                    or not all(_is_url(c) or isinstance(c, dict) for c in context[1:])):
                return {"valid": False, "reason": "@context must start with a VC base context"}

            checks["structure_valid"] = True
            holder = presentation.get("holder", "")
            holder_id = holder.get("id", "") if isinstance(holder, dict) else holder

            # Verify VP proof/signature
            proof = presentation.get("proof", {})
            proof_value = proof.get("proofValue")
            if proof_value:
                proof_payload = {k: v for k, v in presentation.items() if k != "proof"}
                try:
                    # Presentations are signed by the server on behalf of the
                    # holder; the server DID is the trust anchor, not the
                    # attacker-controlled verificationMethod.
                    # Current key only: proof.created is not signed, so it cannot
                    # select an older key from the history (presentations are short-lived).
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
            credentials = _as_list(presentation.get("verifiableCredential", []))
            checks["credential_count"] = len(credentials)
            # Nothing to check is not a pass.
            checks["credentials_valid"] = bool(credentials)

            for cred in credentials:
                if not isinstance(cred, dict):
                    checks["credentials_valid"] = False
                    continue
                # Reuse the complete verifier so bundling cannot bypass expiry
                # or local revocation checks while retaining issuer key binding.
                if not self.verify_credential_external(cred).get("valid", False):
                    checks["credentials_valid"] = False

                # Check credential subject matches holder
                subjects = _as_list(cred.get("credentialSubject"))
                if holder_id not in [s.get("id") for s in subjects if isinstance(s, dict)]:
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

    def verify_credential_external(
        self,
        credential: dict,
        *,
        status_lists: Optional[Dict[str, dict]] = None,
        did_documents: Optional[Dict[str, dict]] = None,
        list_issuers: Optional[Dict[str, List[str]]] = None,
        trusted_root_issuer: Optional[str] = None,
        trusted_root_status_list: Optional[str] = None,
    ) -> dict:
        """Verify a credential provided as raw JSON (for external verifiers).

        Does not require the credential to be in local storage. A credential
        whose status is a list entry is checked against ``status_lists`` (URL to
        the list credential the caller fetched), or this instance's own list.
        ``did_documents`` (DID to document) supplies keys for non-did:key
        issuers; ``list_issuers`` (DID to URLs or https origins) names other
        DIDs trusted to keep lists. ``trusted_root_issuer`` and
        ``trusted_root_status_list`` are a delegation root the caller already
        verified and the list its credential names (KYA-OS SPEC 6.6). Nothing is
        fetched over the network.
        """
        try:
            if isinstance(credential, dict) and (uses_status_list(credential)
                                                 or _vc2_data_integrity(credential)):
                pin = {k: v for k, v in (("trustedRootIssuer", trusted_root_issuer),
                                         ("trustedRootStatusList", trusted_root_status_list)) if v}
                return self._verify_listed(
                    credential, status_lists or {}, did_documents or {}, list_issuers or {}, pin,
                )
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
            known, stored_revoked = _store_status(cred_id)
            revoked = status_revoked(credential) or stored_revoked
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

    # --- VC 2.0 and Bitstring Status List ---

    def _attach_proof(self, document: dict, proof_type: str, created: datetime) -> dict:
        """Sign the whole document (``credentialStatus`` included) and add the proof."""
        if not _exact_integers(document):
            raise ValueError("VC 2.0 refuses integers outside +/-(2^53-1) (I-JSON)")
        errors = _vc2_data_model_errors(document, self.status_list_urls())
        if errors:
            raise ValueError("not a VC 2.0 data model credential: " + "; ".join(errors))
        vc = _vc()
        proof_type = self._vc2_suite(proof_type)
        if proof_type in DATA_INTEGRITY_SUITES:
            proof = {"type": "DataIntegrityProof", "cryptosuite": proof_type}
        else:
            proof = {"type": ED25519_SIGNATURE_2020}
        proof.update({
            "created": _stamp(created),
            "verificationMethod": f"{self._server_did}{did_key_fragment(self._server_did)}",
            "proofPurpose": "assertionMethod",
        })
        if proof_type in DATA_INTEGRITY_SUITES:
            proof["@context"] = document["@context"]
        data = vc.signing_input(_json(document), _json(proof))
        proof["proofValue"] = vc.encode_proof_value(proof_type, self._signer.sign_bytes(data))
        return {**document, "proof": proof}

    @staticmethod
    def _context(proof_type: str) -> list:
        return VC2_CONTEXT + ([ED25519_2020_CONTEXT] if proof_type == ED25519_SIGNATURE_2020 else [])

    def _allocate_status_index(self) -> int:
        """A random unused list index (W3C herd privacy), recorded before issuance."""
        # ponytail: the allocated set is read and written whole (ints only); keep a
        # counter with a keyed permutation instead if lists ever rotate past one.
        state = load_status_list()
        taken = set(state["allocated"])
        if len(taken) >= STATUS_LIST_BITS:
            raise RuntimeError("The status list is full")
        from attestix.storage.repository import ConflictError

        from attestix.storage.repository import CAS_RETRIES

        for _ in range(CAS_RETRIES):
            index = secrets.randbelow(STATUS_LIST_BITS)
            while index in taken:
                index = secrets.randbelow(STATUS_LIST_BITS)
            # add_unique: two issuers drawing the same index at once cannot both
            # get it (one credential's revocation would revoke the other).
            ops = [["add_unique", "allocated", {"": index}, index]]
            # Every list URL this instance has written into a credential, so changing
            # ATTESTIX_STATUS_LIST_URL never strands the credentials issued before.
            ops.append(["add_unique", "urls", {"": self.status_list_url}, self.status_list_url, True])
            try:
                config.apply_ops("status_list", ops)
                return index
            except ConflictError:
                taken.add(index)
        raise RuntimeError("could not allocate a status list index")

    def status_list_urls(self) -> List[str]:
        """The current list URL and every earlier one named by a credential here."""
        urls = load_status_list().get("urls", [])
        return urls + [self.status_list_url] if self.status_list_url not in urls else list(urls)

    def _issue_vc2(self, cred_id, vc_type, issuer_name, subject_id, claims,
                   now, expires, proof_type) -> dict:
        if self.status_list_url == config.STATUS_LIST_URL_DEFAULT:
            # ponytail: a warning in 0.6.x; 0.7.0 refuses VC 2.0 issuance here.
            logger.warning("ATTESTIX_STATUS_LIST_URL is not set: this VC 2.0 credential names the localhost "
                           "status list, which outside verifiers cannot reach")
        index = self._allocate_status_index()
        credential = {
            "@context": self._context(proof_type),
            "id": cred_id,
            "type": ["VerifiableCredential", vc_type],
            "issuer": {"id": self._server_did, "name": issuer_name},
            "validFrom": _stamp(now),
            "validUntil": _stamp(expires),
            "credentialSubject": {"id": subject_id, **claims},
            "credentialStatus": {
                "id": f"{self.status_list_url}#{index}",
                "type": "BitstringStatusListEntry",
                "statusPurpose": "revocation",
                "statusListIndex": str(index),
                "statusListCredential": self.status_list_url,
            },
        }
        return self._attach_proof(credential, proof_type, now)

    def status_list_credential(
        self, proof_type: str = EDDSA_JCS_2022, valid_for: timedelta = timedelta(days=1),
        url: Optional[str] = None,
    ) -> dict:
        """This instance's signed BitstringStatusListCredential, for anyone to fetch.

        ``validUntil`` bounds how stale a copy a verifier will accept. ``url``
        names an earlier list URL (see :meth:`status_list_urls`): one index
        space backs every URL, so the list for an old URL carries the same bits.
        """
        if proof_type not in VC2_PROOF_TYPES:
            raise ValueError(f"Unsupported proof_type {proof_type!r}")
        revoked = sorted(set(_revoked_indexes()))
        now = datetime.now(timezone.utc).replace(microsecond=0)
        url = self.status_list_url if url is None else url
        # The signed list depends only on the revoked set: reuse it until that
        # changes (any revocation, by any process, changes the key) or it ages.
        slot = (url, proof_type, valid_for, self._server_did,
                hashlib.sha256(json.dumps(revoked).encode()).hexdigest())
        hit = _LIST_CACHE.get(slot)
        if hit is not None and (now - hit[0]).total_seconds() < min(LIST_CACHE_SECONDS, valid_for.total_seconds() / 2):
            return deepcopy(hit[1])
        document = {
            "@context": self._context(proof_type),
            "id": url,
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": self._server_did,
            "validFrom": _stamp(now),
            "validUntil": _stamp(now + valid_for),
            "credentialSubject": {
                "id": f"{url}#list",
                "type": "BitstringStatusList",
                "statusPurpose": "revocation",
                "encodedList": _vc().encode_status_list(revoked, STATUS_LIST_BITS),
            },
        }
        signed = self._attach_proof(document, proof_type, now)
        if len(_LIST_CACHE) > 64:
            _LIST_CACHE.clear()
        _LIST_CACHE[slot] = (now, signed)
        return deepcopy(signed)

    def _revoke_listed(self, cred: dict, reason: str) -> dict:
        credential_id = cred["id"]
        entry = cred["credentialStatus"]
        # Our own credential (signed by this instance's key) stays revocable
        # after ATTESTIX_STATUS_LIST_URL changes: the index is in the credential.
        if (entry.get("statusListCredential") != self.status_list_url
                and self._issuer_did(cred) != self._server_did):
            return {"error": f"Credential {credential_id} is on a list this instance does not keep"}
        index = int(entry["statusListIndex"])
        # Insert-if-absent: idempotent and safe against a concurrent revocation.
        config.apply_ops("status_list", [["add_unique", "revoked", {"": index}, index, True]])
        config.apply_ops("credentials", [["add_unique", "revoked_ids", {"": credential_id}, credential_id, True]])
        safe_emit(
            self._emitter,
            action="credential.revoke",
            target_id=credential_id,
            target_collection="credentials",
            actor=self._server_did,
            tenant_id=self._tenant_id,
            after={"id": credential_id, "revoked": True},
        )
        return {"revoked": True, "credential_id": credential_id, "reason": reason}

    def _verify_listed(self, credential: dict, status_lists: dict, did_documents: dict,
                       list_issuers: dict, pin: Optional[dict] = None) -> dict:
        """Verify a credential signed whole, and its bit in a signed status list if it names one."""
        vc = _vc()
        checks = {"structure_valid": "VerifiableCredential" in credential.get("type", [])}
        cred_id = credential.get("id")
        issuer = self._issuer_did(credential)
        proof = credential.get("proof")
        try:
            document = did_documents.get(issuer)
            key = _assertion_key(
                issuer, proof.get("verificationMethod", ""),
                None if document is None else _json(document),
            )
            text = _json(credential)
            checks["signature_valid"] = vc.verify_proof(text, key)
        except (ValueError, TypeError, AttributeError):
            text = None
            checks["signature_valid"] = False
        # attestix-core 0.1.1 and older verify such integers ambiguously: refuse here too.
        checks["integers_in_range"] = (
            True if text is not None and not _may_hold_unsafe_integer(text) else _exact_integers(credential)
        )
        entry = credential.get("credentialStatus")
        if entry is None:
            checks["data_model_valid"] = not _vc2_data_model_errors(credential)

        now = datetime.now(timezone.utc)
        until = credential.get("validUntil", credential.get("expirationDate"))
        checks["not_expired"] = until is None or now < _utc(until)
        # Same 60 s tolerance as every other not-before check (0.5.2, A6).
        checks["not_before"] = not_before_ok(credential)

        # No status entry: revocation is "unknown", as when no list was supplied.
        url = entry.get("statusListCredential") if entry is not None else None
        lists = dict(status_lists)
        # Only the issuing instance may answer from its own list; a verifier that
        # merely shares the URL (e.g. the default) has no say over the bit.
        revoked = None
        reason = None
        if url not in lists and issuer == self._server_did and isinstance(url, str):
            try:
                lists[url] = self.status_list_credential(url=url)
            except (ValueError, TypeError) as e:
                # The detail goes to the server log, not to the (possibly remote) caller.
                logger.warning("own status list for %r cannot be built: %s", url, e)
                reason = f"this instance's status list for {url!r} cannot be built"
                checks["status_list_valid"] = False
        if url in lists:
            try:
                revoked = vc.check_status(_json({
                    "credential": credential, "statusLists": lists,
                    "didDocuments": did_documents, "statusListIssuers": list_issuers,
                    **(pin or {}),
                }), int(time.time()))
            except ValueError as e:
                # The detail goes to the server log; the caller gets a fixed reason.
                logger.warning("status list check for %r failed: %s", url, e)
                reason = ("the status list credential has expired" if "expired" in str(e)
                          else "the status list could not be checked")
                checks["status_list_valid"] = False
        if _store_status(cred_id)[1]:
            revoked = True
        checks["not_revoked"] = None if revoked is None else not revoked
        valid = all(v for v in checks.values() if isinstance(v, bool))
        result = {
            "valid": valid,
            "credential_id": cred_id,
            "type": credential.get("type", []),
            "issuer": issuer,
            "subject": credential.get("credentialSubject", {}).get("id"),
            "revocation_status": (
                "revoked" if revoked else "not_revoked" if revoked is False
                else "unverifiable" if reason else "unknown"
            ),
            "checks": checks,
        }
        if reason:
            result["status_list_error"] = reason
        return result

    def _stored_row(self, credential_id: str) -> Optional[dict]:
        """The stored credential as signed, without the store's status overlay."""
        for row in load_credentials()["credentials"]:
            if row.get("id") == credential_id:
                return {k: v for k, v in row.items() if k not in _STORAGE_FIELDS}
        return None

    def _find_credential(self, credential_id: str) -> Optional[dict]:
        """Look up a credential by ID."""
        data = load_credentials()
        for cred in data["credentials"]:
            if cred.get("id") == credential_id:
                return _stored_view(cred, known_revoked_ids(data))
        return None
