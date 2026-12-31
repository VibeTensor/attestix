"""UCAN-style delegation service for Attestix.

Creates, verifies, and manages JWT-based delegation tokens
following the UCAN (User Controlled Authorization Networks) pattern
with capability attenuation.
"""

from attestix.config import storage_transactional

import base64
import logging
import math
import os
import re
import secrets
import time
from datetime import datetime, timezone
from typing import List, Optional

import attestix_core
import jwt

from attestix.audit import AuditEventEmitter, resolve_emitter, safe_emit
from attestix.auth.crypto import (
    canonical_alg,
    key_alg,
    public_key_to_bytes,
    strict_json_loads,
)
from attestix.signing import Signer, select_signer
from attestix.signing import history as key_history
from attestix import config
from attestix.config import (
    CLOCK_TOLERANCE_SECONDS, apply_ops, load_delegations, load_identities, update_record,
)
from attestix.errors import ErrorCategory, log_and_format_error
from attestix.storage.repository import DEFAULT_TENANT

logger = logging.getLogger("attestix.delegation")


# The nesting that every Attestix SDK reads in a token.
_MAX_DEPTH = 127


def _strings(value) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _malformed(token: str) -> Optional[str]:
    """Why a decoded token must be refused, or None.

    The JWT library keeps the last of two repeated keys and converts some
    wrong types, so another reader could see different claims in one token.
    """
    try:
        header, claims = (
            strict_json_loads(jwt.utils.base64url_decode(part)) for part in token.split(".")[:2]
        )
    except ValueError:
        return "repeated key"
    return _claims_problem(header, claims)


def _claims_problem(header, claims) -> Optional[str]:
    level = [header, claims]
    for _ in range(_MAX_DEPTH):
        level = [
            item for value in level if isinstance(value, (dict, list))
            for item in (value.values() if isinstance(value, dict) else value)
        ]
        if not level:
            break
    if any(isinstance(value, (dict, list)) for value in level):
        return "nested too deeply"
    for name in ("iss", "aud", "sub", "delegator", "jti"):
        if name in claims and not isinstance(claims[name], str):
            return f"{name} is not a string"
    for name in ("exp", "nbf", "iat"):
        value = claims.get(name, 0)
        if type(value) not in (int, float) or not math.isfinite(value):
            return f"{name} is not a number"
    if not _strings(claims.get("att", [])):
        return "att is not a list of strings"
    if not _strings(claims.get("prf", [])) or "" in claims.get("prf", []):
        return "prf is not a list of tokens"
    return None


_BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")
# Bits of the last character that encode no data, by length mod 4.
_UNUSED_BITS = {0: 0, 2: 0b1111, 3: 0b11}
# The header fields create_delegation writes.
_HEADER_FIELDS = {"alg", "typ", "ucv"}


def _segment(text: str) -> bytes:
    """An unpadded base64url segment in its one canonical encoding, else ValueError.

    Canonical (what PyJWT checks by re-encoding) means the unused low bits of
    the last character are zero.
    """
    unused = _UNUSED_BITS.get(len(text) % 4)
    if unused is None or not _BASE64URL.fullmatch(text) or (
        text and _BASE64URL_ALPHABET.index(text[-1]) & unused
    ):
        raise ValueError("not canonical base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _decode_once(token, public_key, claims=None) -> Optional[dict]:
    """Claims of a token that jwt.decode and _malformed would both accept, else None.

    Each segment is decoded and parsed once and the signature checked once.
    PyJWT checks base64 one character at a time in Python, and every token
    holds its whole parent chain, so that cost grew with depth. This accepts
    a subset of what they accept (no padding, only our header fields), so
    None means only: take the original path, which gives the reason.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header = strict_json_loads(_segment(parts[0]))
        if claims is None:
            claims = strict_json_loads(_segment(parts[1]))
        if not (
            isinstance(header, dict) and isinstance(claims, dict)
            and canonical_alg(header.get("alg")) == key_alg(public_key) and header.keys() <= _HEADER_FIELDS
        ) or _claims_problem(header, claims):
            return None
        # jwt.decode refuses exp <= now (no leeway).
        if "exp" in claims and int(claims["exp"]) <= time.time():
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        alg, raw = key_alg(public_key), public_key_to_bytes(public_key)
        if not (attestix_core.ed25519_verify(raw, signing_input, _segment(parts[2])) if alg == "EdDSA"
                else attestix_core.verify_signature(alg, raw, signing_input, _segment(parts[2]))):
            return None
        return claims
    except Exception:
        return None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jws(payload: dict, signer) -> str:
    """Compact JWS over ``payload``, laid out as jwt.encode does (sorted header)."""
    import json

    header = {"alg": signer.alg, "typ": "JWT", "ucv": "0.9.0"}  # ucv: UCAN version
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        + "." + _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    )
    return signing_input + "." + _b64url(signer.sign_bytes(signing_input.encode("ascii")))


def _issuer_key(token: str, current_did: str, current_key=None, memo: Optional[dict] = None):
    """(public key, parsed claims): the key of the token's ``iss`` if it was this
    server's delegation key at ``iat`` (key history), else None. Read before the
    signature check; the signature then covers both claims."""
    try:
        claims = strict_json_loads(_segment(token.split(".")[1]))
    except Exception:
        return None, None
    if not isinstance(claims, dict):
        return None, None
    try:
        # iat is whole seconds; a rotation inside that second leaves both keys possible.
        if memo is None:
            memo = {}
        if ("history",) not in memo:  # one history read per verify, not per hop
            memo[("history",)] = key_history.snapshot()
        return key_history.trusted_key(claims.get("iss"), claims.get("iat"), "delegation", current_did,
                                       slack_seconds=1, current_key=current_key,
                                       entries=memo[("history",)]), claims
    except key_history.KeyHistoryError:
        raise
    except Exception:
        return None, None


def _jti_status(jti) -> tuple:
    """(known, revoked) for one jti: indexed lookups of only this jti (its rows
    and the kept revoked ids), without a storage lock; see _store_status in
    credential_service for the freshness rule."""
    if not isinstance(jti, str):
        return False, False
    repo = config._repo()
    rows = repo.peek_lookup("delegations", jti, id_field="jti")
    revoked = any(d.get("revoked") for d in rows) or bool(
        repo.peek_lookup("delegation_revoked_ids", jti, id_field=None))
    return bool(rows), revoked


def _issuer_problem(agent_id: str, capabilities: List[str], root: bool) -> Optional[str]:
    """Why this agent may not sign the delegation, or None.

    A root delegation is authority of the issuer's own: the issuer must be a
    known, unrevoked, unexpired agent holding every delegated capability. A
    child draws its authority from the verified parent, so an issuer unknown
    here is allowed, but a revoked or expired local identity is not.
    """
    rows = [a for a in load_identities()["agents"] if a.get("agent_id") == agent_id]
    if not rows:
        # ponytail: opt-in for deployments that keep their agents outside the
        # identity store; drop it once they register their agents.
        if not root or os.environ.get("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS") == "1":
            return None
        return (
            f"Issuer {agent_id} is not a known agent. Create its identity first, "
            "or set ATTESTIX_ALLOW_UNKNOWN_DELEGATORS=1 to sign for unregistered agents"
        )
    # An import can add a second row for the same agent, so ask them all.
    if any(row.get("revoked") for row in rows):
        return f"Issuer {agent_id} is revoked"
    expires_at = rows[0].get("expires_at")
    if expires_at and datetime.fromisoformat(expires_at) <= datetime.now(timezone.utc):
        return f"Issuer {agent_id} has expired"
    if root:
        missing = sorted(set(capabilities) - set(rows[0].get("capabilities") or []))
        if missing:
            return (
                "Capability escalation denied: requested capabilities "
                f"{missing} are not held by issuer {agent_id}"
            )
    return None


#: Overrides the default of ``on_unknown_revocation`` for callers that pass none.
UNKNOWN_REVOCATION_ENV = "ATTESTIX_ON_UNKNOWN_REVOCATION"


def unknown_revocation_mode(value: Optional[str] = None) -> str:
    """``value``, else ``ATTESTIX_ON_UNKNOWN_REVOCATION``, else ``"refuse"`` (fail
    closed). Anything but ``"accept"`` or ``"refuse"`` is an error."""
    mode = value if value is not None else (os.environ.get(UNKNOWN_REVOCATION_ENV) or "refuse")
    if mode not in ("accept", "refuse"):
        raise ValueError(f"on_unknown_revocation must be 'accept' or 'refuse' (got {mode!r}; "
                         f"set by argument or {UNKNOWN_REVOCATION_ENV})")
    return mode


class DelegationService:
    """Manages UCAN-style delegation tokens between agents."""

    def __init__(
        self,
        emitter: Optional[AuditEventEmitter] = None,
        tenant_id: str = DEFAULT_TENANT,
        signer: Optional[Signer] = None,
    ):
        # Signs through the KeyProvider seam; no private key is held here.
        self._signer = signer or select_signer(purpose="delegation")
        self._server_did = self._signer.did
        # v0.4.0 (T033/T034): per-service audit emitter + tenant context (side
        # channel; tenant defaults to "default" for v0.3.0 parity).
        self._emitter = resolve_emitter(emitter)
        self._tenant_id = tenant_id

    @storage_transactional
    def create_delegation(
        self,
        issuer_agent_id: str,
        audience_agent_id: str,
        capabilities: List[str],
        expiry_hours: int = 24,
        parent_token: Optional[str] = None,
    ) -> dict:
        """Create a UCAN-style delegation JWT.

        Args:
            issuer_agent_id: The agent granting capabilities.
            audience_agent_id: The agent receiving capabilities.
            capabilities: List of capability strings being delegated.
            expiry_hours: How long the delegation is valid.
            parent_token: Optional parent delegation token for chaining.

        Security:
            When parent_token is provided, the parent is fully verified
            (signature, expiry, revocation, and recursively its own prf
            chain) BEFORE a new delegation is issued. The requested
            capabilities must also be a subset of the parent's att
            (UCAN capability attenuation). This prevents chain forgery
            and capability escalation attacks.
        """
        try:
            if not isinstance(capabilities, (list, tuple)) or not _strings(list(capabilities)):
                return {"error": "capabilities must be a list of strings"}

            # Verify parent delegation and enforce capability attenuation
            # before issuing a new token. This is critical: without this
            # check, any caller could supply an arbitrary string as a
            # parent and claim delegated authority they never received.
            if parent_token is not None:
                parent_result = self.verify_delegation(parent_token)
                if not parent_result.get("valid"):
                    return {
                        "error": (
                            "Invalid parent delegation: "
                            f"{parent_result.get('reason', 'unknown reason')}"
                        )
                    }

                # Explicitly reject expired parents even if the JWT
                # library did not raise (belt and suspenders).
                if parent_result.get("expired"):
                    return {"error": "Invalid parent delegation: parent token has expired"}

                # Chain continuity: only the agent that received the parent
                # may delegate it further.
                if parent_result.get("audience") != issuer_agent_id:
                    return {
                        "error": (
                            "Invalid parent delegation: issuer "
                            f"{issuer_agent_id} is not the parent's audience"
                        )
                    }

                # Capability attenuation: a child delegation may only
                # grant a subset of the parent's capabilities. Issuing
                # capabilities not held by the parent is a privilege
                # escalation and must be rejected.
                parent_caps = set(parent_result.get("capabilities") or [])
                requested_caps = set(capabilities or [])
                if not requested_caps.issubset(parent_caps):
                    escalated = sorted(requested_caps - parent_caps)
                    return {
                        "error": (
                            "Capability escalation denied: requested capabilities "
                            f"{escalated} are not held by parent delegation"
                        )
                    }

            problem = _issuer_problem(issuer_agent_id, list(capabilities), parent_token is None)
            if problem:
                return {"error": problem}

            now = int(time.time())
            exp = int(now + expiry_hours * 3600)
            if parent_token is not None:
                # A child may not outlive its parent (UCAN 0.9 time bounds).
                parent_exp = datetime.fromisoformat(parent_result["expires_at"]).timestamp()
                exp = min(exp, int(parent_exp))
            jti = secrets.token_urlsafe(16)

            payload = {
                "iss": self._server_did,
                "aud": audience_agent_id,
                "sub": audience_agent_id,
                "iat": now,
                "exp": exp,
                "nbf": now,
                "jti": jti,
                "att": capabilities,
                "delegator": issuer_agent_id,
                "prf": [parent_token] if parent_token else [],
                "attestix_version": "0.1.0",
                "typ": "ucan/delegation",
            }

            # JWS signed by the signer (EdDSA or ES256), in PyJWT's byte layout.
            token = _jws(payload, self._signer)

            # Record delegation (token omitted from persistent storage for security)
            delegation_record = {
                "jti": jti,
                "issuer": issuer_agent_id,
                "audience": audience_agent_id,
                "capabilities": capabilities,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
                "revoked": False,
            }

            apply_ops("delegations", [["append", "delegations", delegation_record]])

            safe_emit(
                self._emitter,
                action="delegation.create",
                target_id=jti,
                target_collection="delegations",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"jti": jti, "issuer": issuer_agent_id,
                       "audience": audience_agent_id},
            )

            return {
                "token": token,
                "delegation": delegation_record,
            }
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "create_delegation", e, ErrorCategory.DELEGATION,
                    issuer=issuer_agent_id, audience=audience_agent_id,
                )
            }

    def verify_delegation(
        self,
        token: str,
        _seen: Optional[set] = None,
        expected_audience: Optional[str] = None,
        _store: Optional[dict] = None,
        expected_root: Optional[str] = None,
        on_unknown_revocation: Optional[str] = None,
    ) -> dict:
        """Verify a UCAN delegation token.

        Checks: signature validity, expiry, revocation, structure, and
        recursively the validity of every parent token referenced in the
        `prf` (proof) chain. If any ancestor is invalid (bad signature,
        expired, revoked, or itself has a bad parent), the whole chain
        is rejected.

        Args:
            token: The JWT delegation token to verify.
            expected_audience: The authenticated agent presenting the token.
                Pass it whenever a presenter is known: a token, and every
                parent token embedded in it, is otherwise usable by anyone
                who has a copy. The result reports ``audience_checked``.
            _seen: Internal set of jti values already seen during
                recursion. Used to detect cycles and prevent infinite
                recursion on malicious/looped proof chains.
            _store: Internal. The jtis known to the store, read once per
                call (not per hop) and only once a signature has verified.
            expected_root: The principal the receiver expects at the root of
                the chain. The root principal is taken from the signed chain,
                never from what an agent wrote; a different root is refused.
                The result always reports ``root_principal`` and ``lineage``.
            on_unknown_revocation: ``"refuse"`` (default since 0.7.0, fail
                closed) or ``"accept"``. A token this store has no record of
                has revocation status ``unknown``; with ``"refuse"`` such a
                chain is invalid with reason code
                ``revocation_status_indeterminate``. ``"accept"`` is the opt-out
                for offline or legacy deployments whose tokens were issued from
                another store; ``ATTESTIX_ON_UNKNOWN_REVOCATION`` sets it for
                callers that pass nothing (the MCP tool and REST route).
        """
        try:
            on_unknown_revocation = unknown_revocation_mode(on_unknown_revocation)
        except ValueError as exc:
            logger.warning("verify_delegation: %s", exc)
            return {"valid": False, "reason": "on_unknown_revocation must be 'accept' or 'refuse'"}
        # Track jtis seen in this verification run to prevent cycles.
        if _seen is None:
            _seen = set()
        if _store is None:
            # One point in time for the whole chain: each store document is
            # checked fresh once per verify, as the single read before did.
            with config._repo().consistent_reads():
                return self.verify_delegation(token, _seen, expected_audience, {}, expected_root,
                                              on_unknown_revocation)

        try:
            # The key this server used for delegation when the token was issued.
            public_key, peeked = _issuer_key(token, self._server_did, self._signer.public_key(), _store)
            if public_key is None:
                # No fallback: iss must name a delegation key of this server that
                # was valid at iat (a hybrid key needs both of its signatures).
                if peeked is None:
                    return {"valid": False, "reason": "Invalid token"}
                return {"valid": False, "reason": "Token was not signed by this server's delegation key"}

            claims = _decode_once(token, public_key, peeked)
            if claims is None:
                claims = jwt.decode(
                    token,
                    public_key,
                    algorithms=[key_alg(public_key)],
                    # nbf and iat are checked below with the shared tolerance.
                    options={"verify_aud": False, "verify_nbf": False, "verify_iat": False},
                )

                problem = _malformed(token)
                if problem:
                    return {"valid": False, "reason": f"Malformed token: {problem}"}
                parts = token.split(".")
                if key_alg(public_key) != "EdDSA" and not attestix_core.verify_signature(
                        key_alg(public_key), public_key_to_bytes(public_key),
                        f"{parts[0]}.{parts[1]}".encode("ascii"), _segment(parts[2])):
                    return {"valid": False, "reason": "Invalid token"}  # e.g. a high-S ES256 twin

            latest = time.time() + CLOCK_TOLERANCE_SECONDS
            if any(claims.get(name, 0) > latest for name in ("nbf", "iat")):
                return {"valid": False, "reason": "Token is not yet valid"}

            if expected_audience is not None and claims.get("aud") != expected_audience:
                return {"valid": False, "reason": "Token was issued to a different audience"}

            # Check revocation by jti
            jti = claims.get("jti")
            record = None
            if jti:
                if jti not in _store:
                    _store[jti] = _jti_status(jti)
                record, revoked = _store[jti]
                if revoked:
                    return {"valid": False, "reason": "Token has been revoked"}

            # Detect cycles in the proof chain. A well-formed chain is
            # acyclic, so seeing the same jti twice indicates tampering
            # or a malicious loop. Bail out rather than recurse forever.
            if jti and jti in _seen:
                return {
                    "valid": False,
                    "reason": "Cycle detected in delegation proof chain",
                }
            if jti:
                _seen.add(jti)

            # Recursively verify every parent token in the prf chain.
            # Without this, an attacker could forge a parent_token value
            # at creation time (if validation is bypassed) or present
            # this token to downstream consumers who rely on the chain
            # for authority. Any invalid ancestor invalidates the whole
            # chain.
            root_principal = claims.get("delegator")
            lineage = []
            chain_status = "not_revoked" if record else "unknown"
            for parent_token in claims.get("prf", []):
                # The decision on unknown status is made once, for the whole chain, below.
                parent_result = self.verify_delegation(parent_token, _seen=_seen, _store=_store,
                                                       on_unknown_revocation="accept")
                if not parent_result.get("valid"):
                    return {
                        "valid": False,
                        "reason": (
                            "Invalid parent in proof chain: "
                            f"{parent_result.get('reason', 'unknown reason')}"
                        ),
                    }
                # Also reject if a parent is expired. jwt.decode raises
                # ExpiredSignatureError by default, but we guard against
                # any future change that might relax that.
                if parent_result.get("expired"):
                    return {
                        "valid": False,
                        "reason": "Parent delegation in proof chain has expired",
                    }
                delegator = claims.get("delegator")
                if not delegator or delegator != parent_result.get("audience"):
                    return {
                        "valid": False,
                        "reason": "Broken proof chain: delegator is not the parent's audience",
                    }
                if not set(claims.get("att") or []) <= set(parent_result.get("capabilities") or []):
                    return {
                        "valid": False,
                        "reason": "Broken proof chain: capabilities exceed the parent's",
                    }
                root_principal = parent_result.get("root_principal")
                lineage = list(parent_result.get("lineage") or [])
                if parent_result.get("chain_revocation_status") == "unknown":
                    chain_status = "unknown"

            if jti:
                lineage.append(jti)
            if on_unknown_revocation == "refuse" and chain_status == "unknown":
                return {
                    "valid": False,
                    "reason": "Revocation status indeterminate: a token in the chain is unknown to this store",
                    "reason_code": "revocation_status_indeterminate",
                }
            if expected_root is not None and root_principal != expected_root:
                return {
                    "valid": False,
                    "reason": "Root principal of the chain is not the expected principal",
                    "reason_code": "root_principal_mismatch",
                    "root_principal": root_principal,
                }

            return {
                "valid": True,
                "jti": jti,
                "delegator": claims.get("delegator"),
                "audience": claims.get("aud"),
                "audience_checked": expected_audience is not None,
                "revocation_status": "not_revoked" if record else "unknown",
                "chain_revocation_status": chain_status,
                "root_principal": root_principal,
                "lineage": lineage,
                "capabilities": claims.get("att", []),
                "proof_chain": claims.get("prf", []),
                "issued_at": datetime.fromtimestamp(
                    claims["iat"], tz=timezone.utc
                ).isoformat(),
                "expires_at": datetime.fromtimestamp(
                    claims["exp"], tz=timezone.utc
                ).isoformat(),
                "expired": claims["exp"] < int(time.time()),
                "type": claims.get("typ"),
            }
        except jwt.ExpiredSignatureError:
            return {"valid": False, "reason": "Token has expired"}
        except jwt.InvalidTokenError as e:
            # Log the underlying PyJWT error server-side (may include
            # "Signature verification failed", "Not enough segments", etc.)
            # but return a generic message so internal token internals don't
            # leak to API callers.
            log_and_format_error(
                "verify_delegation", e, ErrorCategory.DELEGATION,
                user_message="Invalid delegation token",
            )
            return {"valid": False, "reason": "Invalid token"}
        except Exception as e:
            return {
                "valid": False,
                "reason": log_and_format_error(
                    "verify_delegation", e, ErrorCategory.DELEGATION,
                ),
            }

    @storage_transactional
    def revoke_delegation(self, jti: str, reason: str = "") -> dict:
        """Revoke a delegation by its JTI (JWT ID).

        Args:
            jti: The unique identifier of the delegation token.
            reason: Why this delegation is being revoked.
        """
        try:
            def revoke(d):
                if d.get("revoked"):
                    return None
                d["revoked"] = True
                d["revocation_reason"] = reason
                d["revoked_at"] = datetime.now(timezone.utc).isoformat()
                return d

            # Compare-and-swap of the one record (no lost revocation under concurrency).
            changed = update_record("delegations", jti, revoke, id_field="jti")
            if changed is not None and changed[1] is None:
                return {"error": f"Delegation {jti} is already revoked"}
            if changed is not None:
                safe_emit(
                    self._emitter,
                    action="delegation.revoke",
                    target_id=jti,
                    target_collection="delegations",
                    actor=self._server_did,
                    tenant_id=self._tenant_id,
                    after={"jti": jti, "revoked": True},
                )
                return {
                    "revoked": True,
                    "jti": jti,
                    "reason": reason,
                }
            return {"error": f"Delegation {jti} not found"}
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "revoke_delegation", e, ErrorCategory.DELEGATION,
                    jti=jti,
                )
            }

    def list_delegations(
        self,
        agent_id: Optional[str] = None,
        role: str = "any",
        include_expired: bool = False,
    ) -> List[dict]:
        """List delegation records.

        Args:
            agent_id: Filter by this agent (as issuer or audience).
            role: 'issuer', 'audience', or 'any'.
            include_expired: Whether to include expired delegations.
        """
        data = load_delegations()
        results = []
        now = datetime.now(timezone.utc)

        for d in data["delegations"]:
            # Filter by agent_id and role
            if agent_id:
                if role == "issuer" and d.get("issuer") != agent_id:
                    continue
                elif role == "audience" and d.get("audience") != agent_id:
                    continue
                elif role == "any" and (
                    d.get("issuer") != agent_id and d.get("audience") != agent_id
                ):
                    continue

            # Filter expired
            if not include_expired:
                expires_at = d.get("expires_at")
                if expires_at:
                    exp_dt = datetime.fromisoformat(expires_at)
                    if now >= exp_dt:
                        continue

            # Filter revoked
            if d.get("revoked"):
                continue

            results.append(d)

        return results
