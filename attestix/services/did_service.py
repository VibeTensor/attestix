"""DID resolution service for Attestix.

Supports:
- did:key (local resolution, Ed25519)
- did:web (HTTP-based resolution)
- Universal Resolver fallback for all other DID methods
"""

import json
import logging
import os
from typing import Optional

from attestix.auth.crypto import (
    ED25519_MULTICODEC_PREFIX,
    did_key_fragment,
    generate_ed25519_keypair,
    private_key_to_bytes,
    public_key_to_bytes,
    public_key_to_did_key,
    did_key_to_public_key,
)
from attestix.audit import AuditEventEmitter, resolve_emitter, safe_emit
from attestix.auth.ssrf import fetch_json_pinned, validate_url_host
from attestix.config import UNIVERSAL_RESOLVER_URL
from attestix.errors import ErrorCategory, log_and_format_error
from attestix.storage.repository import DEFAULT_TENANT

import base58
import base64

logger = logging.getLogger("attestix.did")


# DID Documents are small JSON objects describing verification methods for a
# single subject. We cap at 256 KB so an attacker cannot OOM the worker by
# serving a gzip-compressed DID Document that decompresses to gigabytes.
DID_DOCUMENT_MAX_BYTES = 256 * 1024


class DIDService:
    """Resolves and creates DID documents."""

    #: Actor recorded on DID audit events (DIDService has no server DID of its own).
    AUDIT_ACTOR = "attestix:did-service"

    def __init__(
        self,
        emitter: Optional[AuditEventEmitter] = None,
        tenant_id: str = DEFAULT_TENANT,
    ):
        # v0.4.0 (T033/T034): per-service audit emitter + tenant context (side
        # channel; tenant defaults to "default" for v0.3.0 parity).
        self._emitter = resolve_emitter(emitter)
        self._tenant_id = tenant_id

    def _store_keypair(self, keypair_id: str, priv_b64: str, pub_multibase: str, did: str):
        """Store a generated keypair locally (never return private keys in tool responses)."""
        from datetime import datetime, timezone
        from filelock import FileLock
        from attestix.config import DATA_DIR, StorageCorruptionError, _atomic_write_json

        keypair_file = DATA_DIR / ".keypairs.json"
        lock = FileLock(str(keypair_file) + ".lock", timeout=5)

        with lock:
            data = {}
            if keypair_file.exists():
                try:
                    with open(keypair_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                except ValueError as e:
                    # Starting from an empty file would destroy every stored key.
                    raise StorageCorruptionError(
                        f"{keypair_file} is not valid JSON; refusing to overwrite it"
                    ) from e
            password = os.environ.get("ATTESTIX_KEY_PASSWORD") or os.environ.get("ATTESTIX_KEY_PASSPHRASE")
            if password:
                # The v2 envelope: Argon2id with a random salt (not the 0.6 fixed-salt Fernet).
                import attestix_core
                raw = base64.urlsafe_b64decode(priv_b64 + "=" * (-len(priv_b64) % 4))
                secret = {"private_key_sealed": json.loads(
                    attestix_core.keys.seal_secret("EdDSA", raw, password))}
            else:
                secret = {"private_key_b64": priv_b64}
            data[keypair_id] = {
                "did": did,
                "algorithm": "Ed25519",
                "public_key_multibase": pub_multibase,
                **secret,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            # Atomic, and owner-only on POSIX
            _atomic_write_json(keypair_file, data)

    def resolve_did(self, did: str) -> dict:
        """Resolve a DID to its DID Document.

        Uses local resolution for did:key and did:web,
        falls back to Universal Resolver for others.
        """
        try:
            if did.startswith("did:key:"):
                return self._resolve_did_key(did)
            elif did.startswith("did:web:"):
                return self._resolve_did_web(did)
            else:
                return self._resolve_universal(did)
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "resolve_did", e, ErrorCategory.DID, did=did
                )
            }

    def create_did_key(self) -> dict:
        """Generate a new ephemeral did:key with Ed25519 keypair."""
        try:
            private_key, public_key = generate_ed25519_keypair()
            did = public_key_to_did_key(public_key)

            pub_bytes = public_key_to_bytes(public_key)
            pub_multibase = "z" + base58.b58encode(
                ED25519_MULTICODEC_PREFIX + pub_bytes
            ).decode("ascii")
            priv_b64 = base64.urlsafe_b64encode(
                private_key_to_bytes(private_key)
            ).decode("ascii")

            did_document = self._build_did_key_document(did, pub_multibase)

            # Store keypair locally instead of returning private key in tool response
            keypair_id = f"keypair:{did.split(':')[-1][:16]}"
            self._store_keypair(keypair_id, priv_b64, pub_multibase, did)

            safe_emit(
                self._emitter,
                action="did.create_did_key",
                target_id=did,
                target_collection="did",
                actor=self.AUDIT_ACTOR,
                tenant_id=self._tenant_id,
                after={"did": did, "keypair_id": keypair_id},
            )

            return {
                "did": did,
                "did_document": did_document,
                "keypair_id": keypair_id,
                "public_key_multibase": pub_multibase,
                "note": "Private key stored locally in .keypairs.json. Use keypair_id to reference it.",
            }
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "create_did_key", e, ErrorCategory.DID
                )
            }

    def create_did_web(self, domain: str, path: str = "") -> dict:
        """Generate a did:web DID Document for self-hosting.

        The user must host the returned document at:
        https://{domain}/.well-known/did.json (no path)
        or https://{domain}/{path}/did.json (with path)
        """
        try:
            did_path = f":{path.replace('/', ':')}" if path else ""
            did = f"did:web:{domain}{did_path}"

            private_key, public_key = generate_ed25519_keypair()
            pub_bytes = public_key_to_bytes(public_key)
            pub_multibase = "z" + base58.b58encode(
                ED25519_MULTICODEC_PREFIX + pub_bytes
            ).decode("ascii")
            priv_b64 = base64.urlsafe_b64encode(
                private_key_to_bytes(private_key)
            ).decode("ascii")

            did_document = {
                "@context": [
                    "https://www.w3.org/ns/did/v1",
                    "https://w3id.org/security/suites/ed25519-2020/v1",
                ],
                "id": did,
                "controller": did,
                "verificationMethod": [
                    {
                        "id": f"{did}#key-1",
                        "type": "Ed25519VerificationKey2020",
                        "controller": did,
                        "publicKeyMultibase": pub_multibase,
                    }
                ],
                "authentication": [f"{did}#key-1"],
                "assertionMethod": [f"{did}#key-1"],
            }

            # Hosting path
            if path:
                hosting_url = f"https://{domain}/{path}/did.json"
            else:
                hosting_url = f"https://{domain}/.well-known/did.json"

            # Store keypair locally instead of returning private key in tool response
            # Include the public key: two DIDs on one domain can share a path prefix.
            keypair_id = f"keypair:{domain}:{did.split(':')[-1][:8]}:{pub_multibase[-8:]}"
            self._store_keypair(keypair_id, priv_b64, pub_multibase, did)

            safe_emit(
                self._emitter,
                action="did.create_did_web",
                target_id=did,
                target_collection="did",
                actor=self.AUDIT_ACTOR,
                tenant_id=self._tenant_id,
                after={"did": did, "keypair_id": keypair_id, "domain": domain},
            )

            return {
                "did": did,
                "did_document": did_document,
                "hosting_url": hosting_url,
                "keypair_id": keypair_id,
                "public_key_multibase": pub_multibase,
                "note": "Private key stored locally in .keypairs.json. Use keypair_id to reference it.",
                "instructions": (
                    f"Host the did_document JSON at {hosting_url} "
                    f"to make this DID resolvable."
                ),
            }
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "create_did_web", e, ErrorCategory.DID, domain=domain
                )
            }

    # --- Internal resolution methods ---

    def _resolve_did_key(self, did: str) -> dict:
        """Locally resolve did:key to DID Document."""
        try:
            public_key = did_key_to_public_key(did)
            pub_bytes = public_key_to_bytes(public_key)
            pub_multibase = "z" + base58.b58encode(
                ED25519_MULTICODEC_PREFIX + pub_bytes
            ).decode("ascii")
        except ValueError as e:
            logger.warning("did:key %s does not decode: %s", did, e)
            # A fixed reason for the caller: the small-order refusal is named, the rest is generic.
            reason = ("refused: small-order Ed25519 public key" if "small-order" in str(e)
                      else "not a valid did:key")
            return {"error": reason, "did": did}
        if len(pub_bytes) != 32:  # P-256: a Multikey (W3C Controlled Identifiers)
            key_id = f"{did}{did_key_fragment(did)}"
            return {
                "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
                "id": did, "controller": did,
                "verificationMethod": [{"id": key_id, "type": "Multikey", "controller": did,
                                        "publicKeyMultibase": did[len("did:key:"):]}],
                "authentication": [key_id], "assertionMethod": [key_id],
            }

        return self._build_did_key_document(did, pub_multibase)

    def _build_did_key_document(
        self, did: str, pub_multibase: Optional[str] = None
    ) -> dict:
        """Build a DID Document for a did:key."""
        key_id = f"{did}{did_key_fragment(did)}"
        vm = {
            "id": key_id,
            "type": "Ed25519VerificationKey2020",
            "controller": did,
        }
        if pub_multibase:
            vm["publicKeyMultibase"] = pub_multibase

        return {
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1",
            ],
            "id": did,
            "controller": did,
            "verificationMethod": [vm],
            "authentication": [key_id],
            "assertionMethod": [key_id],
        }

    def _resolve_did_web(self, did: str) -> dict:
        """Resolve did:web by fetching the DID Document from the web.

        Uses DNS pinning to defeat rebinding attacks and caps the response
        body at :data:`DID_DOCUMENT_MAX_BYTES` to block gzip-bomb DoS.
        """
        try:
            # Validate format: did:web:<domain>(:<path>)*
            import re
            raw = did.replace("did:web:", "")
            if not re.match(r"^[a-z0-9._-]+(?::[a-z0-9._-]+)*$", raw):
                return {"error": f"Invalid did:web format: {did}"}

            parts = raw.split(":")
            domain = parts[0]

            # SSRF protection: block private/local/reserved IPs up front.
            ssrf_err = validate_url_host(domain)
            if ssrf_err:
                return {"error": ssrf_err}

            # Reject path traversal
            for p in parts[1:]:
                if ".." in p or p.startswith("."):
                    return {"error": f"Invalid path in did:web: {did}"}

            path = "/".join(parts[1:]) if len(parts) > 1 else ".well-known"
            url = f"https://{domain}/{path}/did.json"

            fetch_err, payload = fetch_json_pinned(
                url, max_bytes=DID_DOCUMENT_MAX_BYTES, timeout=10.0,
            )
            if fetch_err:
                return {"error": fetch_err, "did": did}
            # A document served for one DID that names another is not this DID's.
            if not isinstance(payload, dict) or payload.get("id") != did:
                return {"error": f"DID document id does not match {did}", "did": did}
            return payload
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "_resolve_did_web", e, ErrorCategory.NETWORK,
                    did=did, user_message=f"Could not resolve {did}",
                )
            }

    def _resolve_universal(self, did: str) -> dict:
        """Resolve any DID via the Universal Resolver."""
        try:
            import re
            if not re.match(r"^did:[a-z0-9]+:[a-zA-Z0-9._:%-]+$", did):
                return {"error": f"Invalid DID format: {did}"}
            url = f"{UNIVERSAL_RESOLVER_URL}{did}"
            fetch_err, result = fetch_json_pinned(
                url, max_bytes=DID_DOCUMENT_MAX_BYTES, timeout=15.0,
            )
            if fetch_err:
                return {"error": fetch_err, "did": did}
            return result.get("didDocument", result)
        except Exception as e:
            return {
                "error": log_and_format_error(
                    "_resolve_universal", e, ErrorCategory.NETWORK,
                    did=did,
                    user_message=f"Universal Resolver failed for {did}",
                )
            }
