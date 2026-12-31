"""Signers over a key provider (docs/keys.md).

A backend is anything with ``alg``, ``public_key() -> bytes``, ``sign(bytes) ->
bytes`` and ``describe() -> dict``: the Rust ``attestix_core.keys.Key`` (local,
Vault Transit, PKCS#11) or a cloud wrapper in :mod:`attestix.signing.cloud`.
:class:`ProviderSigner` adapts one to the :class:`Signer` contract. It holds no
private key bytes. A backend error is raised as :class:`KeyProviderError`;
nothing falls back to another key.
"""

import base64
from typing import Optional

from attestix.auth.crypto import (
    canonicalize_json,
    public_key_from_alg_bytes,
    public_key_to_did_key,
    verify_raw,
)
from attestix.signing.signer import Signer

SERVICE_ALGS = ("EdDSA", "ES256", "ML-DSA-65")


class KeyProviderError(RuntimeError):
    """A key provider could not sign or open its key. ``kind`` is one of
    unavailable, auth, unsupported, invalid."""

    def __init__(self, message: str, kind: str = "unavailable"):
        super().__init__(message)
        self.kind = kind


def _provider_error(exc: Exception, provider: str) -> KeyProviderError:
    text = str(exc)
    kind = text.split(":", 1)[0] if ":" in text else "unavailable"
    if kind not in ("unavailable", "auth", "unsupported", "invalid"):
        kind = "unavailable"
    return KeyProviderError(f"key provider {provider}: {text}", kind)


class ProviderSigner(Signer):
    """Signs through a key provider backend; never sees private key bytes."""

    def __init__(self, backend, purpose: Optional[str] = None, reference: str = ""):
        self._backend = backend
        info = dict(backend.describe())
        self._provider = info.get("provider", "unknown")
        if backend.alg not in SERVICE_ALGS:
            raise KeyProviderError(
                f"key provider {self._provider} holds a {backend.alg} key; the services sign "
                "with EdDSA, ES256 or ML-DSA-65 only (ES256K is for anchoring)", "unsupported")
        self._public = public_key_from_alg_bytes(backend.alg, bytes(backend.public_key()))
        self._did = public_key_to_did_key(self._public)
        self._info = info
        self.purpose = purpose
        self.reference = reference

    def sign_bytes(self, message: bytes) -> bytes:
        try:
            return bytes(self._backend.sign(message))
        except KeyProviderError:
            raise
        except Exception as exc:  # backend errors carry no key material
            raise _provider_error(exc, self._provider) from None

    def sign(self, payload: dict) -> str:
        return base64.urlsafe_b64encode(self.sign_bytes(canonicalize_json(payload))).decode("ascii")

    def public_key(self):
        return self._public

    @property
    def alg(self) -> str:
        return self._backend.alg

    @property
    def did(self) -> str:
        return self._did

    @property
    def kid(self) -> str:
        return self._info["id"]

    @property
    def provider(self) -> str:
        return self._provider

    def describe(self) -> dict:
        return {**self._info, "did": self._did, "purpose": self.purpose}

    def wrap(self, data_key: bytes) -> bytes:
        try:
            return bytes(self._backend.wrap(data_key))
        except Exception as exc:
            raise _provider_error(exc, self._provider) from None

    def unwrap(self, blob: bytes) -> bytes:
        try:
            return bytes(self._backend.unwrap(blob))
        except Exception as exc:
            raise _provider_error(exc, self._provider) from None

    def __repr__(self) -> str:
        return f"<ProviderSigner provider={self._provider} alg={self.alg} purpose={self.purpose} did={self._did}>"


class HybridSigner(Signer):
    """A classical key (EdDSA or ES256) and an ML-DSA-65 key used together.

    ``alg`` is ``attestix-hybrid-EdDSA+ML-DSA-65-v1`` or the ES256 one; a signature is the
    classical signature (64 bytes) followed by the ML-DSA-65 one, and verifies
    only if both do. The DID is the classical key's did:key; the key history
    records the whole key. Either provider failing makes signing fail.
    """

    def __init__(self, classical: Signer, pq: Signer, purpose: Optional[str] = None):
        if classical.alg not in ("EdDSA", "ES256") or pq.alg != "ML-DSA-65":
            raise KeyProviderError(
                f"a hybrid needs an EdDSA or ES256 key and an ML-DSA-65 key, not {classical.alg} and {pq.alg}",
                "unsupported")
        from attestix.auth.crypto import RawPublicKey, public_key_to_bytes

        self._classical, self._pq = classical, pq
        self._alg = f"attestix-hybrid-{classical.alg}+ML-DSA-65-v1"  # not an IETF composite (docs/keys.md)
        self._public = RawPublicKey(self._alg, public_key_to_bytes(classical.public_key())
                                    + public_key_to_bytes(pq.public_key()))
        self.purpose = purpose

    def sign_bytes(self, message: bytes) -> bytes:
        return self._classical.sign_bytes(message) + self._pq.sign_bytes(message)

    def sign(self, payload: dict) -> str:
        return base64.urlsafe_b64encode(self.sign_bytes(canonicalize_json(payload))).decode("ascii")

    def public_key(self):
        return self._public

    @property
    def alg(self) -> str:
        return self._alg

    @property
    def did(self) -> str:
        return self._classical.did

    @property
    def kid(self) -> str:
        import hashlib

        return base64.urlsafe_b64encode(hashlib.sha256(self._public.raw).digest()).decode().rstrip("=")

    @property
    def provider(self) -> str:
        return f"{getattr(self._classical, 'provider', 'unknown')}+{getattr(self._pq, 'provider', 'unknown')}"

    def describe(self) -> dict:
        c = self._classical.describe() if hasattr(self._classical, "describe") else {}
        q = self._pq.describe() if hasattr(self._pq, "describe") else {}
        return {"id": self.kid, "alg": self._alg, "provider": self.provider, "did": self.did,
                "purpose": self.purpose, "exportable": bool(c.get("exportable") or q.get("exportable")),
                "hardware": bool(c.get("hardware") and q.get("hardware")), "parts": [c, q]}

    def __repr__(self) -> str:
        return f"<HybridSigner alg={self._alg} purpose={self.purpose} did={self.did}>"


def self_check(signer: Signer) -> None:
    """Sign a probe and verify it independently; raise if the provider lies."""
    probe = b"attestix key provider self-check"
    if not verify_raw(signer.public_key(), signer.sign_bytes(probe), probe):
        raise KeyProviderError(f"{signer!r}: signature does not verify under its own public key", "invalid")
