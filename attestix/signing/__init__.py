"""Pluggable signing for Attestix (v0.4.0 extensibility layer).

This package introduces the :class:`Signer` seam so the service layer can sign
through an abstraction instead of holding a raw Ed25519 private key. The default
install resolves to the in-process :class:`InProcessSigner`, which reproduces
v0.3.0 signatures byte-for-byte.

No KMS or HSM adapter ships with Attestix: the ``[kms]`` extra installs the client
library only. The services sign with the in-process key unless you pass your own
:class:`Signer` to them in code. ``attestix.config`` refuses ``ATTESTIX_SIGNER``
values other than ``inprocess`` at startup, because the services would otherwise
ignore them silently.
"""

import os
from typing import Optional

from attestix.signing.signer import Signer
from attestix.signing.inprocess_signer import InProcessSigner

# Submodule re-exports for `from attestix.signing.X import Y` parity.
from attestix.signing import signer
from attestix.signing import inprocess_signer

__all__ = [
    "Signer",
    "InProcessSigner",
    "select_signer",
    "signer",
    "inprocess_signer",
]


def select_signer(config: Optional[dict] = None) -> Signer:
    """Return the configured Signer, defaulting to :class:`InProcessSigner`.

    Selection precedence:

    1. ``config["signer"]`` if a ``config`` mapping is supplied.
    2. The ``ATTESTIX_SIGNER`` environment variable.
    3. Default: ``"inprocess"`` -> :class:`InProcessSigner` (v0.3.0 behavior).

    Recognized values:

    - ``"inprocess"`` / ``"in_process"`` (default) -> :class:`InProcessSigner`.
    - ``"kms"`` / ``"hsm"`` -> reserved; no KMS adapter ships yet, so this raises.

    The default signer is constructed fresh per call so it picks up the current
    ``config.SIGNING_KEY_FILE`` (honoring test monkeypatching); callers that want a
    cached instance should hold the returned signer themselves.
    """
    choice = None
    if config:
        choice = config.get("signer")
    if choice is None:
        choice = os.environ.get("ATTESTIX_SIGNER")
    if choice is None:
        choice = "inprocess"
    choice = str(choice).strip().lower()

    if choice in ("inprocess", "in_process", "in-process", "ed25519"):
        return InProcessSigner()
    if choice in ("kms", "hsm"):
        try:
            from attestix.signing.kms_signer import KmsSigner  # noqa: F401
        except ImportError as exc:  # pragma: no cover - exercised only with extra
            raise ImportError(
                "No KMS signer ships with Attestix. "
                "Implement attestix.signing.Signer and pass it to the service."
            ) from exc
        return KmsSigner(config or {})

    raise ValueError(
        f"Unknown ATTESTIX_SIGNER value {choice!r}. "
        "Expected one of: inprocess, kms."
    )
