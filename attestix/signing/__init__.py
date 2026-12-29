"""Pluggable signing for Attestix: the :class:`Signer` seam and key providers.

Services sign through ``signer or select_signer(purpose=...)``. A provider is
named by a reference (docs/keys.md):

- ``local`` or ``local:PATH``: an encrypted key file (``attestix keys upgrade``),
  default ``DATA_DIR/.signing_key.json``, the 0.6 key.
- ``vault-transit://KEY``: HashiCorp Vault Transit.
- ``pkcs11:TOKEN/LABEL``: a PKCS#11 token.
- ``azurekv://VAULT/keys/NAME[/VERSION]``, ``awskms://KEY``, ``gcpkms://NAME``:
  cloud KMS through the official SDKs (extras ``azure``, ``aws``, ``gcp``).
- ``inprocess``: the 0.6 in-process signer (same key file, 0.6 formats only).

Purposes keep keys apart: ``log``, ``delegation``, ``credentials``,
``anchoring``. Selection for a purpose, first match wins: ``config["signer"]``;
``ATTESTIX_SIGNER_<PURPOSE>``; ``[keys.<purpose>]`` in attestix.toml;
``ATTESTIX_SIGNER``; ``[keys]``; ``local``. With no configuration every purpose
uses the one 0.6 key. An unknown or unreachable provider is an error: nothing
falls back to another key.
"""

import os
from pathlib import Path
from typing import Optional

import attestix_core

from attestix.signing.signer import Signer
from attestix.signing.inprocess_signer import InProcessSigner
from attestix.signing.providers import KeyProviderError, ProviderSigner

# Submodule re-exports for `from attestix.signing.X import Y` parity.
from attestix.signing import signer
from attestix.signing import inprocess_signer

PURPOSES = ("log", "delegation", "credentials", "anchoring")
_OPTIONS = ("provider", "password", "alg", "addr", "token", "version", "wrap_key", "module", "pin",
            "vault_url", "region", "endpoint_url", "pq", "allow_http")
KEYS_TABLE_KEYS = frozenset(_OPTIONS + PURPOSES + ("history_root",))
_LEGACY = ("inprocess", "in_process", "in-process", "ed25519")

__all__ = [
    "Signer",
    "InProcessSigner",
    "ProviderSigner",
    "KeyProviderError",
    "PURPOSES",
    "select_signer",
    "signer",
    "inprocess_signer",
]


def _tables(purpose: Optional[str]):
    from attestix import settings

    general = settings.section("keys", KEYS_TABLE_KEYS)
    specific = {}
    if purpose:
        specific = general.get(purpose, {})
        if not isinstance(specific, dict):
            raise settings.SettingsError(f"[keys.{purpose}] must be a table")
        unknown = sorted(set(specific) - set(_OPTIONS))
        if unknown:
            raise settings.SettingsError(f"[keys.{purpose}]: unknown key(s) {unknown}; allowed: {sorted(_OPTIONS)}")
    for p in PURPOSES:
        if p in general and not isinstance(general[p], dict):
            raise settings.SettingsError(f"[keys.{p}] must be a table")
    return {k: v for k, v in general.items() if k in _OPTIONS}, specific


def _secret(opts: dict, name: str, env_default: str, what: str) -> Optional[str]:
    from attestix import settings

    if name in opts:
        return settings.resolve_ref(opts[name], what)
    return os.environ.get(env_default) or None


def _password(opts: dict) -> Optional[str]:
    if "password" in opts:
        return _secret(opts, "password", "", "[keys] password")
    return os.environ.get("ATTESTIX_KEY_PASSWORD") or os.environ.get("ATTESTIX_KEY_PASSPHRASE") or None


def resolve_reference(purpose: Optional[str] = None, config: Optional[dict] = None):
    """(reference, options, scope) for a purpose, before anything is opened."""
    if purpose is not None and purpose not in PURPOSES:
        raise ValueError(f"unknown key purpose {purpose!r}; expected one of {list(PURPOSES)}")
    general, specific = _tables(purpose)
    candidates = [
        ((config or {}).get("signer"), {**general, **specific}, "config"),
        (os.environ.get(f"ATTESTIX_SIGNER_{purpose.upper()}") if purpose else None, {**general, **specific}, "purpose"),
        (specific.get("provider"), {**general, **specific}, "purpose"),
        (os.environ.get("ATTESTIX_SIGNER"), general, "general"),
        (general.get("provider"), general, "general"),
    ]
    for ref, opts, scope in candidates:
        if ref:
            return str(ref).strip(), opts, scope
    return "local", general, "general"


def _open(ref: str, opts: dict, purpose: Optional[str], scope: str):
    from attestix import config as _config

    keys = attestix_core.keys
    low = ref.lower()
    if low.startswith("local"):
        path = ref.split(":", 1)[1] if ":" in ref else ""
        if not path:
            path = str(_config.SIGNING_KEY_FILE if scope not in ("purpose", "pq") or not purpose
                       else _config.DATA_DIR / f".signing_key.{purpose}.json")
        alg = opts.get("alg", "EdDSA")
        password = _password(opts)
        existed = Path(path).exists()
        with _config.storage_transaction():
            backend = keys.open_local(path, password, alg)
        if not existed and password is None:
            from attestix.auth.crypto import _warn_plaintext_key

            _warn_plaintext_key(Path(path), password_set=False)
        elif keys.local_format(path) == "legacy-plaintext":
            from attestix.auth.crypto import _warn_plaintext_key

            _warn_plaintext_key(Path(path), password_set=password is not None)
        return backend
    if low.startswith("vault-transit://"):
        addr = opts.get("addr") or os.environ.get("VAULT_ADDR")
        token = _secret(opts, "token", "VAULT_TOKEN", "[keys] token")
        if not addr or not token:
            raise KeyProviderError("vault-transit needs addr (or VAULT_ADDR) and token (or VAULT_TOKEN)", "invalid")
        version = opts.get("version")
        # Plain http only to loopback, unless allow_http = true or ATTESTIX_VAULT_ALLOW_HTTP=1.
        allow_http = opts.get("allow_http") is True or os.environ.get("ATTESTIX_VAULT_ALLOW_HTTP") == "1"
        return keys.vault_transit(addr, token, ref[len("vault-transit://"):],
                                  int(version) if version is not None else None, opts.get("wrap_key"), allow_http)
    if low.startswith("pkcs11:"):
        token_label, _, label = ref[len("pkcs11:"):].partition("/")
        module = opts.get("module") or os.environ.get("ATTESTIX_PKCS11_MODULE")
        pin = _secret(opts, "pin", "ATTESTIX_PKCS11_PIN", "[keys] pin")
        if not (module and token_label and label and pin):
            raise KeyProviderError("pkcs11 needs pkcs11:TOKEN/LABEL, module and pin", "invalid")
        return keys.pkcs11_open(module, token_label, pin, label)
    if low.startswith("azurekv://"):
        from attestix.signing.cloud import AzureKeyVaultBackend

        vault, _, rest = ref[len("azurekv://"):].partition("/keys/")
        name, _, version = rest.partition("/")
        url = opts.get("vault_url") or f"https://{vault}.vault.azure.net"
        return AzureKeyVaultBackend(url, name, version or None)
    if low.startswith("awskms://"):
        from attestix.signing.cloud import AwsKmsBackend

        return AwsKmsBackend(ref[len("awskms://"):], opts.get("region"), opts.get("endpoint_url"))
    if low.startswith("gcpkms://"):
        from attestix.signing.cloud import GcpKmsBackend

        return GcpKmsBackend(ref[len("gcpkms://"):])
    raise ValueError(
        f"Unknown key provider {ref!r}. Expected one of: local, local:PATH, vault-transit://KEY, "
        "pkcs11:TOKEN/LABEL, azurekv://VAULT/keys/NAME, awskms://KEY, gcpkms://NAME, inprocess.")


def select_signer(config: Optional[dict] = None, purpose: Optional[str] = None,
                  _check_history: bool = True) -> Signer:
    """The configured :class:`Signer` for ``purpose`` (see the module docstring).

    Constructed fresh per call, so it picks up the current
    ``config.SIGNING_KEY_FILE`` (honoring test monkeypatching). When a key
    history exists, the selected key must be the history's current key for
    ``purpose``; otherwise this raises instead of signing with a key verifiers
    would refuse.
    """
    ref, opts, scope = resolve_reference(purpose, config)
    if ref.lower() in _LEGACY:
        s = InProcessSigner()
        s.purpose = purpose
    elif ref.lower() in ("kms", "hsm"):
        raise ValueError(
            f"ATTESTIX_SIGNER={ref!r} is not a provider reference; name the KMS, for example "
            "awskms://KEY or azurekv://VAULT/keys/NAME (docs/keys.md).")
    else:
        s = ProviderSigner(_open(ref, opts, purpose, scope), purpose=purpose, reference=ref)
    pq_ref = (os.environ.get(f"ATTESTIX_SIGNER_{purpose.upper()}_PQ") if purpose else None) or opts.get("pq")
    if pq_ref:
        # Hybrid, opt-in per purpose: the classical key plus an ML-DSA-65 key.
        from attestix.signing.providers import HybridSigner

        pq_opts = {k: v for k, v in opts.items() if k != "pq"}
        pq_opts["alg"] = "ML-DSA-65"
        pq = ProviderSigner(_open(pq_ref, pq_opts, f"{purpose}.pq" if purpose else None, "pq"),
                            purpose=purpose, reference=pq_ref)
        s = HybridSigner(s, pq, purpose=purpose)
    if purpose:
        from attestix.signing import history

        history.register_current(purpose, s)
    if purpose and _check_history:
        from attestix.signing import history

        entry = history.current(purpose)
        if entry is not None and entry["kid"] != history.signer_kid(s):
            raise KeyProviderError(
                f"key {s.did} is not the current {purpose} key in the key history "
                f"(current: {entry['did']}); run `attestix keys rotate --purpose {purpose}`", "invalid")
    return s
