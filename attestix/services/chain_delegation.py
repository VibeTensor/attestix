"""Delegation v2: agent to agent to agent, each hop signed by its delegator.

A hop is a compact JWS (``typ`` ``attestix-dlg+jwt``) signed by the
delegator's own did:key (Ed25519 ``EdDSA`` or P-256 ``ES256``), never by the
Attestix server. A chain is a flat list of hops, root first, joined by ``~``;
each hop names its parent by ``prv`` (SHA-256 of the parent hop), so a chain
grows linearly and nothing is re-embedded. A verifier needs only the root
principal's public key in its trust file.

Claims (all signed):
    iss   delegator did:key (principal at the root, agent below it)
    aud   audience did:key (the next agent)
    sub   root principal did:key, the same at every hop (RFC 8693 subject)
    act   RFC 8693 current actor ``{"sub": aud}``; the verifier returns the
          whole nested actor chain, newest actor outermost
    rol   role of the signer: ``principal`` or ``agent``
    att   capabilities in the AuthZEN shape:
          ``{"action": {"name"}, "resource"?: {"type", "id"}}``
    cst   constraint set (``max_amount``, ``payees``, ``not_after``,
          ``purpose``, ``budget``); every member may only narrow per hop
    iat, nbf, exp, jti
    prv   ``sha256:<hex>`` of the parent hop (absent at the root)

Verification, narrowing, revocation and the call check are in the Rust core
(``attestix_core.chain_verify`` / ``chain_check_call``); this module signs and
offers convenience checks at issuance. Version 1 tokens
(:class:`~attestix.services.delegation_service.DelegationService`) keep
verifying unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import tomllib
from pathlib import Path
from typing import Iterable, Optional

import attestix_core
import base58
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

TYP = "attestix-dlg+jwt"
REV_TYP = "attestix-rev+jwt"
APPROVAL_TYP = "attestix-approval+jwt"
# Who signs what (docs/roles.md says how each one verifies offline).
ROLES = ("principal", "agent", "operator", "witness", "verifier", "issuer")
_ED25519 = b"\xed\x01"
_P256 = b"\x80\x24"
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def did_of(key) -> str:
    """did:key of an Ed25519 or P-256 private key, or of a provider's ``.did``."""
    if isinstance(key, Ed25519PrivateKey):
        raw = _ED25519 + key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    elif isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        raw = _P256 + key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    elif isinstance(getattr(key, "did", None), str):
        return key.did
    else:
        raise ValueError("key must be Ed25519, P-256, or an object with .did and .sign_bytes")
    return "did:key:z" + base58.b58encode(raw).decode("ascii")


def alg_of(did: str) -> str:
    """JOSE algorithm of a did:key: ``EdDSA`` (Ed25519) or ``ES256`` (P-256)."""
    raw = base58.b58decode(did.removeprefix("did:key:z")) if did.startswith("did:key:z") else b""
    if raw[:2] == _ED25519 and len(raw) == 34:
        return "EdDSA"
    if raw[:2] == _P256 and len(raw) == 35:
        return "ES256"
    raise ValueError(f"not an Ed25519 or P-256 did:key: {did}")


def _signer(key):
    """(did, alg, sign(bytes) -> 64 raw bytes) for a key or a key provider.

    A provider (Key Vault, KMS, HSM) only needs ``.did`` and ``.sign_bytes``;
    ES256 signatures are returned as r||s with low S, which verifiers require.
    """
    did = did_of(key)
    alg = alg_of(did)
    if isinstance(key, Ed25519PrivateKey):
        return did, alg, key.sign
    if isinstance(key, ec.EllipticCurvePrivateKey):
        def sign(message: bytes) -> bytes:
            r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32, "big") + min(s, _P256_N - s).to_bytes(32, "big")
        return did, alg, sign
    if not callable(getattr(key, "sign_bytes", None)):
        raise ValueError("a key provider needs .sign_bytes(message) -> bytes")
    if alg == "EdDSA":
        return did, alg, key.sign_bytes

    def low_s(message: bytes) -> bytes:
        sig = key.sign_bytes(message)
        if len(sig) != 64:
            r, s = decode_dss_signature(sig)  # DER from a provider
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        s = int.from_bytes(sig[32:], "big")
        return sig[:32] + min(s, _P256_N - s).to_bytes(32, "big")
    return did, alg, low_s


def jws(key, typ: str, claims: dict) -> str:
    """Compact JWS ``{"alg", "typ"}`` signed by ``key`` (alg follows the key type)."""
    _, alg, sign = _signer(key)
    head = _b64(json.dumps({"alg": alg, "typ": typ}, separators=(",", ":")).encode())
    body = _b64(json.dumps(claims, separators=(",", ":"), allow_nan=False).encode())
    return f"{head}.{body}.{_b64(sign(f'{head}.{body}'.encode('ascii')))}"


def generate_key(alg: str = "EdDSA"):
    """A new agent or principal key and its did:key (``EdDSA`` or ``ES256``)."""
    if alg == "EdDSA":
        key = Ed25519PrivateKey.generate()
    elif alg == "ES256":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        raise ValueError("alg must be EdDSA or ES256")
    return key, did_of(key)


def save_key(key, path) -> None:
    """Write a private key as unencrypted PKCS#8 PEM, owner-only (0600)."""
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)


def load_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def hops(chain: str) -> list:
    """The hops of a chain, root first (compact JWS strings)."""
    return chain.split("~")


def claims(token: str) -> dict:
    """The claims of a hop, or of a chain's newest hop; NOT verified."""
    try:
        out = json.loads(_unb64(token.split("~")[-1].split(".")[1]))
    except (IndexError, ValueError, AttributeError) as e:
        raise ValueError("not a compact JWS") from e
    if not isinstance(out, dict):
        raise ValueError("not a compact JWS")
    return out


def _capabilities(caps: Iterable) -> list:
    """AuthZEN-shaped capabilities; a bare string is shorthand for an action."""
    out = []
    for cap in caps:
        out.append({"action": {"name": cap}} if isinstance(cap, str) else cap)
    return out


def _covers(parent: dict, child: dict) -> bool:
    return parent["action"] == child["action"] and (
        "resource" not in parent or parent["resource"] == child.get("resource"))


def _sign_hop(key, audience: str, att: list, cst, parent: Optional[str], ttl_seconds: int, now: int) -> str:
    """Sign one hop without the issuer-side checks (tests put bad hops on the wire).

    Returns the new chain: ``parent`` plus ``~`` plus the new hop.
    """
    iss = did_of(key)
    p = claims(parent) if parent else None
    body = {
        "iss": iss, "aud": audience, "sub": p["sub"] if p else iss,
        "act": {"sub": audience},
        "rol": "agent" if p else "principal",
        "jti": secrets.token_urlsafe(16),
        "iat": max(now, p["iat"]) if p else now,
        "nbf": max(now, p["nbf"]) if p else now,
        # A child never outlives its parent.
        "exp": min(now + ttl_seconds, p["exp"]) if p else now + ttl_seconds,
        "att": att,
    }
    if parent:
        body["prv"] = "sha256:" + hashlib.sha256(hops(parent)[-1].encode("ascii")).hexdigest()
    if cst is not None:
        body["cst"] = cst
    hop = jws(key, TYP, body)
    return f"{parent}~{hop}" if parent else hop


def delegate(key, audience: str, capabilities: Iterable, *, parent: Optional[str] = None,
             constraints: Optional[dict] = None, ttl_seconds: int = 3600,
             now: Optional[int] = None) -> str:
    """Sign one hop with the delegator's own key; returns the whole chain.

    ``parent`` is the parent chain (as returned by an earlier call). At the root, ``key`` is the principal's key. Below it, ``key`` must be the
    key of the parent's audience. ``constraints=None`` inherits the parent's
    set; an explicit set must narrow it. Raises ValueError (with the reason
    code the verifier would give) instead of issuing a hop that cannot verify.
    """
    now = int(time.time()) if now is None else now
    att = _capabilities(capabilities)
    if not att:
        raise ValueError("at least one capability is required")
    alg_of(audience)
    p = claims(parent) if parent else None
    if p is not None:
        if did_of(key) != p["aud"]:
            raise ValueError("broken_link: only the parent's audience may extend the chain")
        if not all(any(_covers(pa, a) for pa in p["att"]) for a in att):
            raise ValueError("capability_widened: a capability is not granted by the parent")
        if constraints is None:
            constraints = p.get("cst")
    problem = attestix_core.cst_problem(
        json.dumps(p["cst"]) if p and "cst" in p else None,
        json.dumps(constraints) if constraints is not None else None)
    if problem:
        raise ValueError(f"{problem[0]}: {problem[1]}")
    return _sign_hop(key, audience, att, constraints, parent, ttl_seconds, now)


def revoke(key, jti: str, *, now: Optional[int] = None) -> str:
    """A signed revocation of hop ``jti``. It counts only when signed by the
    delegator of that hop or of any hop above it, and it revokes every hop
    below the revoked one as well."""
    return jws(key, REV_TYP, {"iss": did_of(key), "rev": jti,
                              "iat": int(time.time()) if now is None else now})


def verify_chain(token: str, roots: list, *, revocations: Optional[list] = None,
                 now: Optional[int] = None, expected_audience: Optional[str] = None) -> dict:
    """Offline verification with only the verifier's trusted root principals.

    ``revocations=None`` means not requested (the result says so); pass a list
    of signed statements, even empty, to check them.
    """
    now = int(time.time()) if now is None else now
    return json.loads(attestix_core.chain_verify(token, list(roots), revocations, now, expected_audience))


def check_call(token: str, roots: list, request: dict, call: dict, *, revocations: Optional[list] = None,
               now: Optional[int] = None, expected_audience: Optional[str] = None) -> dict:
    """``verify_chain`` plus a structured call check. ``request`` is
    ``{"action": {"name"}, "resource": {"type", "id"}}``; ``call`` holds
    ``amount`` ``{"value", "currency"}``, ``payee`` and ``purpose`` as present."""
    now = int(time.time()) if now is None else now
    want = {"action": request.get("action"), "resource": request.get("resource")}
    return json.loads(attestix_core.chain_check_call(
        token, list(roots), revocations, now, expected_audience, json.dumps(want), json.dumps(call)))


_TRUST_KEYS = {"root_principals", "approvers", "operators"}


def load_trust(path) -> dict:
    """The verifier's trust file (TOML), public keys only::

        [delegation]
        root_principals = ["did:key:z6Mk..."]   # who may sign a root hop
        approvers = ["did:key:..."]             # who may approve an "ask"
        operators = ["did:key:..."]             # whose decision logs to trust

    Unknown tables or keys are refused, so a typo cannot drop a check.
    """
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    if set(data) != {"delegation"}:
        raise ValueError(f"trust file: unknown or missing tables {sorted(set(data) ^ {'delegation'})}")
    table = data["delegation"]
    unknown = set(table) - _TRUST_KEYS
    if unknown:
        raise ValueError(f"trust file: unknown keys {sorted(unknown)}")
    out = {}
    for name in _TRUST_KEYS:
        values = table.get(name, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"trust file: {name} must be a list of did:key strings")
        for v in values:
            alg_of(v)
        out[name] = values
    return out
