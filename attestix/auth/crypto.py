"""Ed25519 and P-256 cryptographic operations for Attestix.

Handles key generation, signing, verification, and did:key creation. Two
signature algorithms, by JOSE name: EdDSA (Ed25519, default) and ES256 (ECDSA
P-256, raw r || s, low-S). A public key object names its algorithm.
"""

import base64
import json
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Optional, Tuple

import attestix_core
import base58
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from attestix.config import SIGNING_KEY_FILE, _atomic_write_json, data_dir_lock
from attestix.errors import ErrorCategory, log_and_format_error

logger = logging.getLogger(__name__)


class SigningKeyLoadError(RuntimeError):
    """Raised when an existing signing-key file cannot be loaded.

    This is a fatal error. The caller MUST NOT silently regenerate the key,
    because doing so rotates the server DID and invalidates every previously
    issued UAIT, delegation, credential, and on-chain anchor.
    """


# Multicodec prefix for Ed25519 public key (0xed 0x01)
ED25519_MULTICODEC_PREFIX = bytes([0xED, 0x01])
# Multicodec p256-pub (0x1200) as an unsigned varint; the key is SEC1 compressed.
P256_MULTICODEC_PREFIX = bytes([0x80, 0x24])

# Multicodec mldsa-65-pub (0x1211, draft) as an unsigned varint.
MLDSA65_MULTICODEC_PREFIX = bytes([0x91, 0x24])

EDDSA = "EdDSA"
ES256 = "ES256"
MLDSA65 = "ML-DSA-65"
# Attestix-only hybrid labels: classical || ML-DSA-65 over the same message, not
# the IETF composite construction (RFC 10073), so not its identifiers.
HYBRIDS = ("attestix-hybrid-EdDSA+ML-DSA-65-v1", "attestix-hybrid-ES256+ML-DSA-65-v1")
#: Names written by 0.7.0 development builds; read as the current labels.
ALG_ALIASES = {"EdDSA+ML-DSA-65": HYBRIDS[0], "ES256+ML-DSA-65": HYBRIDS[1]}


def canonical_alg(alg):
    """The current name of an algorithm identifier (aliases resolved)."""
    return ALG_ALIASES.get(alg, alg)
#: Algorithms this verifier checks. Anything else is reported "unsupported",
#: never valid (a verifier built without post-quantum support drops the last three).
SUPPORTED_ALGS = (EDDSA, ES256, MLDSA65) + HYBRIDS


class RawPublicKey:
    """A public key with no ``cryptography`` type: ML-DSA-65 or a hybrid
    (classical key bytes followed by the 1952-byte ML-DSA-65 key)."""

    __slots__ = ("alg", "raw")

    def __init__(self, alg: str, raw: bytes):
        alg = canonical_alg(alg)
        if attestix_core.key_alg(raw) != alg:
            raise ValueError(f"not a valid {alg} public key")
        self.alg, self.raw = alg, bytes(raw)

    def __eq__(self, other):
        return isinstance(other, RawPublicKey) and (self.alg, self.raw) == (other.alg, other.raw)

    def __hash__(self):
        return hash((self.alg, self.raw))

    def classical(self):
        """The classical half of a hybrid key (its DID is the hybrid's DID)."""
        cls = EDDSA if self.alg == HYBRIDS[0] else ES256
        return public_key_from_alg_bytes(cls, self.raw[: len(self.raw) - 1952])


def generate_ed25519_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a new Ed25519 keypair."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def private_key_to_bytes(private_key: Ed25519PrivateKey) -> bytes:
    """Serialize private key to raw 32-byte seed."""
    return private_key.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )


def public_key_to_bytes(public_key) -> bytes:
    """Raw 32 bytes for Ed25519, SEC1 compressed (33 bytes) for P-256."""
    if isinstance(public_key, RawPublicKey):
        return public_key.raw
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return public_key.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_alg(public_key) -> str:
    """JOSE algorithm of a public key: EdDSA or ES256; anything else is refused."""
    if isinstance(public_key, RawPublicKey):
        return public_key.alg
    if isinstance(public_key, Ed25519PublicKey):
        return EDDSA
    if isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(public_key.curve, ec.SECP256R1):
        return ES256
    raise ValueError(f"unsupported public key type {type(public_key).__name__}")


def public_key_from_alg_bytes(alg: str, key_bytes: bytes):
    """A public key object from a JOSE algorithm name and raw key bytes."""
    if alg == EDDSA:
        return public_key_from_bytes(key_bytes)
    if alg == ES256:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key_bytes)
    alg = canonical_alg(alg)
    if alg == MLDSA65 or alg in HYBRIDS:
        return RawPublicKey(alg, key_bytes)
    raise ValueError(f"unsupported algorithm {alg!r}; expected EdDSA, ES256, ML-DSA-65 or a hybrid")


def private_key_from_bytes(key_bytes: bytes) -> Ed25519PrivateKey:
    """Deserialize private key from raw 32-byte seed."""
    return Ed25519PrivateKey.from_private_bytes(key_bytes)


def public_key_from_bytes(key_bytes: bytes) -> Ed25519PublicKey:
    """Deserialize public key from raw 32 bytes."""
    return Ed25519PublicKey.from_public_bytes(key_bytes)


def sign_message(private_key: Ed25519PrivateKey, message: bytes) -> bytes:
    """Sign a message with Ed25519 private key."""
    return private_key.sign(message)


def verify_signature(
    public_key: Ed25519PublicKey, signature: bytes, message: bytes
) -> bool:
    """Verify an Ed25519 signature. Returns True if valid (strict policy, see verify_ed25519)."""
    return verify_ed25519(public_key, signature, message)


_ED25519_P = 2**255 - 19
# y of the 8 small-order points: 0 and p-1 (orders 4 and 2), 1 (identity) and
# the order-8 pair. attestix_core 0.1.1 exposes no point check of its own.
_ED25519_ORDER8_Y = 2707385501144840649318225287225658788936804267575313519463743609750303402022
_ED25519_SMALL_ORDER_Y = frozenset({0, 1, _ED25519_P - 1, _ED25519_ORDER8_Y, _ED25519_P - _ED25519_ORDER8_Y})


def ed25519_public_key_problem(raw: bytes) -> Optional[str]:
    """Why a raw Ed25519 public key must be refused, or None.

    A small-order key signs for nobody (anyone can make signatures that
    verify under it) and a non-canonical encoding (y >= p) aliases another key.
    """
    if len(raw) != 32:
        return "Ed25519 public key must be 32 bytes"
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        return "non-canonical Ed25519 public key encoding"
    if y in _ED25519_SMALL_ORDER_Y:
        return "small-order Ed25519 public key"
    return None


def public_key_to_did_key(public_key) -> str:
    """Convert an Ed25519 or P-256 public key to a did:key identifier.

    Format: did:key:z<base58btc(multicodec_prefix + raw_public_key)>
    """
    if isinstance(public_key, RawPublicKey) and public_key.alg in HYBRIDS:
        # A hybrid has no did:key of its own: it is named by its classical key,
        # and the key history carries the whole key.
        return public_key_to_did_key(public_key.classical())
    raw_bytes = public_key_to_bytes(public_key)
    prefix = {ES256: P256_MULTICODEC_PREFIX, MLDSA65: MLDSA65_MULTICODEC_PREFIX}.get(
        key_alg(public_key), ED25519_MULTICODEC_PREFIX)
    multicodec_bytes = prefix + raw_bytes
    encoded = base58.b58encode(multicodec_bytes).decode("ascii")
    return f"did:key:z{encoded}"


def did_key_fragment(did: str) -> str:
    """Return the did:key verification method fragment.

    Per the did:key spec, the fragment is the multibase-encoded public key
    portion (the 'z...' part after 'did:key:').
    Example: did:key:z6Mk... -> #z6Mk...
    """
    if not did.startswith("did:key:z"):
        raise ValueError(f"Invalid did:key format: {did}")
    multibase = did[len("did:key:"):]
    return f"#{multibase}"


@lru_cache(maxsize=256)  # a pure decode of the string, not a trust decision
def did_key_to_public_key(did: str):
    """Extract the Ed25519 or P-256 public key from a did:key identifier.

    Cached: a did:key names its key, so the decoded key never changes."""
    return _did_key_to_public_key(did)


@lru_cache(maxsize=4096)
def _did_key_to_public_key(did: str):
    if not did.startswith("did:key:z"):
        raise ValueError(f"Invalid did:key format: {did}")

    encoded = did[len("did:key:z"):]
    decoded = base58.b58decode(encoded)

    if decoded[:2] == P256_MULTICODEC_PREFIX:
        return public_key_from_alg_bytes(ES256, decoded[2:])
    if decoded[:2] == MLDSA65_MULTICODEC_PREFIX:
        return public_key_from_alg_bytes(MLDSA65, decoded[2:])
    if not decoded[:2] == ED25519_MULTICODEC_PREFIX:
        raise ValueError("Not an Ed25519 or P-256 did:key (wrong multicodec prefix)")

    raw_public = decoded[2:]
    problem = ed25519_public_key_problem(raw_public)
    if problem:
        raise ValueError(f"Refused did:key: {problem}")
    return public_key_from_bytes(raw_public)


# --- Server signing key management ---

def _get_key_encryption_key() -> Optional[bytes]:
    """Derive a Fernet encryption key from ATTESTIX_KEY_PASSWORD.

    ATTESTIX_KEY_PASSPHRASE, the name used in earlier documentation, is accepted
    as an alias. ATTESTIX_KEY_PASSWORD wins when both are set.

    Returns None if no password is set (falls back to plaintext storage).
    """
    import os
    password = os.environ.get("ATTESTIX_KEY_PASSWORD") or os.environ.get("ATTESTIX_KEY_PASSPHRASE")
    if not password:
        return None
    try:
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives import hashes
        # Use a fixed salt derived from the application name.
        # This is acceptable because the password provides entropy.
        salt = b"attestix-signing-key-v1"
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    except ImportError:
        return None


def load_or_create_signing_key(
    key_file: Optional[Path] = None,
    create: bool = True,
) -> Tuple[Ed25519PrivateKey, str]:
    """Load server signing key from file, creating it only if absent.

    Behavior:
    - If the key file does NOT exist and ``create`` is True, a new keypair is
      generated and persisted. A WARNING log message is emitted so operators
      notice when a new server identity is being minted.
    - If the key file exists but cannot be loaded (corruption, wrong password,
      missing password, invalid JSON, etc.) this function raises
      :class:`SigningKeyLoadError`. It never silently rotates the server DID,
      because doing so would invalidate every previously issued UAIT,
      delegation, credential, and on-chain anchor.
    - If the key file does not exist and ``create`` is False, raises
      :class:`FileNotFoundError`.

    If ``ATTESTIX_KEY_PASSWORD`` is set, the private key is stored encrypted
    using Fernet (PBKDF2-derived key). Otherwise it is stored base64-encoded.

    Returns:
        Tuple of (private_key, did_key_string).
    """
    key_path = key_file or SIGNING_KEY_FILE
    fernet_key = _get_key_encryption_key()

    if create and not key_path.exists():
        # Two processes starting together must agree on one identity.
        with data_dir_lock():
            if not key_path.exists():
                return _create_signing_key(key_path, fernet_key)

    if key_path.exists():
        # Parse the JSON envelope. Any failure here means the file exists but
        # is unreadable; we MUST fail loud rather than regenerate.
        try:
            with open(key_path, "r") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError, ValueError) as e:
            log_and_format_error(
                "load_or_create_signing_key", e, ErrorCategory.CRYPTO,
                user_message=(
                    "Existing signing key file is unreadable. Refusing to "
                    "regenerate because that would rotate the server DID and "
                    "invalidate previously issued attestations. Restore the "
                    "file from backup or delete it intentionally to provision "
                    "a fresh identity."
                ),
            )
            raise SigningKeyLoadError(
                f"Signing key file {key_path} exists but could not be parsed: {e}"
            ) from e

        # Decide which format the file uses and decrypt accordingly.
        if "private_key_encrypted" in data:
            if not fernet_key:
                raise SigningKeyLoadError(
                    f"Signing key file {key_path} is encrypted but "
                    "ATTESTIX_KEY_PASSWORD is not set. Refusing to regenerate."
                )
            try:
                from cryptography.fernet import Fernet
                f_cipher = Fernet(fernet_key)
                priv_bytes = f_cipher.decrypt(
                    data["private_key_encrypted"].encode("utf-8")
                )
            except Exception as e:
                log_and_format_error(
                    "load_or_create_signing_key", e, ErrorCategory.CRYPTO,
                    user_message=(
                        "Signing key decryption failed (likely wrong "
                        "ATTESTIX_KEY_PASSWORD). Refusing to regenerate key."
                    ),
                )
                raise SigningKeyLoadError(
                    f"Signing key decryption failed for {key_path}. "
                    "Check ATTESTIX_KEY_PASSWORD."
                ) from e
        elif "private_key_b64" in data:
            try:
                priv_bytes = base64.b64decode(data["private_key_b64"])
            except Exception as e:
                raise SigningKeyLoadError(
                    f"Signing key file {key_path} has invalid base64 body: {e}"
                ) from e
            _warn_plaintext_key(key_path, password_set=bool(fernet_key))
        else:
            raise SigningKeyLoadError(
                f"Signing key file {key_path} is missing both "
                "'private_key_encrypted' and 'private_key_b64' fields."
            )

        try:
            private_key = private_key_from_bytes(priv_bytes)
            did = data["did_key"]
        except Exception as e:
            raise SigningKeyLoadError(
                f"Signing key file {key_path} contains malformed key material: {e}"
            ) from e
        if did.startswith("did:key:") and did != public_key_to_did_key(private_key.public_key()):
            raise SigningKeyLoadError(
                f"Signing key file {key_path}: did_key does not match the private key"
            )

        return private_key, did

    raise FileNotFoundError(
        f"Signing key file {key_path} does not exist and create=False"
    )


@lru_cache(maxsize=None)  # once per process, not once per service
def _warn_plaintext_key(key_path: Path, password_set: bool) -> None:
    if password_set:
        logger.warning(
            "Signing key %s is stored UNENCRYPTED although a key password is set. "
            "Run attestix.auth.crypto.encrypt_signing_key_file() to encrypt it.",
            key_path,
        )
    else:
        logger.warning(
            "Signing key %s is stored UNENCRYPTED. Set ATTESTIX_KEY_PASSWORD "
            "before the key is created to encrypt it at rest.",
            key_path,
        )


def encrypt_signing_key_file(key_file: Optional[Path] = None) -> bool:
    """Encrypt an existing plaintext key file with the configured key password.

    The key and DID do not change. Returns False if it was already encrypted.
    Copies made earlier, for example in backups, stay readable.
    """
    key_path = key_file or SIGNING_KEY_FILE
    fernet_key = _get_key_encryption_key()
    if not fernet_key:
        raise SigningKeyLoadError("Set ATTESTIX_KEY_PASSWORD first")
    with data_dir_lock():
        private_key, _ = load_or_create_signing_key(key_path, create=False)
        data = json.loads(key_path.read_text(encoding="utf-8"))
        if "private_key_encrypted" in data:
            return False
        del data["private_key_b64"]
        data.update(_encrypted_key_fields(private_key_to_bytes(private_key), fernet_key))
        _atomic_write_json(key_path, data)
        return True


def _encrypted_key_fields(raw_bytes: bytes, fernet_key: bytes) -> dict:
    from cryptography.fernet import Fernet
    return {
        "private_key_encrypted": Fernet(fernet_key).encrypt(raw_bytes).decode("utf-8"),
        "encryption": "fernet-pbkdf2-sha256",
    }


def _create_signing_key(
    key_path: Path, fernet_key: Optional[bytes]
) -> Tuple[Ed25519PrivateKey, str]:
    """Generate and persist a new server identity (caller holds the storage lock)."""
    logger.warning(
        "No signing key found at %s. Generating a new Ed25519 server "
        "identity. This key will be the root of trust for all UAITs, "
        "delegations, credentials, and on-chain anchors issued by this "
        "instance. Back it up securely.",
        key_path,
    )

    private_key, public_key = generate_ed25519_keypair()
    did = public_key_to_did_key(public_key)

    raw_bytes = private_key_to_bytes(private_key)
    key_data = {
        "did_key": did,
        "algorithm": "Ed25519",
        "note": "Attestix server signing key. Do NOT share.",
    }

    if fernet_key:
        key_data.update(_encrypted_key_fields(raw_bytes, fernet_key))
    else:
        key_data["private_key_b64"] = base64.b64encode(raw_bytes).decode("ascii")
        _warn_plaintext_key(key_path, password_set=False)

    # Owner-only from the first byte on POSIX: the temp file is created 0600 and
    # renamed into place. Windows relies on the NTFS ACL of the data directory.
    _atomic_write_json(key_path, key_data)
    return private_key, did


def _normalize_for_signing(obj):
    """Recursively normalize values for deterministic JSON serialization.

    Applies NFC Unicode normalization for strings and ensures consistent
    number representation (integers stay integers, floats use minimal form).
    """
    import unicodedata
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    elif isinstance(obj, bool):
        return obj
    elif isinstance(obj, int):
        return obj
    elif isinstance(obj, float):
        import math
        if not math.isfinite(obj):
            raise ValueError("JSON numbers must be finite")
        # RFC 8785 requires specific float handling.
        # Convert to int if the value is a whole number (e.g., 1.0 -> 1).
        if obj == int(obj) and not (obj == 0.0 and str(obj).startswith("-")):
            return int(obj)
        return obj
    elif isinstance(obj, dict):
        normalized = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            normalized_key = _normalize_for_signing(key)
            if normalized_key in normalized:
                raise ValueError("JSON object keys collide after NFC normalization")
            normalized[normalized_key] = _normalize_for_signing(value)
        return normalized
    elif isinstance(obj, list):
        return [_normalize_for_signing(x) for x in obj]
    elif obj is None:
        return obj
    return obj


def _reject_duplicate_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise json.JSONDecodeError("Duplicate key in JSON object", "", 0)
    return obj


def strict_json_loads(text):
    """Parse JSON received from outside, refusing repeated object keys.

    Parsers disagree on which duplicate wins, so a signature check could cover
    one value while another reader of the same text sees a different one.
    """
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)


def canonicalize_json(payload: dict) -> bytes:
    """Produce Attestix canonical JSON, including NFC normalization.

    This custom format differs from strict RFC 8785. Ambiguous object keys and
    non-finite numbers are rejected rather than silently losing signed claims.
    The Rust core builds the same bytes; it declines (None) anything it does not
    reproduce exactly, and the Python form below then decides.
    """
    canonical = attestix_core.canonical_json(payload)
    if canonical is not None:
        return canonical
    return _canonicalize_json_py(payload)


def _canonicalize_json_py(payload: dict) -> bytes:
    """The reference form: tests hold the Rust core byte-identical to it."""
    normalized = _normalize_for_signing(payload)
    canonical = json.dumps(
        normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return canonical.encode("utf-8")


def sign_json_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    """Sign a JSON payload (RFC 8785 canonical form) and return base64url signature."""
    canonical_bytes = canonicalize_json(payload)
    sig_bytes = sign_message(private_key, canonical_bytes)
    return base64.urlsafe_b64encode(sig_bytes).decode("ascii")


def verify_json_signature(public_key, payload: dict, signature_b64: str) -> bool:
    """Verify a JSON payload signature (EdDSA or ES256, named by the key)."""
    canonical_bytes = canonicalize_json(payload)
    sig_bytes = base64.urlsafe_b64decode(signature_b64)
    return verify_ed25519(public_key, sig_bytes, canonical_bytes)


def verify_ed25519(public_key, signature: bytes, message: bytes) -> bool:
    """Strict RFC 8032 Ed25519: the attestix_core (ed25519-dalek verify_strict) verdict.

    It refuses small-order A and R, non-canonical R and S >= L; the key check
    adds non-canonical A. There is no OpenSSL fallback: OpenSSL accepts
    small-order keys, so a fallback made the identity-point did:key verify any
    message under a fixed signature.
    A P-256 key is checked as ES256 (raw r || s, low-S) by the Rust core alone.
    """
    if isinstance(public_key, (ec.EllipticCurvePublicKey, RawPublicKey)):
        alg = key_alg(public_key)
        return alg in SUPPORTED_ALGS and attestix_core.verify_signature(
            alg, public_key_to_bytes(public_key), message, signature)
    raw = public_key_to_bytes(public_key)
    return ed25519_public_key_problem(raw) is None and attestix_core.ed25519_verify(raw, message, signature)


verify_raw = verify_ed25519  # algorithm-neutral name for new code


def signature_status(public_key, signature: bytes, message: bytes) -> str:
    """``valid``, ``invalid`` or ``unsupported`` (an algorithm this verifier does
    not check is never reported valid)."""
    try:
        alg = key_alg(public_key)
    except ValueError:
        return "unsupported"
    if alg not in SUPPORTED_ALGS:
        return "unsupported"
    return "valid" if verify_raw(public_key, signature, message) else "invalid"
