"""Cloud KMS backends: thin wrappers over the official SDKs (owner-approved
exception to the Rust-core rule, design V1.1 section 2). Each is imported only
when its provider is named, and needs its extra: ``attestix[azure]``,
``attestix[aws]`` or ``attestix[gcp]``. The private key never leaves the KMS.

Algorithms (docs/keys.md has the sources):

- Azure Key Vault: ES256 only (Key Vault has no Ed25519 keys). The services
  use the native P-256 key; no wrapped Ed25519 mode is provided.
- AWS KMS: EdDSA (ECC_NIST_EDWARDS25519, ED25519_SHA_512, MessageType RAW) and
  ES256 (ECC_NIST_P256, ECDSA_SHA_256).
- GCP Cloud KMS: EdDSA (EC_SIGN_ED25519, signs raw data) and ES256
  (EC_SIGN_P256_SHA256, signs a SHA-256 digest); ML-DSA-65 (PQ_SIGN_ML_DSA_65,
  software protection level only) is coded to the docs and tested with a stub.
- AWS KMS also ML-DSA-65 (ML_DSA_65, ML_DSA_SHAKE_256, MessageType RAW), coded
  to the docs and tested with a stub (moto has no ML-DSA). Azure has no ML-DSA:
  use a hybrid with a local ML-DSA-65 key (``pq = "local:..."``); that key is
  in process memory.

Every signature is checked against the key's public key before it is returned,
and ECDSA signatures are converted to raw r || s with low S.
"""

import hashlib
from typing import Optional

import attestix_core
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
    load_pem_public_key,
)

from attestix.signing.providers import KeyProviderError

_keys = attestix_core.keys


def _need(module: str, extra: str):
    try:
        return __import__(module, fromlist=["_"])
    except ImportError as exc:
        raise KeyProviderError(
            f"{module} is not installed; pip install 'attestix[{extra}]'", "unsupported") from exc


def _raw_public(pub) -> tuple:
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "EdDSA", pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if isinstance(pub, ec.EllipticCurvePublicKey) and isinstance(pub.curve, ec.SECP256R1):
        return "ES256", pub.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    raise KeyProviderError("KMS key is neither Ed25519 nor P-256", "unsupported")


def _rs_from_der(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# SubjectPublicKeyInfo prefix of an ML-DSA-65 key (OID 2.16.840.1.101.3.4.3.18).
_MLDSA65_SPKI = bytes.fromhex("308207b2300b0609608648016503040312038207a100")


def _mldsa65_spki(der: bytes) -> bytes:
    if not (der.startswith(_MLDSA65_SPKI) and len(der) == len(_MLDSA65_SPKI) + 1952):
        raise KeyProviderError("KMS returned a public key that is not ML-DSA-65 SPKI", "invalid")
    return der[len(_MLDSA65_SPKI):]


class _Backend:
    alg: str
    _pub: bytes
    _info: dict

    def public_key(self) -> bytes:
        return self._pub

    def describe(self) -> dict:
        return dict(self._info)

    def _finish(self, message: bytes, sig: bytes) -> bytes:
        if self.alg == "ES256":
            sig = bytes(_keys.low_s("ES256", sig))
        if not _keys.verify(self.alg, self._pub, message, sig):
            raise KeyProviderError(f"{self._info['provider']} returned a signature that does not verify", "invalid")
        return sig

    def wrap(self, data_key: bytes) -> bytes:
        raise KeyProviderError(f"{self._info['provider']} adapter does not wrap keys", "unsupported")

    unwrap = wrap


class AzureKeyVaultBackend(_Backend):
    """``azurekv://VAULT/keys/NAME[/VERSION]``; ES256 with a P-256 (EC or EC-HSM) key."""

    def __init__(self, vault_url: str, name: str, version: Optional[str] = None, credential=None,
                 client_kwargs: Optional[dict] = None):
        keys = _need("azure.keyvault.keys", "azure")
        crypto = _need("azure.keyvault.keys.crypto", "azure")
        if credential is None:
            credential = _need("azure.identity", "azure").DefaultAzureCredential()
        try:
            key = keys.KeyClient(vault_url, credential, **(client_kwargs or {})).get_key(name, version)
        except Exception as exc:
            raise KeyProviderError(f"Azure Key Vault: cannot read key {name}: {type(exc).__name__}") from None
        jwk = key.key
        if getattr(jwk.crv, "value", jwk.crv) != "P-256":
            raise KeyProviderError(
                "Azure Key Vault key must be EC P-256 (Key Vault has no Ed25519 keys)", "unsupported")
        point = b"\x04" + bytes(jwk.x).rjust(32, b"\0") + bytes(jwk.y).rjust(32, b"\0")
        self.alg = "ES256"
        self._pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point).public_bytes(
            Encoding.X962, PublicFormat.CompressedPoint)
        self._client = crypto.CryptographyClient(key, credential, **(client_kwargs or {}))
        self._sig_alg = crypto.SignatureAlgorithm.es256
        kty = str(getattr(jwk.kty, "value", jwk.kty))
        self._info = {
            "id": _keys.thumbprint("ES256", self._pub),
            "alg": "ES256",
            "exportable": bool(getattr(key.properties, "exportable", False)),
            # EC-HSM keys are generated and used inside Key Vault's HSMs.
            "hardware": kty == "EC-HSM",
            "provider": "azurekv",
        }

    def sign(self, message: bytes) -> bytes:
        try:
            result = self._client.sign(self._sig_alg, hashlib.sha256(message).digest())
        except Exception as exc:
            status = getattr(exc, "status_code", None) or ""
            raise KeyProviderError(f"Azure Key Vault sign failed: {type(exc).__name__} {status}".strip()) from None
        return self._finish(message, bytes(result.signature))


class AwsKmsBackend(_Backend):
    """``awskms://KEY-ID-OR-ARN-OR-ALIAS``; EdDSA or ES256."""

    _SPECS = {"ECC_NIST_EDWARDS25519": ("EdDSA", "ED25519_SHA_512"), "ECC_NIST_P256": ("ES256", "ECDSA_SHA_256"),
              "ML_DSA_65": ("ML-DSA-65", "ML_DSA_SHAKE_256")}

    def __init__(self, key_id: str, region: Optional[str] = None, endpoint_url: Optional[str] = None, client=None):
        if client is None:
            boto3 = _need("boto3", "aws")
            client = boto3.client("kms", region_name=region, endpoint_url=endpoint_url)
        self._kms, self._key_id = client, key_id
        try:
            meta = client.get_public_key(KeyId=key_id)
        except Exception as exc:
            raise KeyProviderError(f"AWS KMS: cannot read key: {type(exc).__name__}") from None
        spec = meta.get("KeySpec")
        if spec is None:  # some emulators leave it out of GetPublicKey
            spec = client.describe_key(KeyId=key_id)["KeyMetadata"].get("KeySpec")
        if spec not in self._SPECS:
            raise KeyProviderError(f"AWS KMS key spec {spec!r}; use ECC_NIST_EDWARDS25519 or ECC_NIST_P256", "unsupported")
        self.alg, self._sig_alg = self._SPECS[spec]
        if self.alg == "ML-DSA-65":
            self._pub = _mldsa65_spki(bytes(meta["PublicKey"]))
        else:
            alg, self._pub = _raw_public(load_der_public_key(meta["PublicKey"]))
            assert alg == self.alg
        self._info = {"id": _keys.thumbprint(self.alg, self._pub), "alg": self.alg,
                      "exportable": False, "hardware": True, "provider": "awskms"}

    def sign(self, message: bytes) -> bytes:
        if len(message) > 4096:
            raise KeyProviderError("AWS KMS signs at most 4096 bytes of RAW message", "unsupported")
        try:
            sig = self._kms.sign(KeyId=self._key_id, Message=message, MessageType="RAW",
                                 SigningAlgorithm=self._sig_alg)["Signature"]
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            raise KeyProviderError(f"AWS KMS sign failed: {type(exc).__name__} {code}".strip()) from None
        return self._finish(message, _rs_from_der(sig) if self.alg == "ES256" else bytes(sig))


class GcpKmsBackend(_Backend):
    """``gcpkms://projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/V``."""

    _ALGS = {"EC_SIGN_ED25519": "EdDSA", "EC_SIGN_P256_SHA256": "ES256", "PQ_SIGN_ML_DSA_65": "ML-DSA-65"}

    def __init__(self, name: str, client=None):
        if client is None:
            kms = _need("google.cloud.kms", "gcp")
            client = kms.KeyManagementServiceClient()
        self._kms, self._name = client, name
        try:
            pk = client.get_public_key(request={"name": name})
        except Exception as exc:
            raise KeyProviderError(f"GCP KMS: cannot read key: {type(exc).__name__}") from None
        algorithm = getattr(pk.algorithm, "name", str(pk.algorithm))
        if algorithm not in self._ALGS:
            raise KeyProviderError(f"GCP KMS algorithm {algorithm}; use EC_SIGN_ED25519 or EC_SIGN_P256_SHA256", "unsupported")
        self.alg = self._ALGS[algorithm]
        if self.alg == "ML-DSA-65":
            # PQ keys are fetched in the NIST PQC raw format (Cloud KMS docs).
            pk = client.get_public_key(request={"name": name, "public_key_format": "NIST_PQC"})
            self._pub = bytes(pk.public_key.data)
        else:
            _, self._pub = _raw_public(load_pem_public_key(pk.pem.encode("ascii")))
        level = getattr(getattr(pk, "protection_level", None), "name", "")
        self._info = {"id": _keys.thumbprint(self.alg, self._pub), "alg": self.alg,
                      "exportable": False, "hardware": level == "HSM", "provider": "gcpkms"}

    def sign(self, message: bytes) -> bytes:
        req = {"name": self._name}
        if self.alg in ("EdDSA", "ML-DSA-65"):
            req["data"] = message
        else:
            req["digest"] = {"sha256": hashlib.sha256(message).digest()}
        try:
            sig = self._kms.asymmetric_sign(request=req).signature
        except Exception as exc:
            raise KeyProviderError(f"GCP KMS sign failed: {type(exc).__name__}") from None
        return self._finish(message, _rs_from_der(sig) if self.alg == "ES256" else bytes(sig))
