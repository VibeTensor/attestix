"""KeyProvider conformance suite (design V1.1 section 7.1).

Every adapter runs the same checks: signatures verify with an independent
library (Python ``cryptography``) and Python-made signatures verify in Rust; no
private bytes leave the provider (API surface, repr, errors, logs, key files);
a provider that is down or locked makes signing fail, never fall back.

Infra adapters skip with a reason unless their environment is set:
``ATTESTIX_TEST_VAULT_ADDR``/``_TOKEN`` (Vault dev server),
``ATTESTIX_TEST_PKCS11_MODULE``/``_TOKEN``/``_PIN`` (SoftHSM),
``ATTESTIX_TEST_AZURE_KV_URL`` (lowkey-vault), ``ATTESTIX_TEST_AWS_ENDPOINT``
(moto server). GCP runs against an SDK-level stub client.
"""

import base64
import hashlib
import json
import logging
import os
import uuid

import attestix_core
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from attestix.auth.crypto import public_key_to_bytes, verify_json_signature
from attestix.signing import KeyProviderError, ProviderSigner, Signer
from attestix.signing.providers import self_check

KEYS = attestix_core.keys
PASSWORD = "contract test password 1"
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # P-256 order


def env(*names):
    values = [os.environ.get(n) for n in names]
    return values if all(values) else None


def independent_verify(signer: Signer, message: bytes, sig: bytes) -> bool:
    """Verify with OpenSSL through `cryptography`, not with Attestix code."""
    pub = signer.public_key()
    try:
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig, message)
        else:
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            assert len(sig) == 64 and s <= N // 2, "ES256 must be raw r || s with low S"
            pub.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


# --- adapters --------------------------------------------------------------

def _local(tmp_path, alg):
    path = tmp_path / f"key-{alg}.json"
    return ProviderSigner(KEYS.open_local(str(path), PASSWORD, alg), purpose="log"), path


def _vault(alg):
    cfg = env("ATTESTIX_TEST_VAULT_ADDR", "ATTESTIX_TEST_VAULT_TOKEN")
    if not cfg:
        pytest.skip("Vault: set ATTESTIX_TEST_VAULT_ADDR and ATTESTIX_TEST_VAULT_TOKEN (vault server -dev)")
    import urllib.request

    addr, token = cfg
    name = f"py-{alg.lower()}-{uuid.uuid4().hex[:6]}"

    def post(path, body):
        req = urllib.request.Request(f"{addr}/v1/{path}", json.dumps(body).encode(), method="POST",
                                     headers={"X-Vault-Token": token})
        try:
            urllib.request.urlopen(req, timeout=10).read()
        except Exception:
            pass

    post("sys/mounts/transit", {"type": "transit"})
    post(f"transit/keys/{name}", {"type": "ed25519" if alg == "EdDSA" else "ecdsa-p256"})
    post("transit/keys/py-wrap", {"type": "aes256-gcm96"})
    # allow_http: the dev server is on a private test network.
    return ProviderSigner(KEYS.vault_transit(addr, token, name, None, "py-wrap", allow_http=True),
                          purpose="delegation"), None


def _pkcs11(alg):
    cfg = env("ATTESTIX_TEST_PKCS11_MODULE", "ATTESTIX_TEST_PKCS11_TOKEN", "ATTESTIX_TEST_PKCS11_PIN")
    if not cfg:
        pytest.skip("PKCS#11: set ATTESTIX_TEST_PKCS11_MODULE/_TOKEN/_PIN (SoftHSM)")
    module, token, pin = cfg
    label = f"py-{alg}-{uuid.uuid4().hex[:6]}"
    KEYS.pkcs11_generate(module, token, pin, label, alg)
    return ProviderSigner(KEYS.pkcs11_open(module, token, pin, label), purpose="log"), None


class _GcpStub:
    """SDK-level stand-in for KeyManagementServiceClient (same request shapes)."""

    class _Enum:
        def __init__(self, name):
            self.name = name

    def __init__(self, alg):
        self._alg = alg
        self._key = ed25519.Ed25519PrivateKey.generate() if alg == "EdDSA" else ec.generate_private_key(ec.SECP256R1())
        self.calls = []

    def get_public_key(self, request):
        from cryptography.hazmat.primitives.serialization import Encoding as E, PublicFormat as F

        class R:
            pass

        r = R()
        r.pem = self._key.public_key().public_bytes(E.PEM, F.SubjectPublicKeyInfo).decode()
        r.algorithm = self._Enum("EC_SIGN_ED25519" if self._alg == "EdDSA" else "EC_SIGN_P256_SHA256")
        r.protection_level = self._Enum("HSM")
        return r

    def asymmetric_sign(self, request):
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

        self.calls.append(sorted(request))

        class R:
            pass

        r = R()
        if self._alg == "EdDSA":
            r.signature = self._key.sign(request["data"])
        else:
            r.signature = self._key.sign(request["digest"]["sha256"], ec.ECDSA(Prehashed(hashes.SHA256())))
        return r


def _gcp(alg):
    from attestix.signing.cloud import GcpKmsBackend

    return ProviderSigner(GcpKmsBackend("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
                                        client=_GcpStub(alg)), purpose="credentials"), None


def _aws(alg):
    endpoint = os.environ.get("ATTESTIX_TEST_AWS_ENDPOINT")
    if not endpoint:
        pytest.skip("AWS: set ATTESTIX_TEST_AWS_ENDPOINT (moto server)")
    boto3 = pytest.importorskip("boto3")
    from attestix.signing.cloud import AwsKmsBackend

    kms = boto3.client("kms", region_name="eu-west-1", endpoint_url=endpoint,
                       aws_access_key_id="test", aws_secret_access_key="test")
    spec = "ECC_NIST_EDWARDS25519" if alg == "EdDSA" else "ECC_NIST_P256"
    try:
        key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec=spec)["KeyMetadata"]["KeyId"]
    except Exception as exc:  # the emulator may not know the key spec
        pytest.skip(f"AWS emulator cannot create {spec}: {type(exc).__name__}")
    return ProviderSigner(AwsKmsBackend(key_id, client=kms), purpose="anchoring"), None


def _azure(alg):
    url = os.environ.get("ATTESTIX_TEST_AZURE_KV_URL")
    if not url:
        pytest.skip("Azure: set ATTESTIX_TEST_AZURE_KV_URL (lowkey-vault)")
    if alg != "ES256":
        pytest.skip("Azure Key Vault has no Ed25519 keys; the adapter is ES256 only")
    keys = pytest.importorskip("azure.keyvault.keys")
    from attestix.signing.cloud import AzureKeyVaultBackend

    cred = _StaticCredential()
    kw = {"verify_challenge_resource": False, "connection_verify": False}
    client = keys.KeyClient(url, cred, **kw)
    name = f"py-p256-{uuid.uuid4().hex[:6]}"
    # The emulator, unlike Key Vault, needs the operations listed.
    client.create_ec_key(name, curve="P-256", hardware_protected=False, key_operations=["sign", "verify"])
    return ProviderSigner(AzureKeyVaultBackend(url, name, credential=cred, client_kwargs=kw),
                          purpose="credentials"), None


class _StaticCredential:
    """lowkey-vault accepts any bearer token; a test-only credential."""

    def get_token(self, *scopes, **kw):
        from azure.core.credentials import AccessToken

        return AccessToken("lowkey-vault-test", 4102444800)


class _AzureStubModules:
    """SDK-level stand-ins for azure.keyvault.keys and .crypto (same call shapes:
    KeyClient(url, cred).get_key(name, version) -> KeyVaultKey with .key.x/.y/.crv/.kty;
    CryptographyClient(key, cred).sign(SignatureAlgorithm.es256, digest) -> raw r || s)."""

    def __init__(self, hsm=True):
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

        priv = ec.generate_private_key(ec.SECP256R1())
        nums = priv.public_key().public_numbers()
        jwk = type("JWK", (), {"x": nums.x.to_bytes(32, "big"), "y": nums.y.to_bytes(32, "big"),
                               "crv": "P-256", "kty": "EC-HSM" if hsm else "EC"})()
        key = type("Key", (), {"key": jwk, "properties": type("P", (), {"exportable": False})()})()
        self.signed = []
        outer = self

        class KeyClient:
            def __init__(self, url, cred, **kw):
                pass

            def get_key(self, name, version=None):
                return key

        class CryptographyClient:
            def __init__(self, k, cred, **kw):
                pass

            def sign(self, alg, digest):
                outer.signed.append((alg, len(digest)))
                r, s_ = decode_dss_signature(priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
                return type("R", (), {"signature": r.to_bytes(32, "big") + s_.to_bytes(32, "big")})()

        self.keys = type("M", (), {"KeyClient": KeyClient})
        self.crypto = type("M", (), {"CryptographyClient": CryptographyClient,
                                     "SignatureAlgorithm": type("SA", (), {"es256": "ES256"})})


def _azure_stub(monkeypatch):
    from attestix.signing import cloud

    mods = _AzureStubModules()
    monkeypatch.setattr(cloud, "_need", lambda m, extra: {"azure.keyvault.keys": mods.keys,
                                                          "azure.keyvault.keys.crypto": mods.crypto}[m])
    b = cloud.AzureKeyVaultBackend("https://vault.example", "k", credential=object())
    return ProviderSigner(b, purpose="credentials"), None


FACTORIES = {
    "local-EdDSA": lambda tmp: _local(tmp, "EdDSA"),
    "local-ES256": lambda tmp: _local(tmp, "ES256"),
    "vault-EdDSA": lambda tmp: _vault("EdDSA"),
    "vault-ES256": lambda tmp: _vault("ES256"),
    "pkcs11-EdDSA": lambda tmp: _pkcs11("EdDSA"),
    "pkcs11-ES256": lambda tmp: _pkcs11("ES256"),
    "gcp-stub-EdDSA": lambda tmp: _gcp("EdDSA"),
    "gcp-stub-ES256": lambda tmp: _gcp("ES256"),
    "aws-moto-EdDSA": lambda tmp: _aws("EdDSA"),
    "aws-moto-ES256": lambda tmp: _aws("ES256"),
    "azure-lowkey-ES256": lambda tmp: _azure("ES256"),
    "azure-stub-ES256": "azure-stub",
}


@pytest.fixture(params=list(FACTORIES), ids=list(FACTORIES))
def provider(request, tmp_path, monkeypatch):
    f = FACTORIES[request.param]
    return _azure_stub(monkeypatch) if f == "azure-stub" else f(tmp_path)


# --- the suite ---------------------------------------------------------------

def test_signatures_verify_independently(provider):
    signer, _ = provider
    # Not b"": AWS KMS refuses empty messages (Sign API, minimum length 1).
    for msg in (b"a", b"attestix", os.urandom(300)):
        sig = signer.sign_bytes(msg)
        assert independent_verify(signer, msg, sig)
        assert not independent_verify(signer, msg + b"x", sig)
    payload = {"hello": "world", "n": 1}
    assert verify_json_signature(signer.public_key(), payload, signer.sign(payload))
    self_check(signer)


def test_python_made_signature_verifies_in_rust(provider):
    signer, _ = provider
    # A key made by `cryptography` of the same algorithm, checked by the Rust verifier.
    if signer.alg == "EdDSA":
        k = ed25519.Ed25519PrivateKey.generate()
        pub = k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        sig = k.sign(b"m")
    else:
        k = ec.generate_private_key(ec.SECP256R1())
        pub = k.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
        r, s = decode_dss_signature(k.sign(b"m", ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + min(s, N - s).to_bytes(32, "big")
    assert KEYS.verify(signer.alg, pub, b"m", sig)
    assert attestix_core.verify_signature(signer.alg, pub, b"m", sig)
    assert not KEYS.verify(signer.alg, pub, b"n", sig)


def test_identity_is_consistent(provider):
    signer, _ = provider
    info = signer.describe()
    assert info["alg"] == signer.alg in ("EdDSA", "ES256")
    assert info["id"] == KEYS.thumbprint(signer.alg, public_key_to_bytes(signer.public_key()))
    assert KEYS.did_key(signer.alg, public_key_to_bytes(signer.public_key())) == signer.did
    assert set(info) >= {"id", "alg", "exportable", "hardware", "provider"}


def test_no_private_bytes_on_the_api_surface(provider, caplog):
    signer, path = provider
    names = [n for n in dir(signer) + dir(signer._backend) if not n.startswith("__")]
    for bad in ("private", "seed", "secret", "export", "raw_key"):
        assert not [n for n in names if bad in n.lower()], names
    with caplog.at_level(logging.DEBUG):
        text = repr(signer) + repr(signer._backend) + json.dumps(signer.describe())
        signer.sign({"probe": 1})
    assert PASSWORD not in text + caplog.text
    if path is not None:
        assert PASSWORD not in path.read_text()


def test_provider_down_fails_and_never_falls_back(provider):
    signer, _ = provider

    class Down:
        alg = signer.alg

        def __init__(self, inner):
            self._inner = inner

        def describe(self):
            return self._inner.describe()

        def public_key(self):
            return self._inner.public_key()

        def sign(self, message):
            raise RuntimeError("unavailable: connection refused")

    down = ProviderSigner(Down(signer._backend))
    with pytest.raises(KeyProviderError) as e:
        down.sign({"a": 1})
    assert e.value.kind == "unavailable"


# --- adapter-specific ----------------------------------------------------------

LEGACY_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


def _encodings(raw: bytes):
    return [base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("="), raw.hex()]


def test_local_key_files_old_formats_load_and_upgrade(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(LEGACY_SEED)
    did = KEYS.did_key("EdDSA", priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps({"did_key": did, "private_key_b64": base64.b64encode(LEGACY_SEED).decode()}))
    kek = base64.urlsafe_b64encode(PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                                              salt=b"attestix-signing-key-v1", iterations=480000).derive(PASSWORD.encode()))
    fernet = tmp_path / "fernet.json"
    fernet.write_text(json.dumps({"did_key": did, "private_key_encrypted": Fernet(kek).encrypt(LEGACY_SEED).decode()}))

    assert KEYS.local_format(str(plain)) == "legacy-plaintext"
    assert KEYS.local_format(str(fernet)) == "legacy-fernet"
    for f in (plain, fernet):
        k = KEYS.open_local(str(f), PASSWORD)
        assert k.did_key() == did
        assert k.sign(b"x") == priv.sign(b"x")  # Ed25519 is deterministic: same key
        assert KEYS.upgrade_local(str(f), PASSWORD) is True
        assert KEYS.upgrade_local(str(f), PASSWORD) is False
        assert KEYS.local_format(str(f)) == "v2"
        assert KEYS.open_local(str(f), PASSWORD).did_key() == did
        text = f.read_text()
        assert not any(e in text for e in _encodings(LEGACY_SEED)), "raw seed must not be in the file"
        assert '"salt"' in text and "argon2id" in text
    # Random salt: two files of the same key under the same password differ.
    assert json.loads(plain.read_text())["kdf"]["salt"] != json.loads(fernet.read_text())["kdf"]["salt"]


def test_local_wrong_or_missing_password_fails(tmp_path):
    path = tmp_path / "k.json"
    KEYS.open_local(str(path), PASSWORD, "ES256")
    for pw in ("wrong", None):
        with pytest.raises(RuntimeError, match="^auth:") as e:
            KEYS.open_local(str(path), pw)
        assert PASSWORD not in str(e.value)


def test_local_es256_needs_a_password(tmp_path):
    with pytest.raises(RuntimeError, match="^unsupported:"):
        KEYS.open_local(str(tmp_path / "k.json"), None, "ES256")


def test_unknown_provider_reference_is_an_error(monkeypatch):
    from attestix.signing import select_signer

    monkeypatch.setenv("ATTESTIX_SIGNER", "s3kms://whatever")
    with pytest.raises(ValueError, match="Unknown key provider"):
        select_signer(purpose="log")


def test_vault_unreachable_fails_at_open():
    with pytest.raises(RuntimeError, match="^unavailable:"):
        KEYS.vault_transit("http://127.0.0.1:9", "t", "k")


def test_gcp_request_shapes():
    """EdDSA sends raw data; ES256 sends only a SHA-256 digest (GCP docs)."""
    from attestix.signing.cloud import GcpKmsBackend

    for alg, field in (("EdDSA", "data"), ("ES256", "digest")):
        stub = _GcpStub(alg)
        b = GcpKmsBackend("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", client=stub)
        b.sign(b"m")
        assert stub.calls == [sorted(["name", field])]
        assert b.describe()["hardware"] is True


def test_cloud_backend_refuses_a_lying_kms():
    from attestix.signing.cloud import GcpKmsBackend

    stub = _GcpStub("EdDSA")
    b = GcpKmsBackend("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", client=stub)
    stub.asymmetric_sign = lambda request: type("R", (), {"signature": b"\0" * 64})()
    with pytest.raises(KeyProviderError, match="does not verify"):
        b.sign(b"m")


def test_es256_high_s_is_normalised_by_cloud_wrappers():
    """Cloud KMS may return high-S ECDSA; the wrapper folds it to low-S."""
    from attestix.signing.cloud import GcpKmsBackend

    stub = _GcpStub("ES256")
    b = GcpKmsBackend("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", client=stub)
    for _ in range(8):
        sig = b.sign(b"m")
        assert int.from_bytes(sig[32:], "big") <= N // 2


def test_azure_signs_es256_digests_and_reports_hsm(monkeypatch):
    signer, _ = _azure_stub(monkeypatch)
    from attestix.signing import cloud

    assert signer.alg == "ES256" and signer.describe()["hardware"] is True
    signer.sign_bytes(b"m")
    assert signer._backend._client  # the SDK client, not key bytes


def test_azure_refuses_non_p256(monkeypatch):
    from attestix.signing import cloud

    mods = _AzureStubModules()
    mods.keys.KeyClient.get_key = lambda self, n, v=None: type("K", (), {
        "key": type("J", (), {"crv": "P-384", "kty": "EC", "x": b"", "y": b""})(), "properties": None})()
    monkeypatch.setattr(cloud, "_need", lambda m, extra: {"azure.keyvault.keys": mods.keys,
                                                          "azure.keyvault.keys.crypto": mods.crypto}[m])
    with pytest.raises(KeyProviderError, match="no Ed25519"):
        cloud.AzureKeyVaultBackend("https://vault.example", "k", credential=object())


def test_pkcs11_wrong_pin_is_refused_after_a_login():
    """Login is per token and process; a second open with a wrong PIN still fails."""
    cfg = env("ATTESTIX_TEST_PKCS11_MODULE", "ATTESTIX_TEST_PKCS11_TOKEN", "ATTESTIX_TEST_PKCS11_PIN")
    if not cfg:
        pytest.skip("PKCS#11: set ATTESTIX_TEST_PKCS11_MODULE/_TOKEN/_PIN (SoftHSM)")
    module, token, pin = cfg
    KEYS.pkcs11_generate(module, token, pin, "py-pin-check", "EdDSA")
    KEYS.pkcs11_open(module, token, pin, "py-pin-check")
    with pytest.raises(RuntimeError, match="^auth:"):
        KEYS.pkcs11_open(module, token, "000000", "py-pin-check")
    print("PKCS#11 mechanisms:", KEYS.pkcs11_mechanisms(module, token))
