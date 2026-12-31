"""Services signing with an Azure Key Vault P-256 key, against the lowkey-vault
emulator (ATTESTIX_TEST_AZURE_KV_URL). Identity, VC 2.0 credential
(ecdsa-jcs-2019) and delegation, each checked by the service and the
signatures independently with `cryptography`."""

import base64
import functools
import json
import os
import uuid

import pytest

URL = os.environ.get("ATTESTIX_TEST_AZURE_KV_URL")
pytestmark = pytest.mark.skipif(not URL, reason="Azure: set ATTESTIX_TEST_AZURE_KV_URL (lowkey-vault)")


class _StaticCredential:
    """lowkey-vault accepts any bearer token; a test-only credential."""

    def get_token(self, *scopes, **kw):
        from azure.core.credentials import AccessToken

        return AccessToken("lowkey-vault-test", 4102444800)


@pytest.fixture
def azure_key(monkeypatch, tmp_attestix):
    keys = pytest.importorskip("azure.keyvault.keys")
    from attestix.signing import cloud

    cred = _StaticCredential()
    kw = {"verify_challenge_resource": False, "connection_verify": False}
    name = f"e2e-p256-{uuid.uuid4().hex[:6]}"
    keys.KeyClient(URL, cred, **kw).create_ec_key(name, curve="P-256", key_operations=["sign", "verify"])
    # The production path (select_signer -> AzureKeyVaultBackend) with the
    # emulator's credential and TLS settings injected.
    orig = cloud.AzureKeyVaultBackend.__init__
    monkeypatch.setattr(cloud.AzureKeyVaultBackend, "__init__",
                        functools.partialmethod(orig, credential=cred, client_kwargs=kw))
    vault = URL.split("//", 1)[1].split(".", 1)[0]
    (tmp_attestix / "attestix.toml").write_text(
        f'[keys]\nprovider = "azurekv://{vault}/keys/{name}"\nvault_url = "{URL}"\n', encoding="utf-8")
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")
    return name


def test_services_sign_with_azure_p256(azure_key):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    from attestix.services.credential_service import CredentialService
    from attestix.services.delegation_service import DelegationService, _segment
    from attestix.services.identity_service import IdentityService
    from attestix.signing import select_signer

    s = select_signer(purpose="credentials")
    assert s.alg == "ES256" and s.provider == "azurekv"
    pub = s.public_key()

    def independent(sig: bytes, msg: bytes):
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                   msg, ec.ECDSA(hashes.SHA256()))

    independent(s.sign_bytes(b"attestix"), b"attestix")

    ids = IdentityService()
    agent = ids.create_identity("azure-agent", "manual", capabilities=["read"])
    assert agent["issuer"]["did"] == s.did and agent["issuer"]["alg"] == "ES256"
    assert ids.verify_identity(agent["agent_id"])["valid"] is True

    cs = CredentialService()
    cred = cs.issue_credential(agent_id=agent["agent_id"], credential_type="T", issuer_name="i", claims={"x": 1})
    assert cred["proof"]["cryptosuite"] == "ecdsa-jcs-2019"
    assert cs.verify_credential(cred["id"])["valid"] is True

    d = DelegationService()
    tok = d.create_delegation("A", "B", ["read"])["token"]
    header = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
    assert header["alg"] == "ES256"
    assert d.verify_delegation(tok)["valid"] is True
    h, p, sig = tok.split(".")
    independent(_segment(sig), f"{h}.{p}".encode())
