"""did:x509 through the Python binding, with a chain made by `cryptography`
(independent of the rcgen chains in the Rust tests). Test certificates only:
"CCA India TEST Root" -> "Licensed CA TEST" -> operator; never a real one."""

import base64
import datetime
import hashlib
import json

import attestix_core
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

T0 = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def _name(**attrs):
    oids = {"CN": NameOID.COMMON_NAME, "O": NameOID.ORGANIZATION_NAME, "C": NameOID.COUNTRY_NAME}
    return x509.Name([x509.NameAttribute(oids[k], v) for k, v in attrs.items()])


def _cert(subject, issuer, pub, signer_key, ca, leaf_ext=False):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(T0)
         .not_valid_after(T0 + datetime.timedelta(days=730))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    if leaf_ext:
        b = (b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
             .add_extension(x509.SubjectAlternativeName([x509.RFC822Name("ops@example.in")]), critical=False))
    return b.sign(signer_key, hashes.SHA256())


def _chain(leaf_key):
    rk, ck = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_n, ca_n = _name(CN="CCA India TEST Root", C="IN"), _name(CN="Licensed CA TEST", C="IN")
    root = _cert(root_n, root_n, rk.public_key(), rk, True)
    ca = _cert(ca_n, root_n, ck.public_key(), rk, True)
    leaf = _cert(_name(CN="Attestix operator TEST", O="Example Operator Pvt Ltd", C="IN"), ca_n,
                 leaf_key.public_key(), ck, False, leaf_ext=True)
    return [c.public_bytes(Encoding.DER) for c in (leaf, ca, root)]


def _fp(der):
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")


NOW = int(datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc).timestamp())


@pytest.mark.parametrize("make,crv", [(lambda: ec.generate_private_key(ec.SECP256R1()), "P-256"),
                                      (ed25519.Ed25519PrivateKey.generate, "Ed25519")])
def test_resolves_and_leaf_key_verifies(make, crv):
    key = make()
    chain = _chain(key)
    did = (f"did:x509:0:sha256:{_fp(chain[1])}::subject:O:Example%20Operator%20Pvt%20Ltd"
           "::eku:1.3.6.1.5.5.7.3.3")
    doc = json.loads(attestix_core.keys.x509_resolve(did, chain, [chain[2]], NOW))
    jwk = doc["verificationMethod"][0]["publicKeyJwk"]
    assert jwk["crv"] == crv and doc["assertionMethod"] == [f"{did}#0"]


def test_refused_without_the_verifiers_root():
    chain = _chain(ec.generate_private_key(ec.SECP256R1()))
    other = _chain(ec.generate_private_key(ec.SECP256R1()))
    did = f"did:x509:0:sha256:{_fp(chain[1])}::eku:1.3.6.1.5.5.7.3.3"
    with pytest.raises(RuntimeError, match="^invalid:"):
        attestix_core.keys.x509_resolve(did, chain, [other[2]], NOW)
    with pytest.raises(RuntimeError, match="^invalid:"):
        attestix_core.keys.x509_resolve(did.replace("eku:1.3.6.1.5.5.7.3.3", "san:email:x%40example.in"),
                                        chain, [chain[2]], NOW)
