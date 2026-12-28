"""Issuer direction: credentials Attestix issues, read by KYA-OS's own Python verifier.

    python issuer_check.py <kya-os checkout> <out.json>

Uses KYA-OS conformance/status_list.verify_input (SPEC 6.6) with its own JCS and
Ed25519 code. DID documents come from KYA-OS did_key_document, with the key also
given as publicKeyJwk because status_list.verify_document reads only that form.
"""

import base64
import json
import os
import sys
import tempfile

os.environ.setdefault("ATTESTIX_DATA_DIR", tempfile.mkdtemp(prefix="attestix-issuer-"))
URL = "https://issuer.example/v1/status-lists/revocation"
os.environ.setdefault("ATTESTIX_STATUS_LIST_URL", URL)

kya = os.path.join(sys.argv[1], "conformance")
sys.path.insert(0, kya)
import attestation_codes  # noqa: E402
import status_list  # noqa: E402
from ed25519 import ed25519_verify  # noqa: E402
from strict_json import jcs  # noqa: E402

import base58  # noqa: E402
from attestix.services.credential_service import CredentialService  # noqa: E402

svc = CredentialService()
did = svc._server_did
doc = attestation_codes.did_key_document(did)
raw = base58.b58decode(did[len("did:key:z"):])[2:]
doc["verificationMethod"][0]["publicKeyJwk"] = {
    "kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()}


def kya_status(cred, lst):
    value = {"credential": cred, "statusLists": {URL: lst}, "didDocuments": {did: doc}, "serverDid": did}
    return status_list.verify_input(value, jcs, ed25519_verify)


def kya_signature(cred):
    try:
        return status_list.verify_document(cred, {did: doc}, jcs, ed25519_verify)
    except (KeyError, TypeError, AttributeError, ValueError):
        return False


def issue(**kw):
    return svc.issue_credential(agent_id="did:key:z6MkSubject", credential_type="EUAIActComplianceCredential",
                                issuer_name="Issuer", claims={"risk": "high"}, **kw)


results = []


def record(case, expected, got, note):
    results.append({"id": case, "expected": expected, "got": got, "match": expected == got, "note": note})


try:
    legacy = issue(vc_version="1.1")  # legacy suite; the default since 0.6.0 is VC 2.0
except TypeError:  # 0.5.1 has no vc_version; its default is the VC 1.1 form
    legacy = issue()
record("I1-vc11-legacy-signature", "fail", "pass" if kya_signature(legacy) else "fail",
       "VC 1.1 legacy suite leaves credentialStatus unsigned; KYA-OS signs all but proof")

# 0.5.1 has no vc_version and raises TypeError.
try:
    cred = issue(vc_version="2.0", proof_type="Ed25519Signature2020")
    supported = "error" not in cred
except TypeError:
    supported = False
if supported:
    lst = svc.status_list_credential(proof_type="Ed25519Signature2020")
    record("I2-vc20-ed2020-signature", "pass", "pass" if kya_signature(cred) else "fail", "credentialStatus signed")
    record("I3-vc20-ed2020-active", "pass", "pass" if kya_status(cred, lst) else "fail", "bit 0 in signed list")
    moved = json.loads(json.dumps(cred))
    moved["credentialStatus"]["statusListIndex"] = str((int(cred["credentialStatus"]["statusListIndex"]) + 1) % 131072)
    record("I4-vc20-moved-index", "fail", "pass" if kya_status(moved, lst) else "fail", "edited entry breaks the signature")
    svc.revoke_credential(cred["id"])
    record("I5-vc20-revoked", "fail", "pass" if kya_status(cred, svc.status_list_credential(proof_type="Ed25519Signature2020")) else "fail",
           "revocation seen through the public list")
    jcs_cred = issue(vc_version="2.0")
    record("I6-vc20-eddsa-jcs-2022", "pass", "pass" if kya_status(jcs_cred, svc.status_list_credential()) else "fail",
           "W3C eddsa-jcs-2022; KYA-OS status_list reads Ed25519Signature2020 only")
else:
    record("I2-I6-vc20", "pass", "fail", "this Attestix has no VC 2.0 / status list")

with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)
for r in results:
    print(("OK  " if r["match"] else "MISS"), r["id"], "expected", r["expected"], "got", r["got"])
