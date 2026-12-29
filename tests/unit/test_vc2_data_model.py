"""VC Data Model 2.0 validator run before every VC 2.0 signature (W3C vc-data-model-2.0 suite rules)."""

import pytest

from attestix.services import credential_service as cs
from attestix.services.credential_service import CredentialService

V2 = "https://www.w3.org/ns/credentials/v2"
EX = "https://www.w3.org/ns/credentials/examples/v2"
DROP = object()
BASE = {
    "@context": [V2],
    "type": ["VerifiableCredential"],
    "issuer": "did:example:issuer",
    "credentialSubject": {"id": "did:example:subject"},
}
SRI = "sha384-l/HrjlBCNWyAX91hr6LFV2Y3heB5Tcr6IeE4/Tje8YyzYBM8IhqjHWiWpr8+ZbYU"
MB = "uWZVc7WaX1h4D8rJVb-vlMIqxaEKEb1tYbX8fet7JJzQ"


def make(**patch):
    cred = {**BASE, **{k.replace("_at_", "@"): v for k, v in patch.items()}}
    return {k: v for k, v in cred.items() if v is not DROP}


# rule: (good credential, bad credential)
RULES = {
    "base context first": (make(_at_context=[V2, EX]), make(_at_context=[EX, V2])),
    "context present": (make(_at_context=V2), make(_at_context=DROP)),
    "context entries URL or object": (make(_at_context=[V2, {"A": "https://e.org/#A"}]),
                                      make(_at_context=[V2, "https ://not-a-url/v1"])),
    "context entry not a number": (make(_at_context=[V2, EX]), make(_at_context=[V2, 123192875])),
    "term mapped to an IRI": (make(_at_context=[V2, {"T": "https://e.org/#T"}], type=["VerifiableCredential", "T"]),
                              make(_at_context=[V2, {"T": "https ://not-a-url#T"}], type=["VerifiableCredential", "T"])),
    "type defined under null vocab": (
        make(_at_context=[V2, {"@vocab": None, "T": "https://e.org/#T"}], type=["VerifiableCredential", "T"]),
        make(_at_context=[V2, {"@vocab": None}], type=["VerifiableCredential", "T"])),
    "protected base term": (make(_at_context=[V2, {"Other": "https://e.org/#O"}]),
                            make(_at_context=[V2, {"VerifiableCredential": "https://e.org/#Bad"}])),
    "protected own term": (
        make(_at_context=[V2, {"@protected": True, "T": "https://e.org/#T"}, {"T": "https://e.org/#T"}]),
        make(_at_context=[V2, {"@protected": True, "T": "https://e.org/#T"}, {"T": "https://e.org/#Bad"}])),
    "type present": (make(type="VerifiableCredential"), make(type=DROP)),
    "VerifiableCredential type": (make(type=["https://e.org/#A", "VerifiableCredential"]), make(type=["Other"])),
    "id a URL": (make(id="urn:uuid:9c9a36f8-518f-4976-a934-6649502d0008"), make(id="https ://not-a-url/1")),
    "id not null": (make(id="https://e.org/credentials/1"), make(id=None)),
    "id single": (make(id="https://e.org/credentials/1"), make(id=["https://e.org/1", "https://e.net/1"])),
    "issuer URL": (make(issuer="did:key:z6MkAbc"), make(issuer="fake-issuer")),
    "issuer present": (make(issuer="https://issuer.example"), make(issuer=DROP)),
    "issuer object id URL": (make(issuer={"id": "did:example:i"}), make(issuer={"id": None})),
    "subject present": (make(), make(credentialSubject=DROP)),
    "subject non-empty": (make(credentialSubject=[{"id": "did:e:1"}, {"id": "did:e:2"}]),
                          make(credentialSubject=[{"id": "did:e:1"}, {}])),
    "subject has claims": (make(credentialSubject={"name": "Alice"}), make(credentialSubject={})),
    "subject id single": (make(credentialSubject={"id": "a"}), make(credentialSubject={"id": ["did:e:1", "did:e:2"]})),
    "validFrom stamp": (make(validFrom="2023-02-25T19:10:39-06:00"), make(validFrom="Sat 25 Feb 2023 07:16:31 PM CST")),
    "validUntil stamp": (make(validUntil="2023-02-26T01:20:18.477Z"), make(validUntil="Sun, 26 Feb 2023 01:22:14 +0000")),
    "stamp has a zone": (make(validFrom="2023-02-26T01:21:51Z"), make(validFrom="2023-02-26T01:21:51")),
    "status type": (make(credentialStatus={"type": "S"}), make(credentialStatus={"id": "did:example:status"})),
    "status type a string": (make(credentialStatus={"id": "did:e:s", "type": "S"}),
                             make(credentialStatus={"id": "did:e:s", "type": 2})),
    "status id URL": (make(credentialStatus={"id": "did:e:s", "type": "S"}),
                      make(credentialStatus={"id": "https ://not-a-url/4", "type": "S"})),
    "status id single": (make(credentialStatus={"id": "did:e:s", "type": "S"}),
                         make(credentialStatus={"id": ["did:e:1", "did:e:2"], "type": "S"})),
    "schema type": (make(credentialSchema={"id": "did:e:schemas/1", "type": "JsonSchema"}),
                    make(credentialSchema={"id": "did:e:schemas/1"})),
    "schema id required": (make(credentialSchema=[{"id": "did:e:s/1", "type": "J"}, {"id": "did:e:s/2", "type": "J"}]),
                           make(credentialSchema={"type": "JsonSchema"})),
    "refreshService type": (make(refreshService={"id": "did:e:r/1", "type": "R"}),
                            make(refreshService={"id": "did:e:r/1"})),
    "termsOfUse type": (make(termsOfUse=[{"type": "P"}, {"type": "P", "id": "did:e:t/1"}]),
                        make(termsOfUse={"id": "did:e:t/1"})),
    "evidence type": (make(evidence={"type": "E"}), make(evidence={})),
    "name shape": (make(name=[{"@value": "Dog", "@language": "en"}, {"@value": "Chien", "@language": "fr"}]),
                   make(name={"@value": "Example", "@language": "en", "url": "did:example:credential"})),
    "description shape": (make(description={"@value": "D", "@language": "en", "@direction": "ltr"}),
                          make(description={"@value": "D", "@language": "en", "url": "did:example:credential"})),
    "issuer.name shape": (make(issuer={"id": "did:e:i", "name": "Issuer"}),
                          make(issuer={"id": "did:e:i", "name": {"@value": "I", "url": "did:e:i"}})),
    "issuer.description shape": (make(issuer={"id": "did:e:i", "description": {"@value": "I"}}),
                                 make(issuer={"id": "did:e:i", "description": 7})),
    "relatedResource objects": (make(relatedResource={"id": V2, "digestSRI": SRI}), make(relatedResource=[V2])),
    "relatedResource id": (make(relatedResource=[{"id": V2, "digestMultibase": MB}]),
                           make(relatedResource=[{"digestMultibase": MB}])),
    "relatedResource unique": (make(relatedResource=[{"id": V2, "digestSRI": SRI}, {"id": EX, "digestMultibase": MB}]),
                               make(relatedResource=[{"id": V2, "digestSRI": SRI}, {"id": V2, "digestMultibase": MB}])),
    "relatedResource digest": (make(relatedResource=[{"id": V2, "mediaType": "application/ld+json", "digestSRI": SRI}]),
                               make(relatedResource=[{"id": V2}])),
    "relatedResource SRI form": (make(relatedResource=[{"id": V2, "digestSRI": SRI}]),
                                 make(relatedResource=[{"id": V2, "digestSRI": "sha384-_rCVIV7f-XXT"}])),
}


@pytest.mark.parametrize("rule", RULES)
def test_rule_accepts_good_and_rejects_bad(rule):
    good, bad = RULES[rule]
    assert cs._vc2_data_model_errors(good) == []
    assert cs._vc2_data_model_errors(bad) != []


@pytest.mark.parametrize("rule", ["base context first", "issuer URL", "evidence type", "name shape"])
def test_signing_refuses_a_malformed_vc2(rule):
    svc = CredentialService()
    good, bad = RULES[rule]
    assert "proof" in svc._attach_proof(good, cs.EDDSA_JCS_2022, cs.datetime.now(cs.timezone.utc))
    with pytest.raises(ValueError, match="VC 2.0 data model"):
        svc._attach_proof(bad, cs.EDDSA_JCS_2022, cs.datetime.now(cs.timezone.utc))


@pytest.mark.parametrize("proof_type", [cs.EDDSA_JCS_2022, cs.ED25519_SIGNATURE_2020])
@pytest.mark.parametrize("agent_id", ["a", "attestix:0123456789abcdef", "did:key:z6MkSubject"])
def test_own_vc2_credentials_are_well_formed(agent_id, proof_type):
    svc = CredentialService(status_list_url="https://issuer.example/v1/status-lists/revocation")
    cred = svc.issue_credential(agent_id=agent_id, credential_type="AgentIdentityCredential",
                                issuer_name="", claims={"name": "n"}, proof_type=proof_type)
    assert "error" not in cred, cred
    assert cs._vc2_data_model_errors(cred) == []
    assert cs._vc2_data_model_errors(svc.status_list_credential(proof_type)) == []


def test_vc11_issuance_is_not_validated():
    cred = CredentialService().issue_credential(agent_id="a", credential_type="", issuer_name="", vc_version="1.1")
    assert "error" not in cred and cred["@context"] == cs.VC_CONTEXT
