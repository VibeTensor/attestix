"""JSON-lines bridge from the KYA-OS conformance runner to the installed Attestix.

One request per line on stdin, {"method", "input"}; one AdapterResult per line on
stdout. The network is stubbed: a did:web fetch returns the vector's document, as
the KYA-OS runner's own fetch does. Every exception maps to a rejection.
"""

import inspect
import json
import os
import sys
import tempfile

os.environ.setdefault("ATTESTIX_DATA_DIR", tempfile.mkdtemp(prefix="attestix-kyaos-"))

import attestix.services.did_service as did_module  # noqa: E402
from attestix.services.credential_service import CredentialService  # noqa: E402
from attestix.services.did_service import DIDService  # noqa: E402

_served = {}
did_module.validate_url_host = lambda host: None
did_module.fetch_json_pinned = lambda url, **kw: (
    (None, _served["doc"]) if _served.get("doc") is not None else ("HTTP 404", None)
)

dids = DIDService()
credentials = CredentialService()
_status_aware = "status_lists" in inspect.signature(credentials.verify_credential_external).parameters


def resolve(value):
    _served["doc"] = value.get("didDocument")
    result = dids.resolve_did(value["did"])
    return not (isinstance(result, dict) and "error" in result)


def verify_status_list(value):
    if _status_aware:
        result = credentials.verify_credential_external(
            value["credential"],
            status_lists=value.get("statusLists"),
            did_documents=value.get("didDocuments"),
            list_issuers=value.get("statusListIssuers"),
            trusted_root_issuer=value.get("trustedRootIssuer"),
            trusted_root_status_list=value.get("trustedRootStatusList"),
        )
    else:
        result = credentials.verify_credential_external(value["credential"])
    return result.get("valid") is True, result


METHODS = {
    "resolveDidKey": resolve,
    "resolveDidWeb": resolve,
    "verifyStatusList": verify_status_list,
}


def handle(request):
    method = METHODS.get(request.get("method"))
    if method is None:
        return {"unsupported": f"no bridge method {request.get('method')}"}
    try:
        out = method(request["input"])
        ok, detail = out if isinstance(out, tuple) else (out, None)
        reply = {"outcome": "pass" if ok else "fail"}
        if detail is not None:
            reply["detail"] = json.dumps(detail.get("checks", detail), default=str)[:400]
        return reply
    except Exception as e:  # fail closed
        return {"outcome": "fail", "detail": f"{type(e).__name__}: {e}"[:400]}


if __name__ == "__main__":
    for line in sys.stdin:
        print(json.dumps(handle(json.loads(line))), flush=True)
