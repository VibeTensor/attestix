"""Smoke test for an installed attestix-core wheel: every submodule loads and computes.

Run outside the source tree: python -I crates/attestix-py/smoke.py RECORDS_JSON
"""
import hashlib
import importlib.metadata
import json
import sys

import attestix_core as core
from attestix_core import anchor, export, vc

leaf = b"attestix"
assert core.merkle_root([leaf]) == hashlib.sha256(b"\x00" + leaf).digest()
assert vc.canonicalize('{"b":1,"a":[2,{"d":0,"c":1}]}') == b'{"a":[2,{"c":1,"d":0}],"b":1}'
assert set(anchor.BUILTIN) == {"none", "witness", "rfc3161", "evm"}
assert anchor.legacy_schema_uid().startswith("0x")
records = open(sys.argv[1], encoding="utf-8").read()
assert "attestix-assessment-results.json" in json.loads(export.to_oscal(records))
assert json.loads(export.to_cyclonedx(records))["bomFormat"] == "CycloneDX"
assert core.__version__ == importlib.metadata.version("attestix-core"), core.__version__
print(f"attestix-core {core.__version__} OK on Python {sys.version.split()[0]}")
