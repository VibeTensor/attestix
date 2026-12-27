"""Validate every exported document with the official tools.

Tool locations come from the environment (see crates/attestix-export/scripts/fetch_validators.sh):
  ATTESTIX_OSCAL_CLI      oscal-cli 3.2.0 launcher
  ATTESTIX_OSCAL_SCHEMAS  NIST OSCAL v1.2.3 JSON schema directory
  ATTESTIX_NIST_CATALOGS  directory with the NIST AI RMF 1.0 and SP 800-53 Rev 5 OSCAL catalogs
  ATTESTIX_CYCLONEDX_CLI  cyclonedx-cli 0.33.1 binary
Each test skips when its tool is missing, unless ATTESTIX_REQUIRE_VALIDATORS=1 (CI), where it fails.
"""

import json
import os
import subprocess
from pathlib import Path

import pytest

from tests.unit.test_evidence_export import make_agent

pytest.importorskip("attestix_export")

from attestix.services.evidence_export import CYCLONEDX_FILE, write_documents  # noqa: E402

SCHEMA = {
    "attestix-evidence-catalog.json": "catalog",
    "attestix-profile.json": "profile",
    "attestix-ssp.json": "ssp",
    "attestix-assessment-plan.json": "assessment-plan",
    "attestix-assessment-results.json": "assessment-results",
    "attestix-mapping-airmf-sp80053.json": "mapping",
}


def tool(var: str) -> Path:
    value = os.environ.get(var)
    if not value or not Path(value).exists():
        if os.environ.get("ATTESTIX_REQUIRE_VALIDATORS") == "1":
            pytest.fail(f"{var} is required but not set or missing")
        pytest.skip(f"{var} not set")
    return Path(value)


@pytest.fixture
def oscal_dir(tmp_path):
    write_documents(make_agent(), "oscal", tmp_path / "oscal")
    return tmp_path / "oscal"


@pytest.mark.parametrize("name", sorted(SCHEMA))
def test_oscal_cli_validates(oscal_dir, name):
    cli = tool("ATTESTIX_OSCAL_CLI")
    proc = subprocess.run([str(cli), "validate", "--no-color", str(oscal_dir / name)],
                          capture_output=True, text=True, timeout=300,
                          env={**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "is valid" in proc.stdout + proc.stderr


@pytest.mark.parametrize("name", sorted(SCHEMA))
def test_nist_json_schema_validates(oscal_dir, name):
    schemas = tool("ATTESTIX_OSCAL_SCHEMAS")
    jsonschema = pytest.importorskip("jsonschema")
    regex = pytest.importorskip("regex")  # OSCAL patterns use \p{..} classes that Python re lacks

    def pattern(validator, patrn, instance, schema):
        if validator.is_type(instance, "string") and not regex.search(patrn, instance):
            yield jsonschema.ValidationError(f"{instance!r} does not match {patrn!r}")

    cls = jsonschema.validators.extend(jsonschema.Draft7Validator, {"pattern": pattern})
    schema = json.loads((schemas / f"oscal_{SCHEMA[name]}_schema.json").read_text(encoding="utf-8"))
    doc = json.loads((oscal_dir / name).read_text(encoding="utf-8"))
    errors = [f"{list(e.path)}: {e.message[:200]}" for e in cls(schema).iter_errors(doc)]
    assert not errors, errors[:10]


def _ids(catalog: dict) -> set:
    out = set()

    def walk(node):
        for key in ("groups", "controls"):
            for child in node.get(key, []):
                if key == "controls":
                    out.add(child["id"])
                walk(child)

    walk(catalog["catalog"])
    return out


def test_mapping_targets_exist_in_official_nist_catalogs(oscal_dir):
    cats = tool("ATTESTIX_NIST_CATALOGS")
    known = {
        "airmf": _ids(json.loads((cats / "NIST_AI-RMF_v1_catalog.json").read_text(encoding="utf-8"))),
        "sp53": _ids(json.loads((cats / "NIST_SP-800-53_rev5_catalog.json").read_text(encoding="utf-8"))),
    }
    ours = _ids(json.loads((oscal_dir / "attestix-evidence-catalog.json").read_text(encoding="utf-8")))
    mc = json.loads((oscal_dir / "attestix-mapping-airmf-sp80053.json").read_text())["mapping-collection"]
    seen = 0
    for mapping, kind in zip(mc["mappings"], ("airmf", "sp53")):
        for m in mapping["maps"]:
            assert m["sources"][0]["id-ref"] in ours
            assert m["targets"][0]["id-ref"] in known[kind], m["targets"][0]["id-ref"]
            seen += 1
    assert seen == 23  # 12 AI RMF + 11 SP 800-53 maps


def test_cyclonedx_cli_validates(tmp_path):
    cli = tool("ATTESTIX_CYCLONEDX_CLI")
    out = tmp_path / CYCLONEDX_FILE
    write_documents(make_agent(), "cyclonedx", out)
    proc = subprocess.run([str(cli), "validate", "--input-file", str(out), "--input-format", "json",
                           "--input-version", "v1_7", "--fail-on-errors"],
                          capture_output=True, text=True, timeout=300,
                          env={**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
