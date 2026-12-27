# attestix-export

Rust core with Python bindings (PyO3, maturin) behind `attestix export --format oscal|cyclonedx`
and the `export_evidence_document` MCP tool. It converts one agent's Attestix records
(`attestix-records/v1`, collected by `attestix/services/evidence_export.py`) into:

- OSCAL 1.2: a catalog of Attestix evidence objectives, profile, minimal SSP, assessment plan,
  assessment results, and a draft mapping-collection to the official NIST AI RMF 1.0 and
  SP 800-53 Rev 5 OSCAL catalogs (all `intersects-with`);
- CycloneDX 1.7: an ML-BOM (agent, models, datasets, attestix) with a CDXA declaration.

Attestix exports evidence in OSCAL/CycloneDX format. Each finding is a machine check over the
records, not a determination of legal conformity or of control effectiveness.

```sh
cargo llvm-cov                                 # Rust tests + coverage
maturin build --release -o dist && pip install dist/attestix_export-*.whl
sh scripts/fetch_validators.sh validators      # pinned oscal-cli, NIST schemas/catalogs, cyclonedx-cli
```

`testdata/records.json` comes from a real Attestix run (`tests/unit/test_evidence_export.py::make_agent`).
