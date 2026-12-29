# Regulation packs

A regulation pack is a versioned, signed JSON file that maps the items of one regulation, standard or guidance document to the Attestix records that support evidence for them. Each item also says what Attestix cannot do (human or legal work) and whether a lawyer should review it. Packs are data: the EU AI Act rules that 0.6 kept in `compliance_service.py` now live in `attestix/packs/data/eu-ai-act.json`.

Packs record evidence. They never say that a system or an organisation meets a regulation or standard.

## Built-in packs

| Pack | Covers | Binding |
|---|---|---|
| `eu-ai-act` | Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744: provider and deployer articles, Annex IV points, Annex V items | binding |
| `nist-ai-rmf` | NIST AI 100-1 subcategories and NIST AI 600-1 actions where Attestix records apply | voluntary |
| `iso-iec-42001`, `iso-iec-27001` | Clause and control numbers and titles only (no ISO text) | voluntary |
| `uae-cbuae-ai-ml` | CBUAE Guidance Note on AI and ML (11 Feb 2026) | supervisory guidance |
| `difc-dp-regulation-10` | DIFC Data Protection Regulations, Regulation 10 | binding |
| `uae-pdpl` | Federal Decree-Law No. 45 of 2021, articles relevant to AI agents | binding |
| `india-dpdp` | DPDP Act 2023 and DPDP Rules 2025 (the 52-control DPDP evidence kit set) | binding |

## Item fields

`id`, `title`, `citation` (`source`, `ref`, `title`, `verified`, `note`), `obligation` (our own words), `evidence` (record types and fields), `checks` (what a gap report looks for), `attestix_cannot`, `applicability` (`roles`, `risk_classes`, `conditions`, `in_force`, `in_force_note`), `lawyer_review` and `lawyer_note`. Every `citation.source` names an entry in the pack's `sources`, which records the official URL, the SHA-256 of the copy read and how it was checked. A citation marked verified must point at a verified source. ISO citations are marked unverified: the standards were not read.

The Rust core (`attestix_core.regpack`) validates the schema and refuses non-ASCII text, duplicate keys, floats, unknown fields and the word "compliant" in our own text.

## Signatures

Each built-in pack ships with `<id>.json.sig`, a DSSE envelope (payloadType `application/vnd.attestix.regpack+json`) over the pack's canonical bytes, signed by the release key `did:key:z6MkgALTkCTQwjwRubohHKr1uVNTWg2Ssn7DR4C2wpJVcxmm`. Loading a pack checks the signature and refuses an edited pack. To use your own pack, sign it with your instance key (`attestix packs sign my-pack.json`) and trust that key (`--did`, or `ATTESTIX_PACK_TRUSTED_DIDS`).

## Commands

```
attestix packs list
attestix packs show eu-ai-act --item euaia-art73
attestix packs report eu-ai-act --agent attestix:... --role provider --condition provider-outside-eu=no
attestix packs report uae-cbuae-ai-ml --agent attestix:... --condition customer-facing=yes --format json
attestix packs oscal eu-ai-act --output oscal/
attestix packs verify my-pack.json --did did:key:...
```

The MCP tool `regulation_packs` (actions `list`, `show`, `report`) does the same, and `record_eu_ai_act_evidence` writes the Article 9, 72 and 73 records.

## Report statuses

`evidence_present` (every check finds a record), `evidence_missing`, `outside_attestix` (no record can show it: human or legal work), `not_applicable` (role, risk class or a declared condition rules it out). An item whose condition you did not declare is evaluated and flagged `check_applicability`. Items not yet in force are flagged `not_yet_in_force`. Serious incidents past their Article 73 deadline with no report recorded appear under `alerts`.

## OSCAL

`attestix packs oscal` writes an OSCAL 1.2.3 catalog (one control per item, the citation as label, the obligation as statement, Attestix evidence and limits as guidance, sources with hashes in back-matter) and one profile per role. The files are checked with NIST oscal-cli.

## EU AI Act records (Articles 9, 72, 73)

`ComplianceService.record_risk_management`, `record_post_market_monitoring_plan`, `record_incident_procedure`, `record_serious_incident` (sets the report deadline: 10 days for a death, 2 days for a widespread infringement or critical-infrastructure incident, 15 days otherwise, from the time of awareness) and `update_serious_incident`. Records are signed and append-only.

## Corrections in 0.7.0 (EU AI Act)

1. Article 43: Annex III points 2 to 8 route to internal control (Annex VI). Point 1 may use internal control when the provider records that harmonised standards or common specifications are applied in full. The `financial_fraud_detection` and `political_campaign_organization` flags no longer force a notified body; Annex III points 5(b) and 8(b) exclude those uses, so the profile carries a warning.
2. Article 49 registration is listed for high-risk profiles only.
3. Conformity assessment, declaration, training-data and lineage checks apply to high-risk profiles only (they are Article 10, 11 and 43 to 47 duties).
4. The draft declaration carries the 8 Annex V items (`annex_v_items`) and the provider's system version instead of a fixed "0.1.0".
5. High-risk status keys and their checks are otherwise unchanged; Articles 9, 72 and 73 can now be recorded, so a high-risk workflow can be complete.
