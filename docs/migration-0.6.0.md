# Upgrading to 0.6.0

Attestix 0.6.0 needs Python 3.11 or later and installs one native dependency, `attestix-core` (Rust; wheels for Linux, macOS and Windows on x86_64 and arm64). Pin the version you reviewed: `pip install attestix==0.6.0`.

**Before you upgrade:** new credentials are VC 2.0 (`eddsa-jcs-2022`), which the Attestix JS, Go, Rust, Java and R SDKs cannot verify yet (they reject it). If any of your verifiers uses one of them, issue with `vc_version="1.1"` (section 1).

## 1. Credentials are VC 2.0 by default

New credentials use the W3C VC Data Model 2.0 with an `eddsa-jcs-2022` Data Integrity proof:

| | 0.5.x (now "legacy") | 0.6.0 default |
|---|---|---|
| Dates | `issuanceDate`, `expirationDate` | `validFrom`, `validUntil` |
| Proof | `Ed25519Signature2020` over the credential without `credentialStatus` | `DataIntegrityProof`, `cryptosuite: eddsa-jcs-2022`, over the whole credential |
| Status | `RevocationList2021Status` with a `revoked` flag, not signed | `BitstringStatusListEntry`, signed; the bit lives in a signed list at `GET /v1/status-lists/revocation` |
| Revocation | edits the stored `credentialStatus` | sets the bit in the list (`status_list.json`) |

What to check in your code:

- Code that reads `issuanceDate` or `expirationDate` from new credentials should read `validFrom` and `validUntil` (or both).
- Code that edits `credentialStatus` of a stored credential breaks the VC 2.0 proof. Revoke through `revoke_credential`.
- Verifiers that read only `Ed25519Signature2020`, including the Attestix JS, Go, Rust, Java and R SDKs today, cannot check VC 2.0 credentials. Issue the legacy form for them: `issue_credential(..., vc_version="1.1")`, `"vc_version": "1.1"` in `POST /v1/credentials`, `vc_version="1.1"` in the MCP tool, or `attestix credential --issue --vc-version 1.1`.
- `verify_credential_external` returns `valid: true` with `revocation_status: "unknown"` when it was not given the issuer's status list: revocation was not checked. When revocation matters, fetch the list named in `credentialStatus.statusListCredential` and pass it in `status_lists`.
- A custom `Signer` must implement `sign_bytes` to issue VC 2.0. Without it, keep `vc_version="1.1"`.
- Back up `status_list.json` together with `credentials.json`.

Existing credentials are not changed and keep verifying. Legacy verification has no end date.

Two limits in 0.6.0: a presentation is still signed in the legacy envelope (`Ed25519Signature2020` over the VC 1.1 context), also when it carries VC 2.0 credentials; and a bundle export does not carry the revocation of a VC 2.0 credential revoked on this instance (that bit lives in this instance's status list, which a verifier of the imported copy needs).

## 2. Flat compatibility modules are removed in 0.8.0

`import services`, `from config import ...`, `uvicorn api.main:app` and the other 12 top-level names still work in 0.6.0 and 0.7.0. 0.6.0 warned that they are removed in 0.7.0; the removal moved to 0.8.0. Move to `attestix.<name>` now (see the [namespace migration guide](https://attestix.io/docs/guides/migration-v0.4.0-namespace)). Run your tests with `-W error::DeprecationWarning` to find the imports.

The wheel installs these 14 modules at the top level of site-packages, so they can shadow your own modules with the same name (`config`, `cli`, `main` and the rest): keep your own package names distinct, or import them by package path.

## 3. New commands

| Command | What it does |
|---|---|
| `attestix audit AGENT` | Verifies an agent's action log, its signed checkpoint and, with `--trust`, its anchor receipts. `--export-checkpoint`, `--checkpoint`, `--export-redacted`, `--require-anchor`, `--strict`, `--offline`, `--json` |
| `attestix audit-events` | Verifies the audit event chain and its signed checkpoint; `--checkpoint`, `--export-checkpoint` |
| `attestix anchor -o FILE` | Writes the deployment checkpoint and, if `anchoring.toml` names providers, publishes it; `--status` shows backlog and budgets |
| `attestix attest FILES -o ENVELOPE` | Signs an in-toto statement over exported evidence as a DSSE envelope |
| `attestix export --format oscal\|cyclonedx --agent-id ID` | Writes one agent's records as OSCAL 1.2 or CycloneDX 1.7 evidence documents |
| `attestix disclose AGENT LOG_ID` | One log entry with its inclusion proof, for an auditor |

Anchoring is optional. With no `anchoring.toml` the provider is `none` and nothing leaves the host. The EVM provider uses `calldata` mode unless you choose `contract` or `eas`.

## 4. Settings

- `ATTESTIX_STORAGE` other than `file` and `ATTESTIX_SIGNER` other than `inprocess` stop startup, as since 0.5.2.
- New: `ATTESTIX_LOG_PRIVATE=1` (encrypted private action log), `ATTESTIX_LOG_REDACT=0` and `ATTESTIX_LOG_REDACT_PATTERNS` (redaction of secrets and personal data in log summaries, on by default).
- `ATTESTIX_STATUS_LIST_URL` (0.6.1): set it to an absolute https URL that outside verifiers can fetch, such as `https://attestix.example.com/v1/status-lists/revocation`. Set but empty is now treated as unset, so the localhost default and its warning apply. A relative value or one with whitespace still works in 0.6.1, including for credentials 0.6.0 issued with it, but logs a warning at startup, and 0.7.0 will refuse it.

## 5. Data files and backups

Appends (action log, audit events, credentials) go to `<name>.json.journal` beside each JSON file and are folded into the JSON file every 4,096 lines. Tools that read the JSON files directly see only the folded part.

Back up `<name>.json.journal` and `.log_keys.json` (the private log keys) together with the JSON files. Do not run 0.5.x on a 0.6.0 data directory: 0.5.x does not read the journals, and there is no command that folds them for it. `erase_payloads` and `purge_agent_data` delete a private log key from the live store only; erase it from your backups as well. A purged private log keeps its entries, with the agent id, so it still verifies; only the key and ciphertexts are deleted.

A checkpoint stored next to a log stops a cut of the log. It cannot stop a rollback of the log and its checkpoint together to an earlier consistent state: cutting a journal at a line boundary, deleting it, or restoring a `.json.bak` copy all still verify. Only a checkpoint kept off the host (`attestix audit --export-checkpoint`, or anchoring) detects that. `log_action` refuses to write to a log that fails its checkpoint; restore the log and its checkpoint from a backup.

Revocation lists for VC 2.0 are served at `GET /v1/status-lists/revocation`; set `ATTESTIX_STATUS_LIST_URL` to the public URL of that route before issuing, because the URL is written into every credential. The default points at localhost, so outside verifiers cannot reach it; while it is unset, the REST API warns at start and every VC 2.0 issuance logs a warning (0.7.0 will refuse to issue). Each credential keeps the URL it was issued with: after a change it stays revocable, and you can route the earlier URL to `GET /v1/status-lists/revocation?url=<earlier URL>` so outside verifiers can still check it.

## 6. Docker

The image builds `attestix-core` from the same source and starts `attestix.api.main:app`. Keys and records stay in `/data`; mount a volume there.
