# Changelog

All notable changes to Attestix are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.7.0] - 2027-01-01

Upgrading from 0.6: see `docs/migration-0.7.0.md` (attestix-core 0.2.0 first; back up `attestix.journal` and `attestix.journal.base` with the JSON files; no downgrade; new gating variables).

Needs attestix-core 0.2.0 (new Rust functions with Python bindings).

### Cryptography (dated note, 1 January 2027)
- NIST deprecated Ed25519 and P-256 signatures on 30 December 2026. Under NIST guidance, new signatures with them are disallowed from 1 January 2028; verifying signatures made before then stays allowed as legacy use. Attestix 0.7.0 still signs with Ed25519 by default. It adds optional ML-DSA-65 (FIPS 204) key providers through the Rust core, and two Attestix-specific hybrid signatures (`attestix-hybrid-EdDSA+ML-DSA-65-v1`, `attestix-hybrid-ES256+ML-DSA-65-v1`), which are not the IETF composite format. The ML-DSA implementation in attestix-core (the RustCrypto `ml-dsa` crate 0.1.3) has not been independently audited. Planned: an opt-in `nist-2027` warning profile in 0.7.1, and ML-DSA-65 as the default for new keys in 0.8.0. See `docs/keys.md`.
- The `[pqc]` extra is EXPERIMENTAL. It installs `dilithium-py`, whose authors state it must not be used for cryptographic applications; `attestix.auth.pqc` now emits an `ExperimentalCryptoWarning` on first use. Do not use it to protect real data; use the ML-DSA-65 key providers instead.
- Withdrawn: the 0.4.1 notes said hybrid attestations "stay verifiable after a quantum break". That overstated what shipped (an unaudited or educational implementation, and no trusted time evidence), and Attestix makes no such claim. The 0.4.1 entries below are left as written.

### Added
- Pre-action check (`attestix.services.policy_service.PolicyService`): `before_action` and `after_action` answer `allow`, `deny` or `ask` before a tool or MCP call runs, in the OpenID AuthZEN 1.0 request and response shape. `ask` follows the AuthZEN Access Request and Approval Profile draft. Engines: built-in rules, OPA and Cedar (`policy_engines`); any error or timeout denies, and an erroring Cedar `forbid` denies. Record-only is the default: every call is evaluated and recorded, and nothing is blocked. Enforcement is one setting, per instance (`ATTESTIX_POLICY_MODE=enforce` or `mode="enforce"`) or per policy (`"mode": "enforce"`). When enforcing, the check fails closed. A decision record that cannot be written refuses the call in both modes, with an error naming the storage failure, a log line and a `record_write_failed` counter (`GET /v1/policy/metrics`). The opt-out `ATTESTIX_POLICY_ALLOW_UNRECORDED=1` (off by default) lets record-only calls run unrecorded. See `docs/pre-action-check.md`.
- Decision records: signed, hash-chained JSON Lines (`attestix-decision/v1`, schema in `spec/decision/v1`) with the engine, version, policy digest, input and argument digests, result, time, single-use id, parties, chain and revocation status. The decision is written before the call, and the call is refused if that write fails (in both modes). Effect records `committed`, `not_run` or `unknown` follow, once each. Offline check: `attestix authz verify-log`.
- Single-use approvals bound to the exact call (subject, action, resource, SHA-256 of the RFC 8785 arguments), with expiry, consumed atomically. Replay, changed arguments, an untrusted approver and parallel use are refused.
- Delegation v2 (`attestix.services.chain_delegation`, `attestix-dlg+jwt`). Each hop is signed by the delegator's own key (Ed25519 or P-256). Capabilities are structured in the AuthZEN shape. A constraint set (`max_amount`, `payees`, `not_after`, `purpose`, `budget`) must narrow at every hop and is checked against the call downstream. The RFC 8693 `sub`/`act` actor chain is carried. Revocation of a hop reaches its children. A verifier with only the root principal's key in its trust file checks the chain offline. A chain is a flat list of hops joined by `~`, each naming its parent by SHA-256 (`prv`), so size grows linearly (about 1 KB per hop, 52 KB at 50 hops, against 1.15 MB at 20 hops when parents were nested) and verify time per hop stays flat (about 0.08 ms). Up to 64 hops. 34 cross-SDK vectors in `spec/delegation/v2`. See `docs/delegation-v2.md`.
- Roles (principal, agent, operator, witness, verifier, issuer) are recorded in each new record; `docs/roles.md` says how each checks offline.
- Action log entry v2: optional signed `grant`, `principal`, `tool`, `args_digest`, `result_digest`, `decision`, `trace_id`, `span_id` and `parent_entry`, plus namespaced action types such as `tool.call`. v1 entries are unchanged.
- Decision log index and fsync after the lock: the check reads only new records and stays write-before-call. A call with a 3,100-record log went from 72 ms to 9 ms p50, and REST evaluation from 62 to 158 req/s on the VM. `log_actions="background"` (opt-in; the default stays synchronous) moves the action log entry v2 off the caller's path. Queued entries are lost on a crash; the signed effect record is not.
- Runtime enforcement: with enforcement on (or a policy file), the Attestix MCP server's tools, every REST route and every CLI command pass the pre-action check first. `attestix guard-proxy` (MCP Guard) puts the same check in front of any other MCP server, stdio or streamable HTTP. Approvals can be handed over per surface (`submit_approval`, `POST /v1/policy/approvals`, `attestix authz submit-approval`, `PolicyService.add_approval`). The rule engine gains `unless` (exceptions to a rule), which carries Pro's allow-exceptions.
- Human-facing alerts. Every deny, ask and refused replay fires sinks the model cannot edit: stderr or log, a file, an HMAC-signed webhook, and Telegram and Slack (rate-limited, no call arguments, secrets only from their own variables) (`ATTESTIX_ALERT_SINKS`). `attestix decisions summary` and `tail` show the calls that did not run, per session, from the verified log. Integrations can append a fixed, non-model notice to the final output (`append_notice=True`, off by default). Pro shows a Claude Code `systemMessage`. Motivated by a full agent run in which the model hid an injected, refused call from the user.
- Surfaces: six MCP tools, `POST /access/v1/evaluation` and four other routes, the `attestix authz` and `attestix chain` CLI groups, and `guard=` on the LangChain, OpenAI Agents and CrewAI integrations.
- attestix-core 0.2.0: `chain_verify`, `chain_check_call`, `cst_problem`, `jcs_digest`, `decision_signing_bytes`, `decision_record_hash`, `decision_log_verify`, `approval_verify`; ES256 (P-256, low S) beside Ed25519 for the new formats; cargo-fuzz targets in `fuzz/`.

### Storage (0.7.0, see docs/storage.md)
- `ATTESTIX_STORAGE` is real: `file` (default, 0.6 on-disk format unchanged), `sqlite`, `postgres`, `s3`, `azure`, `gcs`, `memory`, with `ATTESTIX_STORAGE_URL` or `[storage]` in attestix.toml. Credentials only as `env:` references; literal passwords in any URL form are refused and redacted.
- Every service goes through one repository contract: record-level writes (no whole-document rewrites on the write path), compare-and-set appends so two hosts cannot fork a hash chain, cursor scans, erasure. SQLite and Postgres store one row per record; Postgres enforces tenant scope with forced row-level security for a NOBYPASSRLS role and supports TLS (`verify-full`). Object stores use conditional writes and refuse endpoints without them unless `single_writer = true`.
- `attestix migrate --from A --to B` copies every record unchanged, refuses a non-empty destination, verifies digests, chain heads, checkpoints and signatures, and never changes the source.
- Performance: verify reads only what it needs without the global lock; a log append is one durable record with one fsync, taken outside the lock; appends keep an incremental Merkle state instead of rescanning the log, so append cost stays flat to 1e6 entries on SQLite and Postgres.

### Keys (0.7.0, see docs/keys.md)
- One KeyProvider contract (Rust crate `attestix-keys`, Python `attestix.signing`) behind every signature, delegation included; no service holds a private key. Providers: local encrypted files, HashiCorp Vault Transit, PKCS#11, Azure Key Vault, AWS KMS, GCP Cloud KMS, chosen per purpose (`log`, `delegation`, `credentials`, `anchoring`) with `ATTESTIX_SIGNER[_PURPOSE]` or `[keys]` in attestix.toml. Unknown or unreachable providers fail; nothing falls back. With no configuration every purpose keeps the one 0.6 key.
- ES256 (P-256) next to EdDSA in did:key, JSON signatures, delegation JWS, checkpoints and DSSE; VC 2.0 credentials use `ecdsa-jcs-2019` with an ES256 key. Records signed with anything but EdDSA carry `alg`; EdDSA output is unchanged.
- Opt-in ML-DSA-65 (`alg` `ML-DSA-65`) and hybrid signing per purpose (`attestix-hybrid-EdDSA+ML-DSA-65-v1`, `attestix-hybrid-ES256+ML-DSA-65-v1`, Attestix-only labels: not the IETF composite format); both halves must verify. A verifier without post-quantum support reports such records as unsupported, never valid. The ML-DSA implementation (RustCrypto `ml-dsa`) has not been independently audited.
- Signed key history with `attestix keys show|upgrade|rotate|history`: rotation and provider changes keep old records valid; out-of-window, wrong-purpose or tampered-history keys are refused.
- Key files: v2 format (Argon2id with a random salt, XChaCha20-Poly1305); the 0.6 formats still load. Agent keys in `.keypairs.json` use the same envelope when a key password is set.
- did:x509 resolution against the verifier's own roots.
- `ATTESTIX_SIGNER` is no longer refused at startup; an unknown value fails when a signer is selected.
- `spec/verify/v1.1`: conformance vectors for the experimental post-quantum suites, now also checked by the Rust core.

### Anchoring (0.7.0, see docs/anchoring-erc4337.md)
- Optional ERC-4337 provider (cargo feature `erc4337`, off in the published wheel): EntryPoint v0.7, SimpleAccount, ERC-7677 paymaster, bundler and paymaster URLs as configuration. It writes ordinary EVM contract-mode receipts, so the generic EVM verifier checks them and removing the provider breaks no receipt. Tested on local infrastructure only; no mainnet.
- EVM contract mode: the attester is the `Anchored` event's sender, not the transaction sender (needed for smart accounts; 0.6 receipts still verify).

### Regulation packs (0.7.0)
- Regulation packs (`attestix.packs`): versioned, signed JSON files mapping the EU AI Act (with Regulation (EU) 2026/1744), NIST AI RMF 1.0 and the GenAI profile, ISO/IEC 42001 and 27001 (numbers and titles only), the CBUAE AI and ML guidance note, DIFC Regulation 10, the UAE PDPL and India DPDP to the records that support evidence for each item. Schema checks and DSSE signature checks run in the Rust core (`attestix_core.regpack`, attestix-core 0.2.0). See `docs/regulation-packs.md`.
- `attestix packs list/show/report/verify/sign/oscal`, MCP tools `regulation_packs` and `record_eu_ai_act_evidence`, and OSCAL 1.2.3 catalog and profile export per pack.
- `eu-ai-act` pack 1.1.0 flags Article 9 and the 12 Annex IV items for legal review (lawyer_review), as the claims most central to high-risk systems.
- Records for EU AI Act Article 9 (risk management), Article 72 (post-market monitoring plan) and Article 73 (incident procedure, serious incidents with report deadlines and overdue alerts).

### Security (independent review of the integrated branch)
- Several replicas: on Postgres and object storage the pre-action check keeps one shared ledger (decision chain, single-use approvals with a unique index, budget rows updated conditionally, approvals, revocations, effect keys) in the database or bucket, so replicas on several hosts share approvals and budgets; file and SQLite stay single-host and say so in the log (`docs/storage.md`, Deployment). The ledger keeps one decision chain per tenant, or per agent or session (`chain_scope`), so writers of different chains do not wait for each other (with the defaults, 8 callers in 3 containers on one Postgres in the test setup: about 230 checks per second with `chain_scope="agent"` and about 110 with the default `tenant` scope; the per-tenant action log is the limit, and `docs/storage.md` gives the figures for each `log_actions` setting); approvals and budgets stay atomic per tenant, and a signed tenant checkpoint lets a reviewer prove no record was dropped or reordered. Object storage that cannot prove conditional writes refuses to start, also in `single_writer` mode unless `ATTESTIX_POLICY_SINGLE_WRITER=1`, which then refuses a second writer it can see. On Postgres each write attempt is one transaction on a connection of its own holding transaction-scoped advisory locks (no session locks across pooled connections, so threaded replicas neither deadlock nor stall), lock keys include the database and schema, and the action-log entry is written in the effect's transaction. Decision records name the newest tenant checkpoint their writer knew; a local witness file, anchor ticks and `verify_log(expected_checkpoint=...)` detect a deleted checkpoint. The object-store ledger rolls into sealed segment objects. Throughput per setting is in `docs/storage.md`. GCS is experimental (no emulator enforces its conditional writes).
- Decision log, approvals, revocations and budgets are locked with an OS file lock on the log's directory whatever the storage backend; before, only the file backend serialised them, so on SQLite, Postgres, object storage and memory one approval could allow several calls, a budget could be overspent and concurrent appends forked the log.
- CrewAI hook fails closed: any error (a signer or KMS outage, a storage failure) blocks the tool instead of reaching CrewAI, which swallows hook exceptions. Any failure to write the decision record now refuses the call on every surface.
- Rule conditions compare JSON types strictly (`"true"` no longer dodges a deny on `true`); MCP Guard validates arguments against the upstream `inputSchema` and CrewAI against the tool's `args_schema` before the check.
- Disclosures and redacted exports of a hybrid log key require both signatures, like the action-log verifier.
- Effects are bound to the decision with a per-decision `effect_token`; REST and MCP verify surfaces list counts, not pending ids.
- The CLI gate is skipped only when Click really prints help (`--help` as an option value no longer bypasses it).
- MCP Guard passes the upstream only the SDK's default environment plus `--env` names, never `ATTESTIX_` secrets.
- Alert text in Slack and Telegram is escaped and kept to one line per field; webhook and Slack sinks need https (http only to localhost).
- Outbound calls to operator-configured URLs (OPA, webhook, Slack and Telegram sinks) pass one check right before the request: https, or http only to localhost; `file:` and every other scheme are refused, and a timeout is required. The OPA engine now refuses plain http to another host: use https, or OPA as a localhost sidecar.
- REST clients get fixed error text: exception details (checkpoint and key-history errors, status-list check errors, sealed-segment errors, refused effects, outbound fetch errors) go to the server log only.
- An anchor tick that cannot read the policy ledger's checkpoint heads now fails, instead of leaving the heads out of the tick (which would stop it pinning them).
- File backend: a lost `attestix.journal.base` no longer hides new writes; the directory is fsynced between the base rename and the WAL unlink.

### Changed
- The 14 top-level compatibility modules (`api`, `audit`, `auth`, `blockchain`, `cli`, `config`, `errors`, `idempotency`, `main`, `services`, `signing`, `storage`, `tenancy`, `tools`) stay in 0.7.0 so existing users do not break. Their DeprecationWarning, README and the 0.6 upgrade notes now say they will be removed in 0.8.0 (0.6.0 announced 0.7.0). Import from `attestix.*`.
- Delegation verification fails closed on unknown revocation status, as the 0.6.1 notes announced: `verify_delegation` and `receiver_checks.check_chain` default to `on_unknown_revocation="refuse"`, so a chain with a token this store has no record of is invalid (`revocation_status_indeterminate`), on the MCP tool and the REST route too, and creating a child of such a token is refused. Opt-out for offline or legacy deployments: `on_unknown_revocation="accept"`, or `ATTESTIX_ON_UNKNOWN_REVOCATION=accept` where no argument can be passed. An unrecognised value fails closed. The SDK verifiers have no revocation store and are unchanged.
- `attestix-core` requirement raised to `>=0.2.0,<0.3.0`.
- `python-dotenv>=1.2.2` (PYSEC-2026-2270 is in `set_key`/`unset_key`, which Attestix does not call; the floor keeps installs off the affected versions).
- `crewai` extra: `>=1.15,<2` (the gate needs `crewai.hooks`); `hypothesis` and `jsonschema` in the dev extra and the CI lock.
- EU AI Act gap checks, obligation lists, Article 43 routes and Annex III labels are read from the signed `eu-ai-act` pack instead of code.
- Corrections: Annex III points 5(b) and 8(b) exclusions warn instead of forcing a notified body; point 1 may use internal control when harmonised standards are applied in full; Article 49 registration and the conformity, declaration, training-data and lineage checks apply to high-risk profiles only; the draft declaration lists the 8 Annex V items and the recorded system version.

### attestix-core 0.2.0
The native wheel; `attestix` 0.7.0 needs `attestix-core>=0.2.0,<0.3.0`, so install or upgrade it first.
- Pre-action check and delegation v2 in Rust: `chain_verify`, `chain_check_call`, `cst_problem`, `jcs_digest`, `decision_signing_bytes`, `decision_record_hash`, `decision_log_verify` (now also accepts the `cp` checkpoint reference of shared-ledger records) and `approval_verify`, with ES256 beside Ed25519.
- `attestix_core.storage`: the SQLite and Postgres repositories (row-level tenant isolation on Postgres, TLS with full verification), locked sections and named locks on dedicated connections, advisory-lock keys that include the database and schema, a lazy connection pool and prepared statements; and the S3, Azure Blob and GCS object store client with conditional writes.
- `attestix_core.keys` (KeyProvider: local files, Vault Transit, PKCS#11, Azure Key Vault, AWS KMS, GCP Cloud KMS; ES256, opt-in ML-DSA-65 and hybrid signing) and `attestix_core.regpack` (regulation pack schema and DSSE checks).
- The ERC-4337 anchoring provider is a cargo feature, off in the published wheel.
- Dependencies: `tiny_http` 0.12.2 in the witness server (RUSTSEC-2026-0729 / CVE-2026-66753, RUSTSEC-2026-0730 / CVE-2026-66752; also shipped alone as attestix-core 0.1.3); `p256` and `k256` 0.14, so `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387, timing variability) is no longer in the build; `cargo audit` passes with no ignored advisories.

## attestix-core 0.1.3 - 2027-01-01

Patch release of the native wheel only. `attestix` 0.6.x needs `attestix-core>=0.1.1,<0.2.0`, so `pip install -U attestix-core` picks it up; nothing else changes.

### Security
- `tiny_http` 0.12.0 to 0.12.2 in the witness server (`attestix_core.anchor.witness_serve`, `attestix-witness serve`): RUSTSEC-2026-0730 / CVE-2026-66752 (Transfer-Encoding ignored, so a request could be smuggled past a proxy that frames by Content-Length) and RUSTSEC-2026-0729 / CVE-2026-66753 (CR and LF accepted in header values; the witness copies no request header into a response). Only a witness that serves behind such a proxy was exposed; a smuggled request still cannot get a forged checkpoint cosigned (the log signature and the consistency proof are checked).

## [0.6.1] - 2026-12-29

Patch release. Security fixes are described in the advisories published with the release.

### Security
- Ed25519: every Python verify path except the delegation fallback, which only ever checks the server's own key, applies one strict policy (the one the Rust core and the VC 2.0 suite already used). Small-order and non-canonical public keys and signatures are refused, and `did_key_to_public_key` refuses small-order and non-canonical did:key values.
- VC 2.0 credentials: issuance refuses integers outside plus or minus (2^53 - 1) (the I-JSON range that the JCS form assumes), and verification reports such a credential as invalid (`checks.integers_in_range`). Encode larger numbers as strings.
- `attestix audit --trust FILE` takes the anchor verify policy only from the verifier: the trust file's optional `[verify]` table (`policy`, `at_least`, `require`, `interval`) or the new flags `--policy`, `--at-least`, `--require` and `--interval`. The audited data directory's `[verify]` table is not read, and the report says where the policy came from. Without an interval the STALE check uses 1 hour, so set one if you anchor less often.
- Anchoring plugins (`attestix.anchor_providers`) go through the same native receipt checks as the built-in providers before the plugin is asked. A plugin runs only when the verifier's trust file names it, and duplicate or reserved names are refused. `verify` now receives the checkpoint digest, the same value `publish` receives. Plugin receipts stored by 0.6.0 must be republished.
- `verify_delegation(..., on_unknown_revocation="refuse")` refuses a chain with a token this store has no record of. The result reports `chain_revocation_status` for the whole chain. The default stays `"accept"` until 0.7.0.
- Audit events erased by `purge_agent_data` are bound to a chained `audit.erase` record. `AuditEventEmitter.verify` reports `erased_unbound`, and `require_bound_erasure=True` (CLI `attestix audit-events --strict`) fails on unbound erased events. Events erased by 0.6.0 are reported as unbound, not invalid.

### Added
- `verify_delegation` returns `root_principal` and `lineage` from the signed chain; `expected_root` refuses a chain rooted elsewhere.
- `attestix.services.receiver_checks.check_chain` (receiver-side chain checks) and `attestix.auth.jcs` (RFC 8785 bytes beside the Attestix signing form; what Attestix signs does not change).

### Changed
- `verify_credential_external` verifies a VC 2.0 credential with an eddsa-jcs-2022 proof and no `credentialStatus` (revocation `unknown`); it used to report it invalid. A new check, `data_model_valid`, reports VC 2.0 data-model problems.
- VC 2.0 issuance refuses a credential that breaks the VC 2.0 data model (contexts, types, URL-shaped ids and issuer, credentialSubject, date forms, typed status and schema entries) with the usual error. Credentials Attestix builds itself are unchanged for string issuer names and subject ids and any status list URL.
- `verify_presentation` accepts the VC 2.0 presentation shapes (type as a string, holder as an object, one credential object, several subjects), checks the presentation type exactly, and refuses a presentation without a base context.
- A child delegation's `exp` is clamped to its parent's at issuance; verification of existing tokens is unchanged.
- The CrewAI adapter records a SHA-256 of task inputs unless `store_inputs=True`.
- `verify_redacted_export` reports `count_and_order` instead of `verified`, because a redacted export cannot bind the row fields it keeps; it reports `missing` when rows are marked as checkpointed and the checkpoint is gone.
- The `attestix-core` recovery dispatch accepts only a numeric run id.

### Fixed
- `ATTESTIX_STATUS_LIST_URL` set but empty is treated as unset (the default URL and its warning). A value that is not an absolute URL without whitespace, such as a relative path or a URL with a space, logs one warning at startup and keeps working as in 0.6.0: VC 2.0 issuance and verification of the credentials issued with it no longer fail (0.7.0 will refuse such a value). Set an absolute https URL; see `docs/migration-0.6.0.md` section 4.
- Releases of `attestix` are uploaded through PyPI Trusted Publishing with PEP 740 attestations, as `attestix-core` already is. 0.6.0 and earlier have GitHub build provenance (`gh attestation verify`) but no PyPI attestations.
- `attestix-witness keygen` works on Linux; it no longer reads a state file. An empty state file is still refused when the witness serves.
- `attestix audit --json` writes the files asked for with `--export-checkpoint` and `--export-redacted`, and lists them under `exports` in the JSON output.
- `attestix audit --require-anchor` now requires the newest anchor tick (the current checkpoint) to have a receipt that verifies under the verify policy; verified coverage from an older tick alone exits 3 and is reported. Correction to the 0.6.0 "Limit" note: a rollback of the log together with its checkpoint is shown by an exported checkpoint (`--export-checkpoint`, then `--checkpoint`) or a witness's own state, not by a timestamp authority or a chain anchor.

### attestix-core 0.1.2
The native wheel. `attestix` still needs `attestix-core>=0.1.1,<0.2.0`.
- VC 2.0 verification in the Rust core refuses integers outside plus or minus (2^53 - 1).
- `attestix-witness keygen` makes a key without reading a state file.
- Decoding a did:key, a DID document key (`publicKeyMultibase` or `publicKeyJwk`), a checkpoint signer key or a witness key refuses small-order and non-canonically encoded Ed25519 public keys with an error.
- The RFC 3161 tests check the message imprint, digest and signature against fixed tokens.
- `cargo test` lists the anchoring conformance tests that skip without the test infrastructure.
- Witness cosignatures and log checkpoint signatures verify with `verify_strict` and the key policy.

## [0.6.0] - 2026-12-29

Minor release. Read "Changed" before upgrading; the migration notes are in `docs/migration-0.6.0.md`. Needs the native `attestix-core` 0.1.1 (Rust, one abi3 wheel per platform for Python 3.11 and later), which is published to PyPI first.

### Changed
- **Credentials are VC 2.0 by default.** `issue_credential`, `POST /v1/credentials`, the MCP tool `issue_credential` and `attestix credential --issue` now issue VC Data Model 2.0 credentials (`validFrom`, `validUntil`) with a `DataIntegrityProof` (`eddsa-jcs-2022`) over the whole credential, including a signed `BitstringStatusListEntry`. The earlier VC 1.1 form with an `Ed25519Signature2020` proof is now the legacy suite: issue it with `vc_version="1.1"` (`--vc-version 1.1`), for example for verifiers that read only that suite, such as the Attestix JS, Go, Rust, Java and R SDKs today. Credentials of both suites keep verifying; there is no end date for legacy verification.
- Revocation of a VC 2.0 credential sets its bit in this instance's signed status list, served without authentication at `GET /v1/status-lists/revocation`. Set `ATTESTIX_STATUS_LIST_URL` to its public URL before issuing: while it is unset, the REST API warns at start and each VC 2.0 issuance logs a warning (0.7.0 will refuse). List state lives in a new data file, `status_list.json`, next to `credentials.json`; back up both. A credential keeps the list URL it was issued with: after `ATTESTIX_STATUS_LIST_URL` changes it stays revocable, and `GET /v1/status-lists/revocation?url=<earlier URL>` serves the list for an earlier URL.
- The 14 deprecated flat compatibility modules (`cli`, `config`, `errors`, `main`, `api`, `audit`, `auth`, `blockchain`, `idempotency`, `services`, `signing`, `storage`, `tenancy`, `tools`) are still installed in 0.6.0 and now name the removal release in their `DeprecationWarning`: they are removed in 0.7.0, because generic top-level names such as `cli` and `config` clash with other projects' modules. Import from `attestix.<name>`; the `attestix` command and every `attestix.*` import are unchanged.
- `attestix-core` is a required dependency: one wheel holds the Merkle and checkpoint code, DSSE, anchoring, the VC 2.0 suite and the OSCAL/CycloneDX converter. Wheels: Linux x86_64 and aarch64 (manylinux and musllinux), macOS x86_64 and arm64, Windows x86_64 and arm64. Other platforms build it from the sdist with a Rust toolchain.
- The Docker image builds `attestix-core` from the same checkout and starts `attestix.api.main:app` (was the deprecated `api.main:app`).
- **Log appends are appends.** The action log, the audit event chain and credential issuance no longer rewrite their whole JSON file on every entry (each append was O(N) in bytes and fsynced the full file). A change is now one fsynced JSON line in `<file>.json.journal` next to the file; reads apply the journal, and after 4,096 lines it is folded back into the JSON file. A line cut short by a crash was never acknowledged and is dropped; a damaged whole line is reported, not skipped. Back up the `.journal` files together with the JSON files. An action-log append also verifies the agent's stored checkpoint, so its cost grows with the length of that agent's log (about 5.7 ms at 2,000 entries on a 2-vCPU sandbox). `purge_agent_data` folds the journal in before erasing, so no copy is left in it. Do not run 0.5.x on a 0.6.0 data directory: it does not read the journals.
- Faster delegation chain verification: each token is decoded and checked once per call and the store is read once. Offline credential verification no longer copies the credential store (its speed is unchanged in the release benchmark). The Attestix canonical JSON form and the Ed25519 check run in the Rust core, byte-identical to the Python form, which remains the fallback; a signature the Rust check refuses is rechecked by the Python path, so no signature verdict changes.
- `ATTESTIX_STORAGE` other than `file` and `ATTESTIX_SIGNER` other than `inprocess` still stop startup with an error, as in 0.5.2.

### Security
- Action log: every `log_action` signs a checkpoint (entry count and RFC 9162 Merkle root of the agent's log). `verify_audit_trail` and `attestix audit` now report a log with its newest entries removed, which the hash chain alone could not show. `log_action` checks the stored checkpoint before it writes and refuses to extend a log that fails it, so the next entry never signs a cut log into validity. Logs written by earlier versions still verify and report checkpoint status `none`.
- `attestix audit --export-checkpoint FILE` writes the latest checkpoint for keeping off the host; `--checkpoint FILE` verifies against such a copy.
- Limit: a checkpoint stored on the host cannot show a rollback of a log together with its checkpoint to an earlier consistent state (for example cutting `<file>.json.journal` at a line boundary, deleting it, or restoring the `.json.bak` copy); only a checkpoint kept off the host (`--export-checkpoint`, a witness, a timestamp authority or a chain anchor) detects it.
- Audit event chain (`audit.json`): every event signs a checkpoint of its tenant chain (O(log n) per event), with the service's signer. `AuditEventEmitter.verify` and `attestix audit-events [--checkpoint FILE] [--export-checkpoint FILE]` report a chain cut short. A checkpointed chain whose stored checkpoint is removed reports `missing`, and later events do not sign a new one over it; a checkpoint write lost in a crash is rebuilt from the chain on the next event, and only if the stored checkpoint still verifies.
- `purge_agent_data` keeps the logs verifiable: a private action log is erased by deleting the agent's key and ciphertexts (its entries and checkpoint stay), and the agent's audit events are reduced to their links (event id, tenant, previous and chain hash). Deleting them used to break the event chain for every later event. Logs with free text in clear are still deleted; ids of revoked credentials and delegations are still kept.
- Action log: secrets and personal data (keys, tokens, passwords, emails, phone, card, Aadhaar and PAN numbers, IP addresses) in `input_summary`, `output_summary` and `decision_rationale` are redacted before they are written. `ATTESTIX_LOG_REDACT_PATTERNS` adds patterns; `ATTESTIX_LOG_REDACT=0` turns it off.
- VC 2.0 credentials apply the same 60-second not-before tolerance to `validFrom` and `issuanceDate` as every other not-before check.

### Added (privacy)
- Private action log (`ATTESTIX_LOG_PRIVATE=1`): the free text and exact time are encrypted at rest under a per-agent key; the entry keeps a salted commitment and a 15-minute time bucket. `erase_payloads(agent_id)` deletes the key and ciphertexts; the chain and checkpoints still verify. The REST response of `POST /v1/provenance/actions` does not echo the private payload, so the idempotency store keeps no plaintext.
- `attestix disclose AGENT LOG_ID`: one entry with its inclusion proof for an auditor; `attestix audit --export-redacted FILE`: structure, commitments and chain hashes without free text.

### Added (anchoring)
- Anchoring is optional and off by default (provider `none`: nothing leaves the host). `attestix anchor -o FILE` writes one C2SP signed-note checkpoint of the deployment log, whose leaves are the salted tick roots (one per tick, so the published size counts ticks, not activity); each receipt carries an inclusion proof. Meant to run on a fixed schedule.
- Providers, configured in `anchoring.toml`: `witness` (C2SP tlog-witness, with consistency proofs between checkpoints), `rfc3161` (a timestamp authority you choose) and `evm` (any EVM chain; `calldata` mode by default, `contract` and `eas` modes on request). Keys are your own (`azurekv://` or, on test chains only, a key file); daily anchor and fee budgets; a journal so a retry never sends a second transaction. Old `anchors.json` EAS entries still verify, read-only.
- `attestix anchor --status` shows backlog, budget use and the last success per provider. `attestix audit` verifies receipts with your trust file (`--trust`, `--offline`, `--require-anchor`, `--strict`); verification needs only the receipt and the trust file, not the service that wrote the record. Witness and RFC 3161 receipts verify offline; EVM receipts need an RPC endpoint.
- `--chain` keeps the legacy EAS path; the checkpoint file is now written before any provider runs.

### Added
- `attestix export --format oscal|cyclonedx --agent-id ID` and the MCP tool `export_evidence_document` export one agent's records as evidence in OSCAL 1.2 format (catalog of Attestix evidence objectives, profile, SSP, assessment plan, assessment results, draft mapping to the NIST AI RMF 1.0 and SP 800-53 Rev 5 OSCAL catalogs) or CycloneDX 1.7 format (ML-BOM with a CDXA declaration), checked with NIST oscal-cli, the NIST OSCAL schemas and the CycloneDX CLI in CI. Findings are evidence checks, not a conformity determination; the NIST mapping is a draft that NIST has not reviewed. The bundle export (`--format` default) is unchanged.
- `attestix attest FILES -o ENVELOPE`: an in-toto Statement v1 over exported evidence, signed with the instance key as a DSSE envelope.
- `verify_credential_external` checks VC 2.0 credentials against status lists, DID documents and list keepers the caller supplies (`status_lists`, `did_documents`, `list_issuers`); nothing is fetched over the network. `valid: true` with `revocation_status: "unknown"` means revocation was not checked (no list for the credential was supplied). The `eddsa-jcs-2022` proofs reproduce the W3C vc-di-eddsa test vector.
- `conformance/kya-os`: runs the DIF KYA-OS 1.18.0 vectors against Attestix, with the results and every miss in `RESULTS.md`. Attestix is not KYA-OS Core Conformant.
- `Signer.sign_bytes` (optional; `InProcessSigner` implements it).

### Fixed
- `log_action` writes its audit event first and returns an error if that fails (for example on a full disk), so no log entry is stored without its audit event.
- An instance that verifies a VC 2.0 credential issued elsewhere no longer answers from its own status list when both use the same list URL (for example the default); it needs the issuer's list, else the revocation status is `unknown`.
- Verification of the action log and the audit event chain reads the files from disk, and the document cache also compares inode and ctime, so a same-size edit with its modification time restored is no longer hidden from a long-running process (REST, MCP).
- Log redaction keeps JSON text in log fields parseable (a redacted number becomes a string).
- The Semantic Kernel and Google ADK examples and the fintech demo run again (VC 2.0 field names; issuer capabilities since 0.5.2).
- Importing a revoked VC 2.0 credential from a cloud bundle keeps its body as signed and records the revocation beside it.

## [0.5.2] - 2026-12-28

### Security
- `resolve_did` refuses a did:web document whose `id` is not the DID that was requested. Before, the fetched document was returned as it was.
- `create_delegation` (MCP tool, REST API and Python API) signs a root delegation only for a registered issuer that is not revoked or expired and holds every delegated capability. A child delegation is still bounded by its parent and may come from an agent unknown to this server, but not from a revoked or expired local identity. **Behaviour change:** callers that used free-form issuer ids get an error; register the agents, or set `ATTESTIX_ALLOW_UNKNOWN_DELEGATORS=1` to keep signing for unregistered ids (registered identities are still checked). Tokens minted by earlier versions are not re-checked; revoke any you do not trust.
- Credentials whose `issuanceDate` or `validFrom` is more than 60 seconds in the future are not valid yet (`checks.not_before`), in `verify_credential`, `verify_credential_external` and presentations. A present but null or malformed date fails verification.
- One clock tolerance of 60 seconds for every not-before check, the same in all Attestix SDKs: a delegation's `nbf` and `iat`, a credential's `issuanceDate` and `validFrom`. Before, a delegation dated even one second ahead was refused. Expiry has no tolerance.



### Changed
- `ATTESTIX_STORAGE` and `ATTESTIX_SIGNER` values other than `file` and `inprocess` stop startup with an error. They were ignored before: no Postgres repository or KMS signer ships with Attestix, and the services always used the file store and the in-process key.
- `cryptography` may be 51.x (not 51.0.0), so native Python on Windows arm64 installs a wheel instead of building from source. The floor stays 50.0.0.

### Fixed
- DID documents publish `publicKeyMultibase` with the Ed25519 multicodec prefix, and did:key documents name the key by its own id, as credential proofs do (#306). **Republish hosted did:web documents** generated by earlier versions: their key encoding and key ids change.
- An idempotent REST request that failed can be retried; before, the key stayed in progress and every retry got 409 for 24 hours (#308).
- The Docker image has a writable data directory at `/data` (#310), an `attestix` command, and starts `attestix.api.main:app`.
- The MCP server reports the Attestix version in `serverInfo.version` instead of the version of the `mcp` package.
- The OpenAI Agents integration docstring names the real `attestix mcp` command.

### Documentation
- The changelog for 0.4.0, the storage and signing modules and the extensibility guide no longer suggest that a Postgres or KMS adapter ships with Attestix.
- Upgrade note for 0.5.1: revocations that a 0.5.0 `purge_agent_data` erased are not recovered by upgrading. Operators who purged an agent under 0.5.0 must revoke those credentials and delegations again from their own records, or restore the revoked identifiers from a backup taken before the purge.
- 0.5.x needs Python 3.11 or later. On Python 3.10 an unpinned `pip install attestix` resolves 0.4.3; pin the version.

### Tests
- The shared delegation vectors add chains whose middle or root token has expired or is not yet valid (`nbf`), and a middle token that widens the capabilities of the root. The conformance vectors add a presentation made by this package, which the JS verifier now accepts with `trustedSigners`.

## [0.5.1] - 2026-12-27

Security release. Upgrade is recommended for every installation.

**Upgrade note (added in 0.5.2):** upgrading does not recover revocations that a 0.5.0 `purge_agent_data` erased. Revoke those credentials and delegations again from your own records. 0.5.x needs Python 3.11 or later; on 3.10 an unpinned install gets 0.4.3.

### Security
- Delegations: the delegator must be the audience of the parent delegation, and capabilities are checked against the parent at verification as well as at creation. `verify_delegation` takes `expected_audience` and reports `audience_checked`.
- Revocation survives `purge_agent_data`: the identifiers of revoked credentials and delegations are kept, without other data. Importing a cloud bundle keeps the revoked state of a credential.
- Revocation: every stored copy of a credential and the ids kept after an erasure are checked, so a second import cannot hide a revocation. Credentials from `list_credentials` no longer carry storage fields.
- Delegations: tokens that repeat a JSON key, or whose claims have the wrong type, or that nest JSON more than 127 levels deep, are refused. A child needs a delegator. `create_delegation` writes a whole number of seconds when `expiry_hours` is a fraction. `create_delegation` returns an error when a capability is not a string.
- `verify_credential_external` uses local and embedded revocation and reports `revocation_status` (`revoked`, `not_revoked` or `unknown`). `checks.not_revoked` is null when the status is unknown.
- A presentation without credentials is not valid.
- `verify_anchor` compares the hash, attester and revocation state recorded on chain.
- Signing keys are written with owner-only permissions from the first byte (POSIX), one identity is created when several processes start together, and `create_did_key` and `create_did_web` keys are encrypted when a key password is set.
- `ATTESTIX_KEY_PASSPHRASE`, the name used in earlier documentation, is accepted as an alias of `ATTESTIX_KEY_PASSWORD`. A warning is logged when a key is stored without encryption. `encrypt_signing_key_file()` encrypts an existing key file.
- A corrupt store raises `StorageCorruptionError` instead of being replaced by a backup or an empty store.
- JSON with repeated keys is refused by the MCP tools, REST API and bundle reader.
- Outbound fetches refuse every address that is not globally routable.
- `attestix audit` verifies hash links and signatures over the whole chain of an agent and exits 1 when it is broken.

### Fixed
- Base anchoring: gas is estimated by the network instead of a fixed limit that was too low, and batch metadata is stored.
- HTTPS fetches (did:web resolution and agent discovery) check the certificate against the host name.
- Credentials imported from a cloud bundle verify after import.

## [0.5.0] - 2026-10-30

### Security
- Require Python 3.11 or later to use the supported patched Filelock 4.2.1 release. Python 3.10 is no longer supported by current source.
- Raise MCP 1.x, aiohttp and Certifi security floors and refresh hash-pinned dependency locks, including the CI MessagePack dependency.
- Keep Windows dependency installation attached to the selected Python interpreter so updating pip does not abort the test matrix.

### Changed
- Keep deprecated flat import shims in 0.5.0; migrate to the canonical `attestix.*` namespace before a future removal.
- Couple package, runtime and MCP versions; reject reused versions, mismatched tags and unexpected distribution files before publishing. Verify published file hashes and test installed wheels outside the source tree.
- Document the readiness changes merged to main: issuer/proof binding, presentation challenge/domain checks, NFC ambiguity rejection, serialized storage updates, REST tenant configuration, redacted metadata, and local purge boundaries.
- Describe generated declarations and status fields as documentation-workflow evidence, not legal conformity or certification.
- Correct AI Act application dates and separate source changes from registry publication and deployment acceptance.
- Remove unverified tool/download counts and qualify language-specific verifier behavior.

## [0.4.3] - 2026-10-12

### Changed

- Ship the previously drafted homepage and site-wide design on the current hardened source.
- Upgrade the browser verifier to npm `attestix` 0.4.2 while retaining boundary checks and regression tests.
- Correct registry installation/version guidance and the offline action-log hash example.
- Clarify trust, revocation, capture and external-witness limits; refresh release metadata and evidence-only website wording.
- Improve console-tour keyboard focus and timer cleanup.

## [0.4.2] - 2026-10-12

### Security

- Bound untrusted identity, credential and portability inputs and preserve credential trust-key binding.
- Fail closed for unsupported REST tenants and document the single-tenant default.
- Purge managed local agent records and parseable backups; external copies require separate handling.

### Changed

- Publish the merged readiness hardening in a new package version.
- Correct authentication, namespace migration, erasure and verification guidance.
- Describe governance output as evidence and provider-review drafts, without legal conformity or certification claims.

## [0.4.1] - 2026-06-24

Stable. Promotes `0.4.1rc2` with the exported audit-chain known issue now
resolved. `pip install attestix`. Rolls up the rc1 security hardening and the
rc2 post-quantum signing below into one stable release.

### Added
- **Post-quantum / hybrid signing** (`attestix.auth.pqc`, optional `[pqc]`
  extra): FIPS 204 **ML-DSA-65** sign/verify over the shared JCS canonical form,
  and a **hybrid Ed25519 + ML-DSA-65** composite where a verifier MUST validate
  BOTH signatures, so attestations stay verifiable after a quantum break.
  `did:key` Multikey encoding for ML-DSA-65. The default Ed25519 path is
  unchanged. Cryptosuites: `mldsa65-jcs-2026`, `hybrid-ed25519-mldsa65-jcs-2026`.

### Security
- **Credential verification key-binding (High).** `verify_credential`,
  `verify_credential_external` and `verify_presentation` now decode the Ed25519
  key from the trust anchor (`issuer.id` for credentials, the server DID for
  presentations) and reject a `verificationMethod` that names a different DID,
  closing an issuer key-substitution masquerade.
- **Fail-closed API auth (High).** The REST `APIKeyMiddleware` now refuses
  non-public requests (503) when `ATTESTIX_API_KEY` is unset, unless
  `ATTESTIX_ALLOW_NO_AUTH` is explicitly set (development/tests only).
- **Dependency CVE floors (High).** `requirements.txt` pins
  `cryptography>=46.0.7` and `PyJWT[crypto]>=2.12.0` to match `pyproject.toml`.

### Fixed
- **Exported audit-chain re-verification.** Preserve the bundle's recorded chain tenant during import and verification instead of rewriting it to the storage tenant.

- Bundle import reads the bundle `vc_jsonld` credential key, so credentials in
  exported bundles import correctly.

## [0.4.1rc2] - 2026-06-16

Pre-release. Adds post-quantum signing on top of 0.4.1rc1. `pip install --pre attestix`.

### Added
- **Post-quantum / hybrid signing** (`attestix.auth.pqc`, optional `[pqc]` extra):
  FIPS 204 **ML-DSA-65** sign/verify over the shared JCS canonical form, and a
  **hybrid Ed25519 + ML-DSA-65** composite where a verifier MUST validate BOTH
  signatures (anti-stripping / weak non-separability), so attestations stay
  verifiable after a quantum break. `did:key` Multikey encoding for ML-DSA-65.
  The default Ed25519 path is unchanged. Cryptosuites: `mldsa65-jcs-2026`,
  `hybrid-ed25519-mldsa65-jcs-2026`.

## [0.4.1rc1] - 2026-06-16

Pre-release. Security hardening from a multi-persona audit. Available on the
`--pre` channel only; `pip install attestix` still resolves `0.4.0` stable.

### Security
- **Credential verification key-binding (High).** `verify_credential`,
  `verify_credential_external` and `verify_presentation` decoded the Ed25519
  key from `proof.verificationMethod`, which sits outside the signed payload
  and is attacker-controlled  -  enabling an issuer key-substitution masquerade.
  Verification now decodes the key from the trust anchor (`issuer.id` for
  credentials, the server DID for presentations) and rejects a
  `verificationMethod` that names a different DID. Aligns with W3C VC Data
  Integrity controller-authorization.
- **Fail-closed API auth (High).** The REST `APIKeyMiddleware` served every
  endpoint when `ATTESTIX_API_KEY` was unset. It now refuses non-public
  requests (503) unless `ATTESTIX_ALLOW_NO_AUTH` is explicitly set
  (development/tests only).
- **Dependency CVE floors (High).** `requirements.txt` now pins
  `cryptography>=46.0.7` and `PyJWT[crypto]>=2.12.0` to match `pyproject.toml`,
  so installs from that file cannot resolve pre-CVE-patch versions.

### Fixed
- Bundle import now reads the bundle `vc_jsonld` credential key, so credentials
  in exported bundles import correctly.

### Known issues
- Cloud -> OSS audit-chain re-verification can fail because the cloud mints the
  chain under the workspace UUID while the importer re-tags rows with the
  storage tenant. A fix decoupling the chain tenant from the storage tenant is
  tracked for a later 0.4.1 pre-release.

## [0.4.0] - 2026-05-30

First stable 0.4.0  -  the embeddable, multi-tenant, portable foundation. Promotes
`0.4.0rc5` unchanged after a clean 10/10 Linux source-blind RC validation (the
convergence of a 5-RC cycle that caught and fixed 5 P0 install crashes, 4
doc/contract breaks, and 1 idempotency-replay defect across Windows + Linux).

### Headline since 0.3.0
- **Pluggable storage + signer**  -  `Storage` / `Signer` protocols, so you can supply your own backend (for example Postgres or a KMS) without forking. No Postgres or KMS adapter ships with Attestix.
- **Multi-tenancy**  -  every resource carries `tenant_id`; structured, hash-chained, idempotency-aware audit events that don't leak across tenants.
- **Portability**  -  bundle EXPORT + IMPORT (`attestix export` / `attestix import`), byte-stable JCS wire-format published at https://attestix.io/spec/bundle/v1. Self-hosted export/import round-trip; a hosted workspace is planned.
- **Cross-engine offline verifier**  -  `npm install @vibetensor/attestix` (unscoped `attestix` migration in progress) verifies Python-issued credentials in any JS runtime.
- **Structured `verify_chain`**  -  `VerifyChainResult` with `broken_event_id` + `failure_reason`.
- **Canonical `attestix.*` namespace** with back-compat shims; `[api]` / `[langchain]` / `[crewai]` / `[openai-agents]` install extras; LangChain / OpenAI Agents / CrewAI integrations shipped in the wheel.
- **REST idempotency** replays the original cached body verbatim (`Idempotency-Replayed` header), exactly-1-resource dedup, 24h TTL.
- **Compliance**  -  `generate_declaration_of_conformity` raises on all missing prerequisites; declarations surface `credential_id`.
- **Docs**  -  10 per-ICP quickstarts, `/uk` + `/india` geo-pages, OWASP Agentic Top 10 (2026) + ISO 42001 + NIST AI RMF + SOC 2 + FRIA mappings, `/verify` browser portal, `/pricing`, the bundle spec page.
- **Supply chain**  -  Docker base images SHA-pinned, CI deps hash-pinned (`--require-hashes`).

### Validated
585 tests (Ubuntu + Windows \xd7 py3.11-3.13). Clean 10/10 cross-family persona validation on Linux (source-blind against the PyPI wheel). signing-key 0600.

### Known, deferred to v0.4.1
- `get_audit_trail` surfaces only the legacy Article-12 chain (the `identity.create` event IS emitted + counted by `get_provenance`); contract change deferred.
- `create_delegation` refuses capability-escalation via error-dict not a raise (secure; escalation IS blocked).

## [0.4.0-rc.5] - 2026-05-30

Narrow convergence on rc.4. The internal Linux RC validation
(source-blind 10-persona harness inside WSL Ubuntu 24.04 / CPython 3.12
against the published `attestix==0.4.0rc4` wheel) confirmed all 4 rc.3
blockers stayed CLOSED and all 5 rc.2 P0s held on Linux, and surfaced one
new **P1 DX/contract defect** (plus two P2s) reachable only once rc.4 fixed
the `/v1/` REST paths. rc.5 lands the P1; both P2s are documented and
deferred to v0.4.1 (neither is a security or data-integrity issue, and
forcing either into the RC carries more regression risk than the defect it
removes). A clean Linux re-run of the same harness
(target: an idempotent retry returns the cached identity body  -  `agent_id`
present  -  and 0 BLOCK verdicts) is the gate before promoting to stable 0.4.0.

### Fixed

- **P1  -  REST idempotency replay now echoes the original cached response
  body, not a receipt envelope.** A retried `POST /v1/identities` with the
  same `Idempotency-Key` correctly created **no duplicate** (the dedup
  guarantee was always intact  -  3\xd7 same-key POST persisted exactly 1
  identity), but the *replay body* was a middleware envelope  -
  `{"idempotent_replay": true, "stored_response": {"resource_id": null,
  "response_hash": ...}}`  -  instead of the original response. A CI client
  retrying and reading `resp.json()["agent_id"]` got `None`, defeating the
  purpose of idempotency on the retry path. rc.5 makes the middleware
  persist the original HTTP response (status + body + content-type) and
  replay it **verbatim** on a key hit, Stripe-style, so a retry is
  indistinguishable from the first success (`agent_id` survives, status code
  is preserved  -  e.g. `201` is replayed as `201`, not coerced to `200`).
  Replay metadata moved to an `Idempotency-Replayed: true` **response
  header** so clients can still detect a replay without the body shape
  changing. The same-key/**different**-payload conflict (HTTP 409) and the
  24h TTL are unchanged. The direct/MCP `run_idempotent` helper keeps the
  FR-029 minimal receipt (it returns the live result on the first call and
  never needs to re-serialize a body); only the REST boundary stores the
  replayable body, which is the exact JSON the client already received.
  Covered by new end-to-end tests against the live FastAPI app (retry
  returns the same `agent_id`/status, N replays  ->  exactly 1 identity,
  different payload  ->  409).

### Known issues (deferred to v0.4.1)

- **P2  -  a bare REST identity-create shows 0 rows on
  `GET /v1/provenance/audit-trail/{id}`.** The service layer DOES emit an
  `identity.create` event into the structured audit collection on every
  create path (verified), but `get_audit_trail` reads only the legacy
  Article-12 provenance chain (written by `log_action`), so a brand-new
  identity with no logged actions returns `[]`. This is *arguably correct*  -
  a freshly created identity has no Article-12 provenance yet  -  but reads as
  "provenance broken" to a first-time evaluator. Surfacing the
  `audit.json::events` rows through `get_audit_trail` is the right fix, but
  it changes that read API's contract for **every** consumer: it breaks the
  contiguous hash-chain ordering the trail guarantees today and the
  exact-row-count expectations several existing tests and consumers rely on.
  That is a semantic change to a core read surface, not a one-line wiring
  fix, so it is deferred to v0.4.1 (where the trail can be reshaped to merge
  both chains in a single, ordering-stable, documented response). The
  `identity.create` event is already recorded and counted by
  `get_provenance` (rc.3 P0 #5); only the audit-trail *read* lags. Not a
  data-integrity issue  -  the event exists.
- **P2  -  capability-escalation in `create_delegation` is refused via an
  error-dict, not a raised exception.** The delegation control correctly and
  securely blocks an over-broad sub-delegation (fails closed; an attenuated
  subset succeeds), but returns `{"error": "Capability escalation denied: ..."}`
  rather than raising  -  inconsistent with the rc.4 direction of having
  `generate_declaration_of_conformity` raise. This is intentionally **not**
  changed in rc.5: the entire `create_delegation` method returns error-dicts
  on every failure branch, and both the REST router and the MCP tool layer
  depend on that dict shape (`isinstance(result, dict) and "error" in
  result`). Converting one branch would be internally inconsistent; converting
  the whole method touches every caller and risks destabilizing delegation
  this late in the RC cycle. Tracked as a consistency item for v0.4.1. Not a
  security issue  -  the escalation IS blocked.

Credit: internal Linux RC validation
(`paper/internal/v0.4.0rc4-linux-validation-2026-05-30.md`).

## [0.4.0-rc.4] - 2026-05-30

Honest follow-up to rc.3. The internal Linux RC validation report
(source-blind 10-persona harness run inside WSL Ubuntu 24.04 / CPython
3.12 against the published `attestix==0.4.0rc3` wheel  -  the cross-OS gate
the rc.2 report owed) confirmed that 4 of the 5 rc.2 P0s held on Linux and
the 0600 signing-key fix is enforced, but it surfaced **4 release blockers**
that only became reachable once rc.3 fixed the install-time crashes that
had masked them. rc.4 lands all 4. A clean Linux re-run of the same harness
(target: 10/10 quickstarts exit 0, 0 BLOCK verdicts, DoC raises on every
path) is the gate before promoting to stable 0.4.0.

### Fixed

- **P0  -  `generate_declaration_of_conformity` now raises on ALL
  prerequisite-failure branches (finishes the rc.3 P0 #4 fix).** rc.3 made
  the method raise `InvalidComplianceProfileError` when the Annex V
  *content* fields were missing, but it still returned `{"error": ...}`
  (no `declaration_id`) on the **prerequisite** branches  -  no compliance
  profile, and conformity assessment not completed  -  reproducing the exact
  "move forward with `declaration_id=None`" footgun rc.3 claimed to have
  eliminated. rc.4 adds `MissingCompliancePrerequisiteError` (a subclass of
  `InvalidComplianceProfileError`, so the existing MCP-tool and REST-router
  handlers surface it as a structured error / HTTP 422 unchanged) and
  raises it on every early-return path: no profile, no completed
  assessment, and the high-risk self-assessment-where-third-party-required
  case. Each message names exactly which prerequisite is missing and the
  method to call to satisfy it. No silent `{"error": ...}` survives at the
  service layer for this method. Covered by new unit tests asserting it
  *raises* (not returns an error dict) for the no-profile and
  no-assessment paths.
- **P0  -  grc-consultant quickstart no longer crashes with
  `KeyError: 'credential_id'`.** The published quickstart bundled the
  declaration into a Verifiable Presentation via
  `declaration["credential_id"]`, but the DoC return had no such key (it
  issued the backing `EUAIActComplianceCredential` VC internally and then
  discarded its id). rc.4 surfaces the issued VC's id on the declaration
  return as `credential_id` (the honest shape  -  that VC is exactly what the
  VP step needs), and fixes the quickstart's
  `create_verifiable_presentation(...)` call to use the real keyword
  arguments (`agent_id`, `credential_ids`, `audience_did`). The signed,
  persisted Annex V declaration is unchanged  -  `credential_id` is added to
  the in-memory return only, after signing, so declaration signatures stay
  valid.
- **P0  -  enterprise-architect / mlops-engineer REST paths corrected to the
  `/v1/` prefix.** The quickstarts POSTed to `/identities` and GET
  `/audit/{id}`, but every FastAPI router mounts under `/v1`  -  the real
  routes are `POST /v1/identities` and
  `GET /v1/provenance/audit-trail/{agent_id}`. Both documented paths
  returned HTTP 404 live. All REST paths in the quickstart docs (including
  the mlops `curl` and the enterprise-architect endpoint-surface list) now
  carry the `/v1/` prefix, verified against the router prefixes in
  `attestix/api/routers/`.
- **P1  -  mlops-engineer requirements pin bumped off `0.4.0rc2`.** The
  published `requirements-attestix.txt` snippet pinned `attestix==0.4.0rc2`;
  bumped to `0.4.0rc4`. Stale `v0.4.0-rc.2` / `v0.4.0-rc.3` version
  references across the quickstart docs (devtools-skeptic, index, indie-dev,
  fintech-compliance) were bumped to `v0.4.0-rc.4` for consistency.

## [0.4.0-rc.3] - 2026-05-28

Honest follow-up to rc.2. The isolated 10-persona RC validation (run with
`python -I` + `PYTHONNOUSERSITE=1` so each persona quickstart resolved
against the published wheel, not the dev tree) caught 5 P0 release
blockers  -  three of which crashed the documented quickstart on a fresh
`pip install --pre attestix==0.4.0rc2`, two of which silently produced
broken output on a compliance-critical path. rc.3 lands fixes for all 5,
plus the top 4 P1s from the same report. See the internal RC validation
report for the full per-persona artefact set; below is the
ship-with-fixes change set.

### Fixed

- **P0 #1  -  `attestix.integrations.*` now in wheel.** The published rc.2
  wheel shipped no `attestix/integrations/` directory at all, so the
  indie-dev quickstart's `from attestix.integrations.langchain import
  AttestixCallback` raised `ModuleNotFoundError` on every fresh install.
  rc.3 adds `attestix.integrations`, `attestix.integrations.langchain`
  (real `BaseCallbackHandler` named `AttestixCallback`),
  `attestix.integrations.openai_agents` (`AttestixAuditHook`), and
  `attestix.integrations.crewai` (`AttestixCrewAdapter`) to
  `[tool.setuptools] packages`. Each module imports its framework lazily
  so `import attestix.integrations` itself is always cheap and the
  framework SDK is only required at first use of the wrapper class.
  Verified by `tests/release/test_wheel_includes_integrations.py` which
  builds the wheel + walks its namelist.
- **P0 #2  -  `[api]` extra declared (fastapi + uvicorn).** `attestix.api.main`
  did `from fastapi import FastAPI, Request` at module load time, but
  fastapi was neither a runtime dep nor an opt-in extra. Following the
  enterprise-architect quickstart (`uvicorn attestix.api.main:app`)
  raised a confusing `ModuleNotFoundError: No module named 'fastapi'`
  on first invocation. rc.3:
  - Adds `[project.optional-dependencies] api = ["fastapi>=0.115,<0.130",
    "uvicorn[standard]>=0.32,<0.40"]`.
  - Wraps the `attestix.api.main` import in a `try/except` that raises a
    targeted `ImportError` pointing at `pip install --pre 'attestix[api]'`
    when the extra is missing.
  - Verified by `tests/release/test_api_extra_install.py` which asserts
    both halves of the contract (clear error without fastapi; METADATA
    declares the extra and requires fastapi+uvicorn).
- **P0 #3  -  web3-onchain doc uses property syntax.**
  `BlockchainService.is_configured` and `wallet_address` are decorated
  `@property` in the code, but the published web3-onchain quickstart at
  `website/content/docs/quickstart/web3-onchain.mdx` called them as
  methods (`chain.is_configured()` / `chain.wallet_address()`), raising
  `TypeError: 'bool' object is not callable` / `'NoneType' object is not
  callable` on the very next line. The properties are the more pythonic
  design and stay; the docs are fixed.
- **P0 #4  -  `generate_declaration_of_conformity` raises on missing
  Annex V fields.** Previously the method returned `{"error": "...missing
  required fields: transparency_obligations..."}` and the doc snippet
  read `print(declaration["declaration_id"])` which silently printed
  `None`. For an EU AI Act compliance product, silent fall-through to a
  `None` declaration on the documented fintech happy path is the worst
  possible failure mode. rc.3 introduces a new exception
  `attestix.services.compliance_service.InvalidComplianceProfileError`
  (subclass of `ValueError`, carries a `missing_fields: list[str]`
  attribute) and raises it from the Annex V validation branch. The REST
  router translates it to HTTP `422` with `{"error":
  "invalid_compliance_profile", "missing_fields": [...]}`; the MCP tool
  surfaces it as a structured error JSON body.
- **P0 #5  -  `audit_log_count` reflects the new audit chain.** Running
  the documented GRC quickstart end-to-end left
  `ProvenanceService.get_provenance(agent_id)["audit_log_count"]` at
  `0` and `attestix status` showing `Audit log entries: 0` because only
  `log_action` wrote to the legacy `provenance.json::audit_log` chain.
  rc.3:
  - Every state-changing service method already emits to the new
    `audit.json::events` chain via the per-service `safe_emit` hook
    (T033/T034 wiring landed in #84)  -  no service-side change needed.
  - `ProvenanceService.get_provenance` now ALSO counts rows in the new
    audit collection that pertain to this agent, by resolving each
    event's `target_id` through the owning collection (compliance
    profile_id  ->  agent_id, credential id  ->  subject id, etc.). The
    legacy per-`log_action` count is still exposed via
    `audit_chain_count_legacy` so callers that want the old semantics
    don't break.
  - `IdentityService.purge_agent_data` now also strips audit events
    whose `target_id` matches the agent so local data erasure tooling
    parity is preserved. The chain integrity guarantee
    (`verify_chain(chain).valid is True`) holds across the
    record/create/issue emissions  -  covered by the new
    `tests/integration/test_grc_quickstart_audit_chain.py` end-to-end
    test that mirrors the live grc-consultant quickstart.

### Changed

- **`[langchain]`, `[crewai]`, `[openai-agents]` extras declared.** Memory
  said three real framework integrations existed; none were reachable
  via `pip install attestix[<framework>]` because the bracket extras
  weren't in METADATA. rc.3 declares all three with the version
  constraints the integration code actually uses
  (`langchain-core>=0.3,<0.5`, `crewai>=0.95,<0.200`,
  `openai-agents>=0.0.20`).
- **`agent['did']` populated at create-time.** The published indie-dev
  quickstart read `agent.get('did')` which returned `None` because the
  identity record only populated `agent['issuer']['did']`. rc.3 sets
  the top-level `did` field to the issuer DID so both shapes work.
- **`.signing_key.json` chmod is now cross-platform best-effort.**
  Previously the chmod was skipped on Windows; rc.3 calls
  `os.chmod(key_path, 0o600)` on every platform inside a try/except so
  POSIX gets the 0600 enforcement and Windows gets at least the
  read-only bit flipped. Production-grade protection on Windows still
  requires NTFS ACL hardening (`icacls`).

### Verification

- Test suite: 531 passing, 2 skipped (525 baseline  ->  531 = +6 net new
  tests: 2 GRC end-to-end + 3 release-gate wheel/extra/install + 1
  InvalidComplianceProfileError unit test). Zero regressions in the
  rc.2 baseline once existing strict-equality `audit_log_count == N`
  assertions were updated to use `audit_chain_count_legacy` for the
  legacy-chain count (the new aggregate is documented and asserted via
  `>=`).
- `ruff check attestix/ tests/release/ tests/integration/...` clean.
- `python -m build --wheel` produces `attestix-0.4.0rc3-py3-none-any.whl`;
  `unzip -l` confirms every `attestix/integrations/{__init__,langchain,
  openai_agents,crewai}/*.py` is shipped. METADATA declares
  `Provides-Extra: api`, `langchain`, `crewai`, `openai-agents`.

### Reference

- Internal RC validation report (gitignored, paper/internal/) for the
  full per-persona artefact set: install logs, quickstart-run logs,
  Bedrock persona-review reports, source-blindness audit, and the
  Linux re-validation note.

## [0.4.0-rc.2] - 2026-05-28

Packaging-correctness and honesty pass. No functional changes vs. rc.1  -  the
service code, REST API, MCP tools, conformance benchmarks, and on-disk formats
are byte-identical. This release exists to fix two release blockers that the
ICP funnel evaluation flagged on rc.1.

### Fixed

- **Packaging  -  proper `attestix.*` namespace.** Pre-rc.2 wheels dropped flat
  top-level packages (`services/`, `auth/`, `storage/`, `signing/`, `audit/`,
  `tenancy/`, `idempotency/`, `blockchain/`, `api/`, `tools/`, plus
  `config.py`, `errors.py`, `main.py`, `cli.py`) into site-packages on every
  install. That polluted every consumer's namespace and forced the documented
  import to be `from services.X import Y` instead of the canonical
  `from attestix.services.X import Y`. The canonical source has been promoted into the
  `attestix/` package; the wheel now ships the `attestix.*` namespace plus
  thin deprecation shims at the legacy paths. The shims re-export from the
  canonical namespace and emit a single `DeprecationWarning` on first import,
  pointing at the new path. They are scheduled for removal in **v0.5.0**.

  Update your imports:

  ```python
  # before (still works in v0.4.0-rc.2; emits DeprecationWarning)
  from services.identity_service import IdentityService
  from signing.inprocess_signer import InProcessSigner
  from auth.crypto import sign_json_payload

  # after (canonical, recommended)
  from attestix.services.identity_service import IdentityService
  from attestix.signing.inprocess_signer import InProcessSigner
  from attestix.auth.crypto import sign_json_payload
  ```

  Deployment configs that spawn uvicorn with `api.main:app` should be updated
  to `attestix.api.main:app`. The `attestix` console script entry-point now
  resolves to `attestix.cli:cli`.

### Changed

- **Honesty pass on rc.1 marketing copy.** The funnel evaluation flagged
  pairings of "production-ready" / "battle-tested" / "Production ready"
  framework labels with our actual maturity (15 GitHub stars, single
  maintainer, no third-party security audit). The numbers themselves
  (481 tests, 91 conformance benchmarks, MCP tools, 9 modules,
  44 REST endpoints, real LangChain / OpenAI Agents SDK / CrewAI
  integrations) are real and are kept  -  they're now framed honestly as
  "v0.4.0-rc.2 release candidate, single-maintainer project, community
  contributions welcome, no independent third-party security audit yet."
  Updated locations: `README.md`, `website/src/lib/config.tsx`,
  `website/src/lib/atx-data.ts`, `website/public/llms.txt`,
  `website/content/docs/guides/{integration-guide,langchain,crewai,openai-agents-sdk}.mdx`,
  `website/src/components/sections/v2/frameworks.tsx`,
  `website/src/app/(marketing)/research/page.tsx`,
  and the FastAPI app docstring.

### Verification

- Test suite: 481 passing, 1 skipped (POSIX chmod on Windows). **Zero
  regressions** vs. rc.1 baseline (481 passing).
- RFC / W3C conformance benchmarks: 91/91 passing.
- `ruff check .` clean.
- Wheel top-level set asserted via `tests/install/test_pip_install_smoke.py`
  (opt-in; `ATTESTIX_RUN_INSTALL_SMOKE=1`). The smoke test rebuilds the wheel,
  installs it into a throwaway venv, and verifies (a) canonical imports work,
  (b) legacy flat imports emit the canonical-namespace `DeprecationWarning`.

## [0.4.0-rc.1] - 2026-05-28

First v0.4.0 release candidate. Ships the extensibility layer that lets the
engine be wrapped (e.g. by a hosted control plane) without forking, while
self-host behavior is unchanged. Additive and backward-compatible: existing
v0.3.0 installs require no config change and all prior tests pass unmodified.

### Added

- **Pluggable storage**  -  a `Repository` interface with a default
  `FileRepository` (on-disk format byte-for-byte unchanged) plus a
  `MemoryRepository`; the optional `pg` extra installs the Postgres client library only (no adapter ships).
- **Pluggable signer**  -  a `Signer` interface with a default `InProcessSigner`
  (output byte-identical to v0.3.0); the optional `kms` extra installs the AWS client library only (no adapter ships).
- **Tenant context**  -  an optional `tenant_id` on resources (defaults to
  `"default"`; legacy records with no tenant_id read as `"default"`).
- **Structured audit events**  -  every state change across the 9 services emits
  one hash-chained `AuditEvent` (side-channel; service outputs and on-disk
  format unchanged); per-tenant chains with `verify_chain` tamper detection.
- **Idempotency keys**  -  first-class on POST/write endpoints via an opt-in
  `IdempotencyMiddleware` (strict no-op without an `Idempotency-Key` header,
  24h TTL, minimal stored representation  -  no raw key material or signed bodies).

### Notes

- Backward compatible: no breaking public-API changes; all new behavior is
  opt-in with defaults that reproduce v0.3.0.
- Test suite grew from 358 to 481 passing; the RFC conformance benchmarks are
  unaffected.
- Closes the cloud-prerequisite issues #66, #67, #68, #69, #70.

## [0.3.0] - 2026-04-17

Security hardening release bundling seven previously merged but unreleased
pull requests (PR #45 through PR #51). The release ships a critical delegation
auth bypass fix, corrects Article 43 Annex III conformity logic, lands three
real framework integrations (LangChain, OpenAI Agents SDK, CrewAI), and adds
GitHub Actions CI/CD.

Minor version bump (0.2.5 -> 0.3.0) because the batch contains security
fixes, new public integration surfaces, and an Article 43 behavior change.
No breaking API changes for MCP tool callers.

### Security

- **CRITICAL: delegation chain auth bypass fixed** (PR #45). Parent tokens in
  a delegation chain are now fully verified and capability attenuation is
  strictly enforced. Previously a malicious delegate could craft a child
  token whose claimed capabilities exceeded those of the parent. Any
  long-lived delegation tokens issued prior to this release should be
  reviewed and re-issued.
- **SSRF hardening** (PR #47). Agent discovery, DID resolution, and credential
  fetch paths now go through the centralized SSRF guard (private IP blocking,
  metadata endpoint blocking, DNS rebind defense) on every outbound request.
- **Timing-safe comparisons** (PR #47). Signature and token equality checks
  switched to constant-time comparison (`hmac.compare_digest`) to remove a
  timing oracle on credential and delegation verification.
- **API error sanitization** (PR #47). Seven REST API router exception paths
  no longer leak stack traces, file paths, or internal type names to
  clients; errors are now structured and safe by default.

### Added

- **Real LangChain integration** (PR #42, released now). `integrations/langchain/`
  ships an actual `BaseCallbackHandler` subclass that logs every LLM, chain,
  and tool event into the Attestix audit trail. Replaces the previous
  example-only shim.
- **Real OpenAI Agents SDK integration** (PR #48). `integrations/openai_agents/`
  uses `MCPServerStdio` to connect the OpenAI Agents runtime directly to the
  Attestix MCP server, exposing MCP tools as native agent capabilities.
- **Real CrewAI integration** (PR #51). `integrations/crewai/` uses
  `MCPServerAdapter` so CrewAI crews can load Attestix tools the same way
  they load any other MCP toolset.

### Fixed

- **Article 43 Annex III conformity assessment correctness** (PR #46). The
  compliance service now differentiates between Annex III categories when
  deciding whether self-assessment is permitted versus notified-body
  assessment being required. High-risk systems covered by Annex III point 1
  (biometrics) and similar categories are blocked from self-assessment per
  the Act.
- **EAS schema UID derivation** (PR #50). On-chain schema UID is now derived
  using the exact encoding EAS itself uses (schema string, resolver address,
  revocable flag), matching anchors created on-chain with anchors looked up
  on-chain. Previously mismatched schema UIDs could cause
  `isAttestationValid` lookups to miss.
- **Attested event decoding hardened** (PR #50). `_extract_attestation_uid`
  now prefers web3.py's ABI-level `events.Attested().process_log` and falls
  back to a topic-signature match on `keccak("Attested(address,address,bytes32,bytes32)")`.
  Removes reliance on fragile byte offsets when reading receipt logs.
- **Test mock log shape** (this release). `tests/conftest.py`
  `blockchain_service_mock` now emits an Attested-event-shaped log with the
  correct topic[0] signature so the hardened decoder path is exercised end
  to end in CI.

### Infrastructure

- **GitHub Actions CI/CD** (PR #49). New `.github/workflows/` pipelines run
  a pytest matrix (Python 3.10, 3.11, 3.12, 3.13) on pull requests, plus
  `ruff`, `mypy`, `bandit`, and `pip-audit` jobs. A separate release
  workflow publishes to PyPI on tag push when `PYPI_API_TOKEN` is set as a
  repo secret.
- **pytest plugin compatibility** (this release). Default `addopts` now
  includes `-p no:logfire` so that transitive installs of
  `opentelemetry-sdk` (pulled via CrewAI) do not abort collection with
  `ImportError: cannot import name 'ReadableLogRecord'` when the installed
  `logfire` version targets a different otel ABI.

## [0.2.3] - 2026-02-27

### Added
- **Namespace package support**: Added `attestix` namespace package for cleaner imports
  - New import pattern: `from attestix.services.identity_service import IdentityService`
  - New import pattern: `from attestix.auth.crypto import generate_ed25519_keypair`
  - Flat imports still work for backward compatibility: `from services.identity_service import IdentityService`

### Changed
- Package structure now includes both flat modules and `attestix.*` namespace
- Updated pyproject.toml to include attestix namespace packages

### Fixed
- Replaced wildcard imports with explicit named imports and `__all__` declarations across all namespace shim modules
- Consistent relative imports in `attestix/auth/__init__.py` and `attestix/blockchain/__init__.py`
- Sorted `__all__` lists per RUF022 (ASCII case-sensitive ordering)
- Removed redundant `# noqa` comments from namespace modules

## [0.2.2] - 2026-02-22

### Added
- MCP Registry listing: published as `io.github.VibeTensor/attestix`
- `server.json` for MCP Registry verification
- Research paper page with citation references (BibTeX, APA, IEEE)

## [0.2.1] - 2026-02-21

### Added
- 91 conformance benchmark test suite (`tests/benchmarks/`) validating standards claims:
  - RFC 8032 Section 7.1 Ed25519 canonical test vectors (4 IETF vectors, 18 tests)
  - W3C VC Data Model 1.1 conformance (credential structure, proof, presentations, 24 tests)
  - W3C DID Core 1.0 conformance (did:key, did:web, roundtrip resolution, 16 tests)
  - UCAN v0.9.0 conformance (JWT header, payload, attenuation, revocation, 16 tests)
  - MCP tool registration conformance (MCP tools, 9 modules, naming, 5 tests)
  - Performance benchmarks with hard latency thresholds (7 tests)
- Standards Conformance section in README with measured performance numbers
- Running the Test Suite section in configuration docs
- FAQ entry on standards validation methodology

### Changed
- Total automated tests: 193 -> 284 (193 functional + 91 conformance benchmarks)
- Updated research paper evaluation section with conformance test results and measured latencies
- Updated all documentation (architecture, changelog, contributing, roadmap, FAQ) with benchmark details

## [0.2.0] - 2026-02-21

### Added

**Blockchain Anchoring**
- Blockchain module: anchor identity and credential hashes to Base L2 via Ethereum Attestation Service (EAS)
- Merkle batch anchoring for audit log entries (cost optimization)
- On-chain verification and anchor status queries
- Gas cost estimation before anchoring

**Security Enhancements**
- SSRF protection with private IP blocking, metadata endpoint blocking, and DNS rebinding prevention
- Hash-chained audit trail with SHA-256 chain hashes for tamper-evident logging
- Encrypted key storage (PBKDF2 and Fernet: AES-128-CBC with HMAC-SHA256) when `ATTESTIX_KEY_PASSWORD` is set
- Local erasure via `purge_agent_data`; remote copies and shared artifacts require separate handling

**New Tools**
- `purge_agent_data` - Complete local data erasure across all 6 storage files
- `revoke_delegation` - Revoke delegation tokens
- `update_compliance_profile` - Update existing compliance profiles
- `verify_credential_external` - Verify any W3C VC JSON from external sources
- `verify_presentation` - Verify Verifiable Presentations with embedded credentials

**Testing**
- 284 automated tests (unit, integration, e2e, conformance benchmarks)
- 91 conformance benchmark tests validating standards compliance:
  - RFC 8032 Section 7.1 Ed25519 canonical test vectors (4 IETF vectors, 18 tests)
  - W3C VC Data Model 1.1 conformance (credential structure, proof, presentations, 24 tests)
  - W3C DID Core 1.0 conformance (did:key, did:web, roundtrip resolution, 16 tests)
  - UCAN v0.9.0 conformance (JWT header, payload, attenuation, revocation, 16 tests)
  - MCP tool registration conformance (MCP tools, 9 modules, naming, 5 tests)
  - Performance benchmarks with hard latency thresholds (7 tests)
- 16 user persona test scenarios (cybersecurity, government regulator, legal, healthcare, DPO, enterprise architect)
- 10 manual workflow simulations with real tool output
- Docker containerized test runner (`Dockerfile.test`)
- AWS CodeBuild CI spec

### Changed
- Identity module: added purge_agent_data
- Delegation module: added revoke_delegation
- Compliance module: added update_compliance_profile
- Credentials module: added verify_credential_external, verify_presentation
- Total tools: 36 -> 47 across 9 modules

## [0.1.0] - 2026-02-19

Initial public release.

### Added

**Identity & Trust**
- Identity module: create, resolve, verify, translate, list, get, revoke agent identities via Unified Agent Identity Tokens (UAITs)
- Agent Cards module: parse, generate, and discover Google A2A-compatible agent cards
- DID module: create did:key and did:web identifiers, resolve any DID via Universal Resolver
- Delegation module: UCAN-style capability delegation with EdDSA-signed JWT tokens
- Reputation module: recency-weighted trust scoring with category breakdown

**EU AI Act Compliance**
- Compliance module: risk categorization (minimal/limited/high), conformity assessments (Article 43), Annex V declarations of conformity
- Credentials module: W3C Verifiable Credentials (VC Data Model 1.1) with Ed25519Signature2020 proofs, Verifiable Presentations
- Provenance module: training data provenance (Article 10), model lineage (Article 11), audit trail (Article 12)

**Infrastructure**
- Ed25519 cryptographic signing for all persistent records
- JSON file storage with file locking and corruption recovery
- Lazy service initialization with TTL cache
- MCP server via FastMCP with stderr-safe logging
- PyPI packaging via pyproject.toml

**Documentation**
- Getting Started guide
- EU AI Act Compliance workflow guide
- Risk Classification decision tree
- Concepts reference (UAIT, DID, VC, VP, UCAN, Ed25519)
- Complete API reference for all tools
- Integration guide (LangChain, CrewAI, AutoGen, MCP client)
- FAQ
- 5 runnable example scripts

### Security

- Private keys never returned in MCP tool responses (stored locally in .keypairs.json)
- Mutable fields (proof, credentialStatus) excluded from VC signature payloads
- Article 43 assessment records. (This release blocked self-assessment for all high-risk systems. 0.3.0 corrected it: Annex III points 2 to 8 use internal control under Article 43(2).)
- SSRF protection on agent discovery URLs
- All sensitive files excluded from git (.signing_key.json, .keypairs.json, .env)
