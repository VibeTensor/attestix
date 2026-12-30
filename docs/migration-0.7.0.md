# Upgrading from 0.6 to 0.7.0

1. Install attestix-core 0.2.0 first. attestix 0.7.0 requires `attestix-core>=0.2.0,<0.3.0` (storage, keys and regulation-pack submodules in one wheel).
2. Back up the whole data directory, not only the JSON files. 0.7.0 keeps new records in a write-ahead log beside the documents:
   a. `attestix.journal` (records not yet folded into the JSON files) and `attestix.journal.base` (how far the documents are folded);
   b. the documents `*.json`, any `*.json.journal` from 0.6, and `.log_keys.json`, `.signing_key.json` and the key history;
   c. the decision log files `decisions.jsonl`, `decisions.approvals.jsonl`, `decisions.revocations.jsonl` and `decisions.effect-keys.jsonl`.
   A restore of the JSON files without `attestix.journal` loses every record written since the last fold. If `attestix.journal.base` is lost, 0.7.0 continues the sequence above every document's `_wal_seq`, so no new record is hidden.
3. No downgrade. 0.6.x does not read `attestix.journal`; running it on a 0.7.0 data directory shows only the folded part and loses the rest on its next write. Keep a 0.6 backup if you may need to go back.
4. Data from 0.6.0 and 0.6.1 opens unchanged: identities, credentials, revocations, delegation v1 tokens and action logs verify before and after new appends, and the server DID is the same.
5. New gating variables. When `ATTESTIX_POLICY_FILE` is set (or `ATTESTIX_POLICY_MODE=enforce`, or `ATTESTIX_POLICY_GUARD=1`), every MCP tool, REST route and CLI command passes the pre-action check first; with a deny-by-default policy, list what may run before upgrading. `attestix authz effect` now needs `--effect-token`, and `POST /v1/policy/effects` and the `record_action_effect` tool need `effect_token` (from the evaluation response).
6. `ATTESTIX_SIGNER` is no longer refused at startup; an unknown value fails when a signer is selected. Per-purpose signers (`ATTESTIX_SIGNER_<PURPOSE>`, `[keys.<purpose>]`) are described in `docs/keys.md`.
7. MCP Guard (`attestix guard-proxy`) starts the upstream server with the MCP SDK's default environment only. Pass what the upstream needs with `--env NAME` (repeatable); `ATTESTIX_` variables are never passed.
8. Several replicas: use Postgres. The pre-action check keeps its decision chain, approvals and budgets in the database there (shared by every replica); on files and SQLite they stay per host (`docs/storage.md`, Deployment). Storage schema 4 adds a unique index for single-use approvals; it is created on first open. `attestix migrate` copies the ledger with the rest; on a file or SQLite destination the pre-action check uses local files again, so move it only between Postgres or object stores while decisions are pending.
9. Storage backends other than files (`ATTESTIX_STORAGE`): migrate with `attestix migrate --from file://DIR --to sqlite:///PATH` (or a Postgres or object-store URL); the source is not changed.
