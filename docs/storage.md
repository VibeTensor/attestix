# Storage

Attestix keeps identities, credentials, delegations, compliance records, provenance, audit events and idempotency keys in one configured storage backend. Every service reads and writes through it. The default is the JSON files in the data directory, unchanged from earlier releases.

## Choosing a backend

Set the backend in `attestix.toml` (in the data directory, or the file named by `ATTESTIX_CONFIG`):

```toml
[storage]
backend = "postgres"
url = "postgres://attestix_app@db.internal/attestix?sslmode=disable"
password = "env:ATTESTIX_PG_PASSWORD"
```

Or with the environment, which wins over the file: `ATTESTIX_STORAGE=sqlite`, and `ATTESTIX_STORAGE_URL` for the URL.

| Backend | Keys | Notes |
|---|---|---|
| `file` (default) | `path` (default: the data directory) | One JSON file per document plus an append journal. Single host. |
| `memory` | none | Process memory only; for tests and demos. |
| `sqlite` | `path` or `url` (`sqlite:///abs/path.db`; default `attestix.sqlite3` in the data directory) | One file, WAL mode. Must be on a local disk: network file systems (NFS, SMB, sshfs, ...) are refused, as SQLite's locking is unreliable there. |
| `postgres` | `url`, `password`, `schema`, `ca_file`, `pool` (connections per process, default 4) | Row-level tenant isolation enforced by the database. See below. |
| `s3` | `url` (`s3://bucket/prefix`), `endpoint`, `region`, `access_key_id`, `secret_access_key`, `allow_http`, `single_writer` | Also S3-compatible stores that honour `If-None-Match` and `If-Match`. |
| `azure` | `url` (`az://container/prefix`), `account`, `access_key`, `endpoint`, `use_emulator`, `allow_http`, `single_writer` | With `use_emulator = true` the Azurite URL comes from `AZURITE_BLOB_STORAGE_URL`. |
| `gcs` | `url` (`gs://bucket/prefix`), `service_account_key`, `single_writer` | Experimental in 0.7.0: no GCS emulator enforces conditional writes (generation match), so the multi-writer guarantees are not tested on GCS; the storage contract suite runs against fake-gcs-server in `single_writer` mode only. |

Rules:

1. Credentials (`password`, `access_key_id`, `secret_access_key`, `access_key`, `service_account_key`) are only accepted as `env:NAME` references. A literal value is an error.
2. A URL with a password in `attestix.toml` or on the command line is an error. `ATTESTIX_STORAGE_URL` may hold one, as it is already in the environment.
3. An unknown backend, an unknown key, or a key that does not apply to the chosen backend is an error. Nothing falls back silently.
4. Error messages and reports never show a secret; URLs are shown with the password replaced by `***`.

## What every backend guarantees

All backends pass the same conformance suite (`tests/contract/`).

1. Tenant isolation: a record written for one tenant is never returned for another.
2. Record-level writes: services write single records (append, replace by id, delete), never whole documents. A test fails if a service path rewrites a document.
3. Compare-and-set appends: hash chains (audit events per tenant, provenance action logs) are extended only from the head the writer read. A second writer that read the same head gets a conflict and retries from the new head, so two processes or hosts cannot fork a chain.
4. Atomic writes: one write is applied whole or not at all, also when the writer is killed part way.
5. Stable scan cursors: a cursor names the last record returned (its sequence number in SQL and object storage, its id in the file backend), so deleting or updating records between pages returns every surviving record exactly once. File backend limit: if every record of a page and the record after it are deleted between two calls, the cursor falls back to the old position.
6. Erasure: an erased record is no longer readable through the backend, including journal lines and folded copies (see the limits below for the backend's own history).

## Deployment: one host or several

| Backend | Several processes on one host | Several hosts (replicas) | Pre-action check state (decision chain, approvals, budgets, revocations) |
|---|---|---|---|
| `postgres` | yes | yes | in the database (`policy` ledger): one decision chain per tenant, or per agent or session within a tenant (`chain_scope`). Each write is one transaction on a connection of its own that holds the chain's transaction-scoped advisory lock (keys include the database and schema, so deployments in other schemas never wait on it); a second use of an approval anywhere in the tenant is refused by a unique index, a budget row only moves if unchanged since read and within its limit; a signed tenant checkpoint covers every chain |
| `s3`, `azure` (`gcs` experimental) with conditional writes | yes | yes | in the bucket (`policy` document), each write conditional on the object version read. The append-only ledger lists (decision chains, effect keys, calls, checkpoints) roll into sealed segment objects of 256 rows, so the object rewritten on every write holds only their tails, plus approvals, budgets and revocations. All chains of a tenant still share that one object, so on object storage chains do not write in parallel, and chain leases are polled every 50 ms: for low decision rates only. The endpoint must prove conditional writes when the store opens, or the store (and the check) refuses to start; with `single_writer = true` the check refuses to start unless `ATTESTIX_POLICY_SINGLE_WRITER=1` states that exactly one decision point writes, and then refuses to write while another writer's claim (`claims/` in the bucket, refreshed every 20 s) is under 90 s old. Records lost to two unconditional writers cannot be detected afterwards |
| `sqlite` | yes | no | local files next to `decisions.jsonl` (OS file lock); the instance warns when it sees other hosts on the same log |
| `file` (default) | yes | no (no shared or network file systems) | the same local files |
| `memory` | one process | no | the same local files |

Run several replicas only on Postgres (or object storage at low rates). On SQLite and files, replicas on several hosts do not share approvals or budgets.

Chains and throughput. `chain_scope` (or `ATTESTIX_POLICY_CHAIN_SCOPE`) picks the chain a decision is written to: `tenant` (default, one chain per tenant), `agent` (one per agent id) or `session` (one per `session_id`, else per agent). For several replicas use `agent`: about twice the throughput of `tenant` with the defaults and safe with threaded processes. Do not make `session` the default: callers choose session ids, so they choose the number of chains. Under heavy load `session` scope is the slowest: at 192 callers in the final check its p99 was about 9 s, close to the 10 s retry deadline after which a call is refused. On Postgres a write attempt is one transaction on a connection of its own that holds the chain's transaction-scoped advisory lock (lock waits end after 5 s and the attempt is retried; no session lock is held across pooled connections), so writers of one chain queue first come, first served and writers of different chains do not wait for each other, whatever the number of threads. Single-use approvals and budgets stay atomic across all chains of the tenant (unique index, conditional budget rows). Decision ids carry their chain (`<chain>.<id>`). The action-log entry v2 that mirrors each effect (`log_actions=True`, the default) goes to the agent's action log and the tenant's audit event chain, which are one serial list per tenant: it is written in the effect's transaction, so with the default every effect also queues on that tenant-wide list, and the scope buys less. Replicas must share the server signing key (or one KMS key): checkpoints signed by another replica's key are not trusted, so each append then rebuilds the tenant's audit checkpoint from the whole chain. Measured on the test VM (8 vCPUs, Postgres 16 pinned to 2 of them; each check a `before_action` plus `after_action`; 8 callers in 3 containers with 3, 3 and 2 callers, or in 1 container; 3 rounds of 15 s; replicas sharing the server key), checks per second:

| `log_actions` | `agent`, 3 containers | `tenant`, 3 containers | `agent`, 1 container |
|---|---|---|---|
| `True` (default) | 228 to 243 | 107 to 112 | 176 to 187 |
| `"background"` | 592 to 1,005 (entries written: 280 to 360) | 132 to 178 | 640 to 763 (entries written: about 310 to 340) |
| `False` | 645 to 664 | 150 to 151 | 790 to 829 |

No call was refused in any run. With `"background"` the entries are written by a worker thread per process, up to 64 per transaction, and the figure is what callers saw: the queue then took 16 to 27 s more to write in `agent` scope, so the entries kept up only at about 280 to 360 per second, and a queue that grows is lost if the process crashes. The signed effect record is written before the call returns in every setting. With 2 or 4 processes of 8 or 16 threads in each of 3 containers (up to 192 callers), every scope ran without a refusal and with a longest call of 0.9 to 6.9 s (`tests/review_070/threads_host.py`). Each Postgres connection keeps its prepared statements. Each process uses up to `pool` connections (default 4) for plain reads and writes, one at start and another only when every open one is busy, plus one per section or named lock in progress (reused afterwards). Size `max_connections` for processes times (`pool` plus threads).

Proof across chains. Each chain verifies on its own, offline, with `decision_log_verify`, like a log file. A signed tenant checkpoint (`attestix-ledger-checkpoint/v1`: every chain's size and head record hash, linked to the previous checkpoint, signed by the operator) is written every `checkpoint_every` seconds (default 60) by a writer and by `PolicyService.checkpoint()`. `verify_log()` checks every chain, approval single use across chains and every checkpoint, so a record dropped or reordered, or a chain removed, before a checkpoint is reported (`dropped_or_reordered`). The checkpoint chain lives in the same database, so it is protected three ways: every decision record names the newest checkpoint its writer knew (`cp`), so deleting that checkpoint, or all of them, is reported (`checkpoint_missing`); each host appends the checkpoints it writes to `policy-checkpoints.witness.jsonl` in its data directory; and `ProvenanceService.anchor_tick()` commits to the newest checkpoint of every tenant, so the anchoring providers pin it outside the database. The witness file and anchor ticks are checked even when no checkpoint is left: a ledger with no checkpoint, or with a first checkpoint other than the one they saw, fails (`checkpoint_missing` or `ledger_replaced`), so deleting every checkpoint with later records, or the whole ledger, is detected on a host that wrote a checkpoint. After recreating a ledger on purpose, verify with `allow_new_ledger=True`. `verify_log(expected_checkpoint={"seq": ..., "hash": ...})` checks a copy kept anywhere else. Anchor ticks are stored in the same database as the ledger; against someone who can write that database, the protection is the external anchor receipts (and the witness files of other hosts), not the stored ticks. What stays undetectable without one of these external copies: records written after the newest checkpoint (their chain's hashes cover them, nothing else does), a chain born after it, and a rollback of the newest checkpoint together with every record after the one before it, which reads as an older ledger. Take a checkpoint, and anchor it, before an export.

## Concurrency and cost

1. Locks. The file backend has one lock per data directory: every write, from any thread or process, waits for it. SQLite, Postgres and object storage take no global lock: `storage_transaction()` without a scope is free there, and every write is a compare-and-set instead: chain appends check the head they read, record updates replace a record only if it is still exactly as read (`swap`), and inserts that must be unique (a status-list index, an idempotency key, one compliance profile per agent) fail if the record already exists. A writer that loses re-reads and retries with a jittered backoff, so nothing is lost and no chain forks. A named scope (`storage_transaction("job:x")`) is still an exclusive lock across processes (a Postgres advisory lock, a SQLite lock file, an object-store lease) for callers that need one.
2. Postgres serializes the writers of one list (for example one tenant's audit events) for the length of one short database transaction, with a per-list advisory lock; writers of other lists run in parallel. SQLite runs one writer at a time per file (WAL, `BEGIN IMMEDIATE`, a 10 s busy timeout), as SQLite does.
3. Appends cost O(log n), not O(n). Each provenance action log and each tenant's audit event chain keeps its RFC 9162 compact range (the O(log n) subtree hashes) in its checkpoint row. Before an append, the range must match the stored signed checkpoint (size and root) and end at the log's newest entry; the new entry and the new signed checkpoint are then written in one conditional write. The checkpoint format and full-log verification are unchanged and agree with the incremental root. What is not checked at append time any more: an entry edited in the middle of the log (only the tail and the range are read). Such an edit is never signed into validity, because the new checkpoint is built from the stored range, not from the entries, and full verification (`attestix audit`) reports it.
4. One durable record per log append. An action-log entry, its checkpoint, its audit event and the event's checkpoint are written together: one database transaction (SQLite, Postgres) or one line of the data directory's write-ahead log `attestix.journal` (file backend). A crash leaves all four or none, and the call returns only after the record is durable. Object storage cannot write two objects atomically: there the entry is written first and taken back out if its event cannot be written.
5. File backend, honestly. One fsync per record, taken after the lock is released (several fsyncs can be in flight; each writer is acknowledged after its own), and a blocking `flock` instead of a polling lock. Readers replay only the new tail of the write-ahead log. The whole of each document is still held in memory, and the write-ahead log is folded into the JSON files once it reaches 16 MB, which rewrites every document: memory and that periodic fold grow with the data. It is for one host and modest logs; use SQLite or Postgres for large logs. Documents written by 0.7.0 record the last folded log line in `_wal_seq`; per-document `.journal` files from earlier builds are still read and folded, never written. Back up `attestix.journal` and `attestix.journal.base` together with the JSON files, and do not run 0.6.x on a 0.7.0 data directory (`docs/migration-0.7.0.md`).
6. Verify reads only the record it needs (its stored rows and the kept revoked ids, by indexed id) and takes no lock. The file backend answers from its cache while the files are unchanged (one stat call), so a revocation written by any process is seen by the next verify. Delegation chains look up only the jtis they contain. Public keys, issuer assertion keys and this instance's signed status list are cached by their content (a revocation changes the list's key, and the list is re-signed at least every 5 minutes).

## Postgres

1. Connect as a role that is not a superuser and has no `BYPASSRLS`; Attestix refuses such roles because row-level security would not apply to them.
2. Attestix creates `attestix_records` (one row per record: tenant, collection, list key, sequence, record id, JSON body), `attestix_tenants` and `attestix_schema`, enables and forces row-level security, and adds a policy on the per-transaction setting `attestix.tenant`. A session that has not set the tenant sees no rows; a session for tenant A cannot read or write tenant B's rows, even with hand-written SQL.
3. For production, let an administrator create the tables and grant the runtime role only `SELECT, INSERT, UPDATE, DELETE`. A role that owns the tables could turn row-level security off.
4. `schema` puts the tables in their own schema (several installs in one database).
5. TLS (rustls): `sslmode=verify-full` checks the server's certificate chain and host name. `sslmode=require` is treated the same; there is no unverified TLS mode, and `verify-ca` is refused. Trust comes from `ca_file` (or `sslrootcert=` in the URL) when set, else the public webpki roots. Plain connections are allowed only to a unix socket or localhost (no `sslmode`, or `prefer`), or with an explicit `sslmode=disable` on a trusted private network.
6. `attestix_tenants` lists tenant names (not their data) to every session, so migration can enumerate tenants.

## Object storage

S3, Azure Blob and GCS are supported, not the default. Each tenant's document is one object, written only if its version still matches (create-if-absent for the first write). Use it for low write rates:

1. Every write reads and rewrites that tenant's whole document object, so cost grows with the collection. The pre-action check's ledger is the exception: its append-only lists roll into immutable sealed segment objects (`<document>.seg/`, 256 rows each, written before the index that names them, checked against the digest in their name when read, and cached once read), so its object holds only their tails. A changed or missing segment makes `verify_log()` report `segment_invalid`.
2. Listing and migration cost one request per page of objects.
3. Named-scope locks are leases in the bucket (`locks/`), taken over after 30 seconds if the holder died; each write renews them. Release is conditional on the lease version the holder wrote, so a holder whose lease was taken over never releases the new holder's lease.
4. At open, Attestix writes and deletes a probe object to check that the endpoint enforces conditional writes. An endpoint that does not is refused. Set `single_writer = true` only if exactly one process ever writes; Attestix then skips the probe, writes unconditionally and does not lock across hosts.

Object storage suits immutable artefacts (checkpoints, receipts, export bundles) best. For a shared multi-writer record store, use Postgres.

## Moving between backends

```
attestix migrate --from file:///home/me/.attestix --to /etc/attestix/postgres.toml
```

Each side is a URL (`file:///dir`, `sqlite:///path.db`, `postgres://user@host/db`, `s3://`, `az://`, `gs://`, or `memory`) or a TOML file with a `[storage]` table (needed for credentials). The command:

1. Refuses a destination that already holds records.
2. Copies every tenant and collection record for record.
3. Compares sha256 digests of each record's RFC 8785 form, in order, per tenant and list; the chain heads of every audit chain and action log; and the verdicts of the checkpoint and signature verifiers on the source and on the destination.
4. Prints a JSON report and exits 1 on any mismatch, 2 if a store cannot be opened.
5. Only reads the source: it is opened read-only and never changed or deleted.

Run it with the same data directory (signing key) the source was written with, so the signature checks can verify.

## Limits: erased data in the backend's own history

Attestix removes erased records from what it stores and reads. Some backends keep older bytes on their own:

1. Postgres keeps deleted rows in the table files until `VACUUM` reuses the space, and in WAL archives, replicas and backups.
2. Object stores with versioning or soft delete keep earlier object versions until they are purged.
3. SQLite (with `secure_delete` and a WAL checkpoint after erasure) overwrites erased rows in the database file, but file system snapshots and backups still hold them.
4. The file backend rewrites the document and its `.bak` copy and removes the journal, but backups and snapshots are outside its reach.

So for personal data, either purge those copies (vacuum, delete object versions, rotate backups) or encrypt the data with a per-subject key and delete the key (crypto-shredding; the private action log does this with `ProvenanceService.erase_payloads`).
