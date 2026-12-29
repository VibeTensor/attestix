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
| `postgres` | `url`, `password`, `schema`, `ca_file` | Row-level tenant isolation enforced by the database. See below. |
| `s3` | `url` (`s3://bucket/prefix`), `endpoint`, `region`, `access_key_id`, `secret_access_key`, `allow_http`, `single_writer` | Also S3-compatible stores that honour `If-None-Match` and `If-Match`. |
| `azure` | `url` (`az://container/prefix`), `account`, `access_key`, `endpoint`, `use_emulator`, `allow_http`, `single_writer` | With `use_emulator = true` the Azurite URL comes from `AZURITE_BLOB_STORAGE_URL`. |
| `gcs` | `url` (`gs://bucket/prefix`), `service_account_key`, `single_writer` | |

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

## Postgres

1. Connect as a role that is not a superuser and has no `BYPASSRLS`; Attestix refuses such roles because row-level security would not apply to them.
2. Attestix creates `attestix_records` (one row per record: tenant, collection, list key, sequence, record id, JSON body), `attestix_tenants` and `attestix_schema`, enables and forces row-level security, and adds a policy on the per-transaction setting `attestix.tenant`. A session that has not set the tenant sees no rows; a session for tenant A cannot read or write tenant B's rows, even with hand-written SQL.
3. For production, let an administrator create the tables and grant the runtime role only `SELECT, INSERT, UPDATE, DELETE`. A role that owns the tables could turn row-level security off.
4. `schema` puts the tables in their own schema (several installs in one database).
5. TLS (rustls): `sslmode=verify-full` checks the server's certificate chain and host name. `sslmode=require` is treated the same; there is no unverified TLS mode, and `verify-ca` is refused. Trust comes from `ca_file` (or `sslrootcert=` in the URL) when set, else the public webpki roots. Plain connections are allowed only to a unix socket or localhost (no `sslmode`, or `prefer`), or with an explicit `sslmode=disable` on a trusted private network.
6. `attestix_tenants` lists tenant names (not their data) to every session, so migration can enumerate tenants.

## Object storage

S3, Azure Blob and GCS are supported, not the default. Each tenant's document is one object, written only if its version still matches (create-if-absent for the first write). Use it for low write rates:

1. Every write reads and rewrites that tenant's whole document object, so cost grows with the collection.
2. Listing and migration cost one request per page of objects.
3. Locks are leases in the bucket (`locks/`), taken over after 30 seconds if the holder died. Release is conditional on the lease version the holder wrote, so a holder whose lease was taken over never releases the new holder's lease.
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
