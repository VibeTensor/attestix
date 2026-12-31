//! Attestix storage contract (portable design V1.1, section 8).
//!
//! One row per record. A partition is one `(tenant, collection)`; inside it each
//! document key (`agents`, `events`, `scores`, ...) holds rows of one kind:
//! `l` list rows ordered by `seq`, `m` map entries keyed by `record_id`, or one
//! `v` value row (seq 0). The unique key `(tenant, collection, key, seq)` is the
//! compare-and-set on a chain head: an append with an expected head inserts at
//! head + 1, so two hosts cannot both extend the same head.
//!
//! Bodies are JSON text written by the caller and stored byte for byte, so the
//! records a signature covers are never re-encoded by the store.

use serde::Deserialize;

pub mod blob;
pub mod pg;
mod sql;
pub mod sqlite;

/// One stored record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub key: String,
    /// `l` list row, `m` map entry, `v` whole value.
    pub kind: String,
    pub seq: i64,
    pub record_id: Option<String>,
    pub body: String,
}

/// A record operation. The same operations as the file journal
/// (`attestix/storage/file_repository.py::_apply_ops`), with JSON bodies as text.
/// `filter` pairs are `(field, JSON value)`; a row matches when every top-level
/// field equals the value (a missing field equals `null`).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    Append {
        key: String,
        body: String,
        #[serde(default)]
        id: Option<String>,
    },
    /// Replace the first matching list row; append when none matches and `upsert`.
    PutBy {
        key: String,
        filter: Vec<(String, String)>,
        body: String,
        #[serde(default)]
        upsert: bool,
        /// Record id of the row when `upsert` appends it.
        #[serde(default)]
        id: Option<String>,
    },
    /// Delete the first matching list row, or every one with `all`.
    DelBy {
        key: String,
        filter: Vec<(String, String)>,
        #[serde(default)]
        all: bool,
        /// Restrict to this record id (indexed) when the filter is on the id.
        #[serde(default)]
        id: Option<String>,
    },
    /// Set one map entry.
    PutKey {
        key: String,
        sub: String,
        body: String,
    },
    /// Compare-and-swap one record: replace the first list row whose body is
    /// exactly `old` (as read), else `Error::Conflict` (someone changed it).
    Swap {
        key: String,
        old: String,
        body: String,
        #[serde(default)]
        id: Option<String>,
    },
    /// Insert unless a list row matches `filter`: then `Error::Conflict`, or
    /// nothing with `if_absent`. A filter field `""` matches the whole body.
    AddUnique {
        key: String,
        filter: Vec<(String, String)>,
        body: String,
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        if_absent: bool,
    },
}

/// A precondition checked in the same transaction as the operations.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "guard", rename_all = "snake_case")]
pub enum Guard {
    /// The last list seq of `key` is still `head` (chain compare-and-set).
    Head { key: String, head: i64 },
    /// The first list row matching `filter` is still `expected` (exact body),
    /// or there is still none when `expected` is null (per-record compare-and-set).
    Row {
        key: String,
        filter: Vec<(String, String)>,
        expected: Option<String>,
        #[serde(default)]
        id: Option<String>,
    },
}

/// One partition's part of a multi-partition atomic write.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Batch {
    pub tenant: String,
    pub collection: String,
    pub ops: Vec<Op>,
    #[serde(default)]
    pub guards: Vec<Guard>,
}

impl Guard {
    pub fn key(&self) -> &str {
        match self {
            Guard::Head { key, .. } | Guard::Row { key, .. } => key,
        }
    }
}

impl Op {
    pub fn key(&self) -> &str {
        match self {
            Op::Append { key, .. }
            | Op::PutBy { key, .. }
            | Op::DelBy { key, .. }
            | Op::PutKey { key, .. }
            | Op::Swap { key, .. }
            | Op::AddUnique { key, .. } => key,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// The expected head moved: another writer got there first.
    Conflict,
    Invalid(String),
    Backend(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Conflict => write!(f, "conflict: the expected head moved"),
            Error::Invalid(m) => write!(f, "{m}"),
            Error::Backend(m) => write!(f, "storage backend error: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// The repository contract every SQL backend implements; the conformance
/// tests in `tests/` and `tests/contract/` run the same cases on each.
pub trait Repository: Send {
    /// Every row of a partition, ordered by key then seq.
    fn load(&mut self, tenant: &str, collection: &str) -> Result<Vec<Row>>;
    /// The last list row of `key` (the chain head), if any.
    fn last(&mut self, tenant: &str, collection: &str, key: &str) -> Result<Option<Row>>;
    /// List rows of `key` with seq > `after`, at most `limit`, in order.
    fn scan(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        after: i64,
        limit: i64,
    ) -> Result<Vec<Row>>;
    /// First list row of `key` matching `filter`.
    fn find(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: &[(String, String)],
    ) -> Result<Option<Row>>;
    /// Apply `ops` in one transaction after checking every guard, else
    /// `Error::Conflict` and nothing is written.
    fn apply(&mut self, tenant: &str, collection: &str, ops: &[Op], guards: &[Guard])
        -> Result<()>;
    /// Several partitions in one transaction (one commit, one fsync): all
    /// guards hold and every operation applies, or nothing is written.
    fn apply_many(&mut self, batch: &[Batch]) -> Result<()>;
    /// The last list row of `key` matching `filter`.
    fn find_last(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: &[(String, String)],
    ) -> Result<Option<Row>>;
    /// Every list row of `key` with this record id (indexed), in order.
    fn lookup(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        record_id: &str,
    ) -> Result<Vec<Row>>;
    /// The stored schema version (2 once record ids are filled in).
    fn schema_version(&mut self) -> Result<i64>;
    /// Fill in missing record ids from the bodies, `(collection, key, field)`
    /// with field `""` for scalar rows, then mark the schema as version 2.
    fn backfill_ids(&mut self, spec: &[(String, String, String)]) -> Result<()>;
    /// Replace a whole partition (import, migration, erasure) in one transaction.
    /// With `expected`, only if the partition still holds exactly those rows
    /// (as read by `load`), else `Error::Conflict`.
    fn replace(
        &mut self,
        tenant: &str,
        collection: &str,
        rows: &[Row],
        expected: Option<&[Row]>,
    ) -> Result<()>;
    /// Every `(tenant, collection)` holding rows.
    fn partitions(&mut self) -> Result<Vec<(String, String)>>;
    /// Exclusive lock on `scope` across processes (and hosts where the backend
    /// can). Returns false on timeout.
    fn lock(&mut self, scope: &str, timeout_ms: u64) -> Result<bool>;
    fn unlock(&mut self, scope: &str) -> Result<()>;
    /// Make deleted rows unreadable from backend files where possible.
    fn after_erase(&mut self) -> Result<()>;
    /// Start a locked section (Postgres): one transaction on this connection
    /// holding the transaction-scoped locks of these `(tenant, collection,
    /// key)`s until `end`. Other backends have none.
    fn begin(&mut self, _keys: &[(String, String, String)], _timeout_ms: u64) -> Result<()> {
        Err(Error::Invalid("this backend has no locked sections".into()))
    }
    /// End the section: commit (a conflict if it cannot) or roll back.
    fn end(&mut self, _commit: bool) -> Result<()> {
        Ok(())
    }
    /// More locks inside an open section (nested sections).
    fn lock_more(&mut self, _keys: &[(String, String, String)]) -> Result<()> {
        Err(Error::Invalid("this backend has no locked sections".into()))
    }

    /// Compare-and-set append: insert `body` as the next list row of `key` only
    /// if the head is still `expected_head`. Returns the new head.
    fn append(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        body: &str,
        expected_head: i64,
    ) -> Result<i64> {
        let op = Op::Append {
            key: key.into(),
            body: body.into(),
            id: None,
        };
        self.apply(
            tenant,
            collection,
            std::slice::from_ref(&op),
            &[Guard::Head {
                key: key.into(),
                head: expected_head,
            }],
        )?;
        Ok(expected_head + 1)
    }
}

/// Field names go into a JSON path, so only plain names are accepted.
pub(crate) fn check_field(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-.:@".contains(c));
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("invalid field name {name:?}")))
    }
}

pub(crate) fn check_name(what: &str, name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 256 || name.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(format!("invalid {what} name")));
    }
    Ok(())
}

#[cfg(feature = "python")]
pub mod python;
