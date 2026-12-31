//! `attestix_core.storage`: the SQL repositories and the object store client.
//! Calls release the GIL while they wait on the database or the network.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::blob::{Blob, Version, When};
use crate::pg::Pg;
use crate::sqlite::Sqlite;
use crate::{Batch, Error, Guard, Op, Repository, Row};

pyo3::create_exception!(storage, StorageError, pyo3::exceptions::PyRuntimeError);

fn err(e: Error) -> PyErr {
    StorageError::new_err(e.to_string())
}

type RowT = (String, String, i64, Option<String>, String);

fn tup(r: Row) -> RowT {
    (r.key, r.kind, r.seq, r.record_id, r.body)
}

type Opener = Box<dyn Fn() -> crate::Result<Box<dyn Repository>> + Send + Sync>;

/// A small pool of connections (one for SQLite): a call takes a free
/// connection, so threads of one process do not queue behind one connection.
/// Connections after the first open only when every open one is busy, so a
/// single-threaded process (or each forked worker) holds one.
///
/// Postgres named locks and locked sections never use a pooled connection: each
/// held lock or open section has a dedicated connection (reused from `spare`),
/// so a thread waiting for a lock never holds a connection another thread needs
/// to release one. A section is itself an `SqlStore` over its one connection.
#[pyclass(name = "SqlStore", module = "attestix_core.storage")]
struct SqlStore {
    slots: Vec<Mutex<Option<Box<dyn Repository>>>>,
    open: Option<Opener>,
    next: AtomicUsize,
    spare: Mutex<Vec<Box<dyn Repository>>>,
    held: Mutex<HashMap<String, Box<dyn Repository>>>,
    parent: Option<Py<SqlStore>>,
}

fn poisoned() -> Error {
    Error::Backend("store lock poisoned".into())
}

impl SqlStore {
    fn new(first: Box<dyn Repository>, size: usize, open: Option<Opener>) -> Self {
        let mut slots = vec![Mutex::new(Some(first))];
        slots.extend((1..size).map(|_| Mutex::new(None)));
        SqlStore {
            slots,
            open,
            next: AtomicUsize::new(0),
            spare: Mutex::new(Vec::new()),
            held: Mutex::new(HashMap::new()),
            parent: None,
        }
    }

    /// A connection of its own (a spare one, else a new one).
    fn dedicated(&self) -> crate::Result<Box<dyn Repository>> {
        if let Some(c) = self.spare.lock().map_err(|_| poisoned())?.pop() {
            return Ok(c);
        }
        let open = self.open.as_ref().ok_or_else(poisoned)?;
        open()
    }

    /// Keep a dedicated connection for reuse (at most as many as the pool).
    fn give_back(&self, conn: Box<dyn Repository>) {
        if let Ok(mut spare) = self.spare.lock() {
            if spare.len() < self.slots.len() {
                spare.push(conn);
            }
        }
    }

    fn fill(&self, slot: &mut Option<Box<dyn Repository>>) -> crate::Result<()> {
        if slot.is_none() {
            let open = self.open.as_ref().ok_or_else(poisoned)?;
            *slot = Some(open()?);
        }
        Ok(())
    }

    fn run<T: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&mut dyn Repository) -> crate::Result<T> + Send,
    ) -> PyResult<T> {
        py.detach(|| {
            let n = self.slots.len();
            let start = self.next.fetch_add(1, Ordering::Relaxed);
            // A free open connection first, then a new one, then wait for the first.
            for i in 0..n {
                if let Ok(mut g) = self.slots[(start + i) % n].try_lock() {
                    if let Some(r) = g.as_mut() {
                        return f(r.as_mut());
                    }
                }
            }
            for i in 0..n {
                if let Ok(mut g) = self.slots[(start + i) % n].try_lock() {
                    if g.is_none() {
                        self.fill(&mut g)?;
                        return f(g.as_mut().ok_or_else(poisoned)?.as_mut());
                    }
                }
            }
            let mut g = self.slots[0].lock().map_err(|_| poisoned())?;
            f(g.as_mut().ok_or_else(poisoned)?.as_mut())
        })
        .map_err(err)
    }

    /// The connection a named lock lives on (session locks need the same one).
    fn run_on<T: Send>(
        &self,
        py: Python<'_>,
        scope: &str,
        f: impl FnOnce(&mut dyn Repository) -> crate::Result<T> + Send,
    ) -> PyResult<T> {
        let mut h = DefaultHasher::new();
        scope.hash(&mut h);
        let i = (h.finish() as usize) % self.slots.len();
        py.detach(|| {
            let mut g = self.slots[i].lock().map_err(|_| poisoned())?;
            self.fill(&mut g)?;
            f(g.as_mut().ok_or_else(poisoned)?.as_mut())
        })
        .map_err(err)
    }
}

#[pymethods]
impl SqlStore {
    fn load(&self, py: Python<'_>, tenant: &str, collection: &str) -> PyResult<Vec<RowT>> {
        Ok(self
            .run(py, |r| r.load(tenant, collection))?
            .into_iter()
            .map(tup)
            .collect())
    }
    fn last(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        key: &str,
    ) -> PyResult<Option<RowT>> {
        Ok(self.run(py, |r| r.last(tenant, collection, key))?.map(tup))
    }
    fn scan(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        key: &str,
        after: i64,
        limit: i64,
    ) -> PyResult<Vec<RowT>> {
        Ok(self
            .run(py, |r| r.scan(tenant, collection, key, after, limit))?
            .into_iter()
            .map(tup)
            .collect())
    }
    fn find(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: Vec<(String, String)>,
    ) -> PyResult<Option<RowT>> {
        Ok(self
            .run(py, |r| r.find(tenant, collection, key, &filter))?
            .map(tup))
    }
    /// Apply ops (JSON list) after the guards (JSON list). False when a guard
    /// or a compare-and-swap lost, or another writer took the sequence number.
    #[pyo3(signature = (tenant, collection, ops_json, guards_json="[]"))]
    fn apply(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        ops_json: &str,
        guards_json: &str,
    ) -> PyResult<bool> {
        let ops: Vec<Op> = serde_json::from_str(ops_json)
            .map_err(|e| StorageError::new_err(format!("invalid operations: {e}")))?;
        let guards: Vec<Guard> = serde_json::from_str(guards_json)
            .map_err(|e| StorageError::new_err(format!("invalid guards: {e}")))?;
        match self.run(py, |r| match r.apply(tenant, collection, &ops, &guards) {
            Err(Error::Conflict) => Ok(false),
            other => other.map(|()| true),
        }) {
            Ok(v) => Ok(v),
            Err(e) => Err(e),
        }
    }
    /// Replace a partition; with `expected` (rows from `load`) only if it still
    /// holds exactly those rows. False when it changed (compare-and-set lost).
    #[pyo3(signature = (tenant, collection, rows, expected=None))]
    fn replace(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        rows: Vec<RowT>,
        expected: Option<Vec<RowT>>,
    ) -> PyResult<bool> {
        let to_rows = |v: Vec<RowT>| -> Vec<Row> {
            v.into_iter()
                .map(|(key, kind, seq, record_id, body)| Row {
                    key,
                    kind,
                    seq,
                    record_id,
                    body,
                })
                .collect()
        };
        let rows = to_rows(rows);
        let expected = expected.map(to_rows);
        self.run(py, |r| {
            match r.replace(tenant, collection, &rows, expected.as_deref()) {
                Err(Error::Conflict) => Ok(false),
                other => other.map(|()| true),
            }
        })
    }
    /// Several partitions in one transaction (JSON list of {tenant, collection,
    /// ops, guards}). False when any guard or compare-and-set lost.
    fn apply_many(&self, py: Python<'_>, batch_json: &str) -> PyResult<bool> {
        let batch: Vec<Batch> = serde_json::from_str(batch_json)
            .map_err(|e| StorageError::new_err(format!("invalid batch: {e}")))?;
        self.run(py, |r| match r.apply_many(&batch) {
            Err(Error::Conflict) => Ok(false),
            other => other.map(|()| true),
        })
    }
    fn find_last(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: Vec<(String, String)>,
    ) -> PyResult<Option<RowT>> {
        Ok(self
            .run(py, |r| r.find_last(tenant, collection, key, &filter))?
            .map(tup))
    }
    fn lookup(
        &self,
        py: Python<'_>,
        tenant: &str,
        collection: &str,
        key: &str,
        record_id: &str,
    ) -> PyResult<Vec<RowT>> {
        Ok(self
            .run(py, |r| r.lookup(tenant, collection, key, record_id))?
            .into_iter()
            .map(tup)
            .collect())
    }
    fn schema_version(&self, py: Python<'_>) -> PyResult<i64> {
        self.run(py, |r| r.schema_version())
    }
    fn backfill_ids(&self, py: Python<'_>, spec: Vec<(String, String, String)>) -> PyResult<()> {
        self.run(py, |r| r.backfill_ids(&spec))
    }
    fn partitions(&self, py: Python<'_>) -> PyResult<Vec<(String, String)>> {
        self.run(py, |r| r.partitions())
    }
    fn lock(&self, py: Python<'_>, scope: &str, timeout_ms: u64) -> PyResult<bool> {
        if self.open.is_none() {
            return self.run_on(py, scope, |r| r.lock(scope, timeout_ms));
        }
        if self
            .held
            .lock()
            .map_err(|_| err(poisoned()))?
            .contains_key(scope)
        {
            return Ok(true);
        }
        let mut conn = py.detach(|| self.dedicated()).map_err(err)?;
        let got = py.detach(|| conn.lock(scope, timeout_ms));
        match got {
            Ok(true) => {
                self.held
                    .lock()
                    .map_err(|_| err(poisoned()))?
                    .insert(scope.to_string(), conn);
                Ok(true)
            }
            Ok(false) => {
                self.give_back(conn);
                Ok(false)
            }
            Err(e) => Err(err(e)),
        }
    }
    fn unlock(&self, py: Python<'_>, scope: &str) -> PyResult<()> {
        if self.open.is_none() {
            return self.run_on(py, scope, |r| r.unlock(scope));
        }
        let conn = self.held.lock().map_err(|_| err(poisoned()))?.remove(scope);
        if let Some(mut conn) = conn {
            py.detach(|| conn.unlock(scope)).map_err(err)?;
            self.give_back(conn);
        }
        Ok(())
    }
    /// Open a locked section on a dedicated connection: one transaction that
    /// holds the transaction-scoped locks of `keys` (`(tenant, collection,
    /// key)`). Returns the section (a store over that connection) or None when
    /// a lock wait ran over `timeout_ms` or hit a deadlock (retry).
    fn begin(
        slf: &Bound<'_, Self>,
        keys: Vec<(String, String, String)>,
        timeout_ms: u64,
    ) -> PyResult<Option<SqlStore>> {
        let py = slf.py();
        let guard = slf.borrow();
        let me: &SqlStore = &guard;
        let mut conn = py.detach(|| me.dedicated()).map_err(err)?;
        match py.detach(|| conn.begin(&keys, timeout_ms)) {
            Ok(()) => {
                let mut section = SqlStore::new(conn, 1, None);
                section.parent = Some(slf.clone().unbind());
                Ok(Some(section))
            }
            Err(Error::Conflict) => {
                me.give_back(conn);
                Ok(None)
            }
            Err(e) => Err(err(e)),
        }
    }
    /// Inside a section: take the locks of more keys now (a nested section).
    /// False when a lock wait ran over the section's timeout or deadlocked.
    fn lock_more(&self, py: Python<'_>, keys: Vec<(String, String, String)>) -> PyResult<bool> {
        self.run(py, |r| match r.lock_more(&keys) {
            Err(Error::Conflict) => Ok(false),
            other => other.map(|()| true),
        })
    }
    /// End a section: commit (False when it could not and rolled back, so the
    /// caller retries) or roll back. The connection goes back to the store.
    fn end(&self, py: Python<'_>, commit: bool) -> PyResult<bool> {
        let conn = self.slots[0].lock().map_err(|_| err(poisoned()))?.take();
        let Some(mut conn) = conn else {
            return Ok(false);
        };
        let r = py.detach(|| conn.end(commit));
        let give = |c: Box<dyn Repository>| {
            if let Some(p) = &self.parent {
                p.borrow(py).give_back(c);
            }
        };
        match r {
            Ok(()) => {
                give(conn);
                Ok(true)
            }
            Err(Error::Conflict) => {
                give(conn);
                Ok(false)
            }
            Err(e) => Err(err(e)),
        }
    }
    fn after_erase(&self, py: Python<'_>) -> PyResult<()> {
        self.run(py, |r| r.after_erase())
    }
}

#[pyfunction]
fn open_sqlite(py: Python<'_>, path: &str) -> PyResult<SqlStore> {
    let s = py.detach(|| Sqlite::open(path)).map_err(err)?;
    Ok(SqlStore::new(Box::new(s), 1, None))
}

#[pyfunction]
#[pyo3(signature = (url, password=None, schema=None, ca_file=None, pool=4))]
fn open_postgres(
    py: Python<'_>,
    url: &str,
    password: Option<&str>,
    schema: Option<&str>,
    ca_file: Option<&str>,
    pool: usize,
) -> PyResult<SqlStore> {
    let first = py
        .detach(|| Pg::open(url, password, schema, ca_file))
        .map_err(err)?;
    let (url, password, schema, ca_file) = (
        url.to_string(),
        password.map(str::to_string),
        schema.map(str::to_string),
        ca_file.map(str::to_string),
    );
    let open: Opener = Box::new(move || {
        Pg::open(
            &url,
            password.as_deref(),
            schema.as_deref(),
            ca_file.as_deref(),
        )
        .map(|p| Box::new(p) as Box<dyn Repository>)
    });
    Ok(SqlStore::new(
        Box::new(first),
        pool.clamp(1, 32),
        Some(open),
    ))
}

#[pyclass(name = "BlobStore", module = "attestix_core.storage")]
struct BlobStore {
    inner: Blob,
}

type Ver = (Option<String>, Option<String>);

#[pymethods]
impl BlobStore {
    /// `(data, e_tag, version)` or None when absent.
    fn get<'py>(
        &self,
        py: Python<'py>,
        path: &str,
    ) -> PyResult<Option<(Bound<'py, PyBytes>, Option<String>, Option<String>)>> {
        let got = py.detach(|| self.inner.get(path)).map_err(err)?;
        Ok(got.map(|(d, v)| (PyBytes::new(py, &d), v.e_tag, v.version)))
    }
    /// `when` is always, absent or match. Returns `(e_tag, version)`, or None
    /// when the object exists (absent) or changed (match).
    #[pyo3(signature = (path, data, when, e_tag=None, version=None))]
    fn put(
        &self,
        py: Python<'_>,
        path: &str,
        data: Vec<u8>,
        when: &str,
        e_tag: Option<String>,
        version: Option<String>,
    ) -> PyResult<Option<Ver>> {
        let when = match when {
            "always" => When::Always,
            "absent" => When::Absent,
            "match" => When::Matches(Version { e_tag, version }),
            _ => {
                return Err(StorageError::new_err(
                    "when must be always, absent or match",
                ))
            }
        };
        let r = py
            .detach(|| self.inner.put(path, data, when))
            .map_err(err)?;
        Ok(r.map(|v| (v.e_tag, v.version)))
    }
    fn delete(&self, py: Python<'_>, path: &str) -> PyResult<()> {
        py.detach(|| self.inner.delete(path)).map_err(err)
    }
    fn list(&self, py: Python<'_>, prefix: &str) -> PyResult<Vec<String>> {
        py.detach(|| self.inner.list(prefix)).map_err(err)
    }
}

#[pyfunction]
fn open_object(
    py: Python<'_>,
    kind: &str,
    options: HashMap<String, String>,
) -> PyResult<BlobStore> {
    let b = py.detach(|| Blob::open(kind, &options)).map_err(err)?;
    Ok(BlobStore { inner: b })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SqlStore>()?;
    m.add_class::<BlobStore>()?;
    m.add_function(wrap_pyfunction!(open_sqlite, m)?)?;
    m.add_function(wrap_pyfunction!(open_postgres, m)?)?;
    m.add_function(wrap_pyfunction!(open_object, m)?)?;
    m.add("StorageError", m.py().get_type::<StorageError>())?;
    Ok(())
}
