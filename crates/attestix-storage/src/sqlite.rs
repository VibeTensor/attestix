//! SQLite backend: one file per install, WAL mode, a transaction per write.
//! The file must be on a local disk; network file systems break SQLite's
//! locking (sqlite.org/howtocorrupt.html), so they are refused when detectable.

use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::types::Value;
use rusqlite::{Connection, ErrorCode, TransactionBehavior};

use crate::sql::{self, Tx, P};
use crate::{Batch, Error, Guard, Op, Repository, Result, Row};

/// File system types that are not local disks.
const NETWORK_FS: &[&str] = &[
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "9p",
    "ceph",
    "glusterfs",
    "afs",
    "lustre",
    "gpfs",
    "fuse.sshfs",
    "fuse.s3fs",
    "fuse.gcsfuse",
    "fuse.blobfuse",
    "fuse.rclone",
    "davfs",
];

pub struct Sqlite {
    conn: Connection,
    path: Option<PathBuf>,
    locks: HashMap<String, Option<File>>,
}

fn be(e: rusqlite::Error) -> Error {
    if let rusqlite::Error::SqliteFailure(f, _) = &e {
        // SQLITE_CONSTRAINT_PRIMARYKEY and _UNIQUE: another writer took the seq.
        if matches!(f.extended_code.get(), 1555 | 2067) {
            return Error::Conflict;
        }
    }
    Error::Backend(e.to_string())
}

fn values(p: &[P]) -> Vec<Value> {
    p.iter()
        .map(|v| match v {
            P::T(s) => Value::Text(s.clone()),
            P::I(i) => Value::Integer(*i),
            P::N => Value::Null,
        })
        .collect()
}

struct STx<'a>(&'a Connection);

impl Tx for STx<'_> {
    fn pg(&self) -> bool {
        false
    }
    fn rows(&mut self, sql: &str, p: &[P]) -> Result<Vec<Row>> {
        let mut st = self.0.prepare_cached(sql).map_err(be)?;
        let it = st
            .query_map(rusqlite::params_from_iter(values(p)), |r| {
                Ok(Row {
                    key: r.get(0)?,
                    kind: r.get(1)?,
                    seq: r.get(2)?,
                    record_id: r.get(3)?,
                    body: r.get(4)?,
                })
            })
            .map_err(be)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(be)
    }
    fn int(&mut self, sql: &str, p: &[P]) -> Result<Option<i64>> {
        let mut st = self.0.prepare_cached(sql).map_err(be)?;
        match st.query_row(rusqlite::params_from_iter(values(p)), |r| {
            r.get::<_, Option<i64>>(0)
        }) {
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            other => other.map_err(be),
        }
    }
    fn pairs(&mut self, sql: &str, p: &[P]) -> Result<Vec<(String, String)>> {
        let mut st = self.0.prepare_cached(sql).map_err(be)?;
        let it = st
            .query_map(rusqlite::params_from_iter(values(p)), |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(be)?;
        it.collect::<rusqlite::Result<Vec<_>>>().map_err(be)
    }
    fn exec(&mut self, sql: &str, p: &[P]) -> Result<u64> {
        let mut st = self.0.prepare_cached(sql).map_err(be)?;
        Ok(st
            .execute(rusqlite::params_from_iter(values(p)))
            .map_err(be)? as u64)
    }
}

/// The network file system holding `dir`, given the text of `/proc/mounts`.
pub fn network_fs(dir: &str, mounts: &str) -> Option<String> {
    let mut best: Option<(usize, &str)> = None;
    for line in mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(_), Some(mp), Some(ty)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let mp = mp.replace("\\040", " ");
        let under =
            dir == mp || mp == "/" || dir.starts_with(&format!("{}/", mp.trim_end_matches('/')));
        if under && best.is_none_or(|(n, _)| mp.len() >= n) {
            best = Some((mp.len(), ty));
        }
    }
    best.map(|(_, ty)| ty)
        .filter(|ty| NETWORK_FS.contains(ty))
        .map(str::to_string)
}

fn refuse_network(path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir =
        std::fs::canonicalize(dir).map_err(|e| Error::Invalid(format!("sqlite directory: {e}")))?;
    let s = dir.to_string_lossy().to_string();
    let unc = s.starts_with(r"\\?\UNC\") || (s.starts_with(r"\\") && !s.starts_with(r"\\?\"));
    let fs = if unc {
        Some("smb".to_string())
    } else {
        std::fs::read_to_string("/proc/mounts")
            .ok()
            .and_then(|m| network_fs(&s, &m))
    };
    match fs {
        Some(ty) => Err(Error::Invalid(format!(
            "the sqlite file is on a network file system ({ty}); SQLite locking is unreliable there. Use a local disk or Postgres."
        ))),
        None => Ok(()),
    }
}

impl Sqlite {
    /// Open (creating if needed) `path`, or `:memory:`.
    pub fn open(path: &str) -> Result<Self> {
        let memory = path == ":memory:";
        if !memory {
            refuse_network(Path::new(path))?;
        }
        let conn = Connection::open(path).map_err(be)?;
        conn.busy_timeout(Duration::from_secs(10)).map_err(be)?;
        // secure_delete overwrites erased rows in the file instead of leaving them in free pages.
        conn.execute_batch("PRAGMA secure_delete = ON; PRAGMA synchronous = FULL;")
            .map_err(be)?;
        if !memory {
            // Switching to WAL needs a moment alone with the file: another
            // process opening it at the same time makes it report busy.
            let deadline = Instant::now() + Duration::from_secs(10);
            let mode: String = loop {
                match conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0)) {
                    Ok(m) => break m,
                    Err(rusqlite::Error::SqliteFailure(f, _))
                        if matches!(
                            f.code,
                            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
                        ) && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => return Err(be(e)),
                }
            };
            if !mode.eq_ignore_ascii_case("wal") {
                return Err(Error::Invalid(format!(
                    "sqlite refused WAL mode (got {mode})"
                )));
            }
        }
        let mut s = Sqlite {
            conn,
            path: (!memory).then(|| PathBuf::from(path)),
            locks: HashMap::new(),
        };
        s.write(|tx| sql::init(tx))?;
        Ok(s)
    }

    fn write<T>(&mut self, f: impl FnOnce(&mut dyn Tx) -> Result<T>) -> Result<T> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(be)?;
        let out = f(&mut STx(&tx))?;
        tx.commit().map_err(be)?;
        Ok(out)
    }

    fn read<T>(&mut self, f: impl FnOnce(&mut dyn Tx) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction().map_err(be)?;
        f(&mut STx(&tx))
    }
}

impl Repository for Sqlite {
    fn load(&mut self, tenant: &str, collection: &str) -> Result<Vec<Row>> {
        self.read(|tx| sql::load(tx, tenant, collection))
    }
    fn last(&mut self, tenant: &str, collection: &str, key: &str) -> Result<Option<Row>> {
        self.read(|tx| sql::last(tx, tenant, collection, key))
    }
    fn scan(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        after: i64,
        limit: i64,
    ) -> Result<Vec<Row>> {
        self.read(|tx| sql::scan(tx, tenant, collection, key, after, limit))
    }
    fn find(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: &[(String, String)],
    ) -> Result<Option<Row>> {
        self.read(|tx| sql::find(tx, tenant, collection, key, filter))
    }
    fn apply(
        &mut self,
        tenant: &str,
        collection: &str,
        ops: &[Op],
        guards: &[Guard],
    ) -> Result<()> {
        self.write(|tx| sql::apply(tx, tenant, collection, ops, guards))
    }
    fn apply_many(&mut self, batch: &[Batch]) -> Result<()> {
        self.write(|tx| sql::apply_many(tx, batch, &mut |_, _| Ok(())))
    }
    fn find_last(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: &[(String, String)],
    ) -> Result<Option<Row>> {
        self.read(|tx| sql::find_last(tx, tenant, collection, key, filter))
    }
    fn lookup(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        record_id: &str,
    ) -> Result<Vec<Row>> {
        self.read(|tx| sql::lookup(tx, tenant, collection, key, record_id))
    }
    fn schema_version(&mut self) -> Result<i64> {
        self.read(|tx| {
            Ok(tx
                .int("SELECT MAX(version) FROM attestix_schema", &[])?
                .unwrap_or(0))
        })
    }
    fn backfill_ids(&mut self, spec: &[(String, String, String)]) -> Result<()> {
        self.write(|tx| {
            for tenant in tx.pairs(
                "SELECT DISTINCT tenant_id, tenant_id FROM attestix_records",
                &[],
            )? {
                sql::backfill(tx, &tenant.0, spec)?;
            }
            sql::mark_version(tx)
        })
    }
    fn replace(
        &mut self,
        tenant: &str,
        collection: &str,
        rows: &[Row],
        expected: Option<&[Row]>,
    ) -> Result<()> {
        self.write(|tx| sql::replace(tx, tenant, collection, rows, expected))
    }
    fn partitions(&mut self) -> Result<Vec<(String, String)>> {
        self.read(|tx| {
            tx.pairs(
                "SELECT DISTINCT tenant_id, collection FROM attestix_records ORDER BY 1, 2",
                &[],
            )
        })
    }
    fn lock(&mut self, scope: &str, timeout_ms: u64) -> Result<bool> {
        if self.locks.contains_key(scope) {
            return Ok(true);
        }
        let Some(path) = &self.path else {
            self.locks.insert(scope.into(), None); // in-memory: one process only
            return Ok(true);
        };
        let tag: String = scope
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let lock_path = format!("{}.{tag}.lock", path.display());
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| Error::Backend(format!("lock file: {e}")))?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            match file.try_lock() {
                Ok(()) => {
                    self.locks.insert(scope.into(), Some(file));
                    return Ok(true);
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(TryLockError::WouldBlock) => return Ok(false),
                Err(TryLockError::Error(e)) => {
                    return Err(Error::Backend(format!("lock file: {e}")))
                }
            }
        }
    }
    fn unlock(&mut self, scope: &str) -> Result<()> {
        self.locks.remove(scope); // dropping the file releases the lock
        Ok(())
    }
    fn after_erase(&mut self) -> Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        // Fold the WAL (which still holds the old pages) into the file and empty
        // it. A reader pinning the WAL makes the checkpoint report busy = 1 as a
        // result row (not an error), so read it and give up loudly.
        self.conn
            .busy_timeout(Duration::from_millis(200))
            .map_err(be)?;
        let mut busy = 1;
        for _ in 0..10 {
            busy = self
                .conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(be)?;
            if busy == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.conn
            .busy_timeout(Duration::from_secs(10))
            .map_err(be)?;
        if busy != 0 {
            return Err(Error::Backend(
                "could not checkpoint the SQLite WAL while another connection reads the database; the erased \
                 rows may still be in the -wal file. Retry the erasure when no other process has it open."
                    .into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::network_fs;

    #[test]
    fn finds_the_mount_holding_a_path() {
        let m = "/dev/sda1 / ext4 rw 0 0\nsrv:/x /mnt/nfs nfs4 rw 0 0\n/dev/sdb /mnt/nfs/local ext4 rw 0 0\n";
        assert_eq!(network_fs("/mnt/nfs/data", m).as_deref(), Some("nfs4"));
        assert_eq!(network_fs("/mnt/nfs/local/db", m), None);
        assert_eq!(network_fs("/home/u", m), None);
        assert_eq!(network_fs("/mnt/nfsx", m), None);
    }
}
