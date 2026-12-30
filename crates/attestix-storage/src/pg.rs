//! Postgres backend. Tenant scope is enforced by the database: the records
//! table has FORCE ROW LEVEL SECURITY with a policy on the per-transaction
//! setting `attestix.tenant`, and the runtime role may not be a superuser or
//! have BYPASSRLS. Writers of one partition are serialized by
//! `pg_advisory_xact_lock`; the unique `(tenant, collection, key, seq)` key
//! backs the compare-and-set. TLS is rustls with full verification.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

use postgres::config::{Host, SslMode};
use postgres::error::SqlState;
use postgres::types::ToSql;
use postgres::{Client, Config, GenericClient, IsolationLevel, NoTls, Statement};

use crate::sql::{self, numbered, Tx, P};
use crate::{Batch, Error, Guard, Op, Repository, Result, Row};

pub struct Pg {
    client: Client,
    locks: HashSet<String>,
    /// Prepared statements of this connection: a write is one round trip per
    /// statement instead of two (prepare, then execute).
    stmts: HashMap<String, Statement>,
    /// Database and schema: part of every advisory-lock key, so deployments
    /// that share a database (other schemas) never wait on each other's locks.
    ns: String,
    /// In a locked section (`begin` .. `end`): the tenant set for it, and
    /// whether a statement failed (Postgres then refuses the rest, and COMMIT
    /// would silently roll back).
    tx_tenant: Option<String>,
    tx_failed: bool,
    /// Tenants whose row this section already made sure of.
    tx_seen: HashSet<String>,
    /// Lock keys this section holds (a write whose keys are all held skips
    /// the lock statement).
    tx_held: HashSet<String>,
    /// Tenant rows inserted by the open section (known once it commits).
    pending_known: Vec<String>,
    /// Tenants whose row is known to be committed (rows are never deleted),
    /// so a write skips the INSERT for them.
    known: HashSet<String>,
}

fn be(e: postgres::Error) -> Error {
    // A lost race, a lock wait over lock_timeout or a deadlock: the caller
    // retries (each is a conflict, not a broken store).
    if [
        SqlState::UNIQUE_VIOLATION,
        SqlState::LOCK_NOT_AVAILABLE,
        SqlState::T_R_DEADLOCK_DETECTED,
    ]
    .iter()
    .any(|c| e.code() == Some(c))
    {
        return Error::Conflict;
    }
    match e.as_db_error() {
        Some(d) => Error::Backend(format!("{}: {}", d.code().code(), d.message())),
        None => Error::Backend(e.to_string()),
    }
}

fn boxed(p: &[P]) -> Vec<Box<dyn ToSql + Sync>> {
    p.iter()
        .map(|v| -> Box<dyn ToSql + Sync> {
            match v {
                P::T(s) => Box::new(s.clone()),
                P::I(i) => Box::new(*i),
                P::N => Box::new(None::<String>),
            }
        })
        .collect()
}

struct PTx<'a, C: GenericClient>(&'a mut C, Option<&'a mut HashMap<String, Statement>>);

impl<C: GenericClient> PTx<'_, C> {
    fn stmt(&mut self, sql: &str) -> Result<Statement> {
        let n = numbered(sql);
        if let Some(c) = self.1.as_deref() {
            if let Some(s) = c.get(&n) {
                return Ok(s.clone());
            }
        }
        let s = self.0.prepare(&n).map_err(be)?;
        if let Some(c) = self.1.as_deref_mut() {
            if c.len() >= 256 {
                c.clear(); // ponytail: bounded; statements are re-prepared on next use
            }
            c.insert(n, s.clone());
        }
        Ok(s)
    }
    fn query(&mut self, sql: &str, p: &[P]) -> Result<Vec<postgres::Row>> {
        let st = self.stmt(sql)?;
        let b = boxed(p);
        let refs: Vec<&(dyn ToSql + Sync)> = b.iter().map(|x| x.as_ref()).collect();
        self.0.query(&st, &refs).map_err(be)
    }
}

impl<C: GenericClient> Tx for PTx<'_, C> {
    fn pg(&self) -> bool {
        true
    }
    fn rows(&mut self, sql: &str, p: &[P]) -> Result<Vec<Row>> {
        Ok(self
            .query(sql, p)?
            .iter()
            .map(|r| Row {
                key: r.get(0),
                kind: r.get(1),
                seq: r.get(2),
                record_id: r.get(3),
                body: r.get(4),
            })
            .collect())
    }
    fn int(&mut self, sql: &str, p: &[P]) -> Result<Option<i64>> {
        Ok(self
            .query(sql, p)?
            .first()
            .and_then(|r| r.get::<_, Option<i64>>(0)))
    }
    fn pairs(&mut self, sql: &str, p: &[P]) -> Result<Vec<(String, String)>> {
        Ok(self
            .query(sql, p)?
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect())
    }
    fn exec(&mut self, sql: &str, p: &[P]) -> Result<u64> {
        let st = self.stmt(sql)?;
        let b = boxed(p);
        let refs: Vec<&(dyn ToSql + Sync)> = b.iter().map(|x| x.as_ref()).collect();
        self.0.execute(&st, &refs).map_err(be)
    }
}

/// Take `sslmode` and `sslrootcert` out of a URL's query (tokio-postgres knows
/// neither verify-full nor root files).
fn split_tls_params(url: &str) -> Result<(String, Option<String>, Option<String>)> {
    let Some((base, query)) = url.split_once('?') else {
        return Ok((url.to_string(), None, None));
    };
    let (mut mode, mut root, mut keep) = (None, None, Vec::new());
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix("sslmode=") {
            mode = Some(v.to_string());
        } else if let Some(v) = pair.strip_prefix("sslrootcert=") {
            root = Some(v.replace("%2F", "/").replace("%2f", "/"));
        } else if !pair.is_empty() {
            keep.push(pair);
        }
    }
    let url = if keep.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", keep.join("&"))
    };
    Ok((url, mode, root))
}

fn tls_config(ca_file: Option<&str>) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let bad = |e: String| Error::Invalid(format!("CA file {path}: {e}"));
            for cert in CertificateDer::pem_file_iter(path).map_err(|e| bad(e.to_string()))? {
                roots
                    .add(cert.map_err(|e| bad(e.to_string()))?)
                    .map_err(|e| bad(e.to_string()))?;
            }
            if roots.is_empty() {
                return Err(bad("no certificates".into()));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Backend(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn plain_ident(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some('a'..='z' | '_'))
        && s.len() <= 63
        && c.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

const POLICY: &str = "DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = current_schema()
                 AND tablename = 'attestix_records' AND policyname = 'attestix_tenant') THEN
    CREATE POLICY attestix_tenant ON attestix_records
      USING (tenant_id = current_setting('attestix.tenant', true))
      WITH CHECK (tenant_id = current_setting('attestix.tenant', true));
  END IF;
END $$";

impl Pg {
    /// Connect with a libpq-style URL. `password` (resolved from an env:
    /// reference) overrides any in the URL. Errors never echo the URL.
    /// `sslmode`: `verify-full` and `require` both use TLS and verify the
    /// server's chain and host name (no unverified mode); `disable` is plain;
    /// absent or `prefer` is plain and allowed only to a unix socket or
    /// localhost. Trust: `ca_file` (or `sslrootcert` in the URL), else the
    /// webpki roots.
    pub fn open(
        url: &str,
        password: Option<&str>,
        schema: Option<&str>,
        ca_file: Option<&str>,
    ) -> Result<Self> {
        let (url, mode, root) = split_tls_params(url)?;
        let mut cfg: Config = url
            .parse()
            .map_err(|_| Error::Invalid("the postgres URL is not valid".into()))?;
        if let Some(p) = password {
            cfg.password(p);
        }
        let local = cfg.get_hosts().iter().all(|h| match h {
            // Unix sockets exist only on unix targets (tokio-postgres has no
            // such variant on Windows).
            #[cfg(unix)]
            Host::Unix(_) => true,
            Host::Tcp(n) => matches!(n.as_str(), "localhost" | "127.0.0.1" | "::1"),
        });
        let client = match mode.as_deref() {
            Some("verify-full" | "require") => {
                cfg.ssl_mode(SslMode::Require);
                let tls = tokio_postgres_rustls::MakeRustlsConnect::new(tls_config(ca_file.or(root.as_deref()))?);
                cfg.connect(tls).map_err(be)?
            }
            Some("disable") => {
                cfg.ssl_mode(SslMode::Disable);
                cfg.connect(NoTls).map_err(be)?
            }
            None | Some("prefer") if local => {
                cfg.ssl_mode(SslMode::Disable);
                cfg.connect(NoTls).map_err(be)?
            }
            None | Some("prefer") => {
                return Err(Error::Invalid(
                    "plain connections to a remote Postgres are refused: set sslmode=verify-full (TLS), or \
                     sslmode=disable on a trusted private network"
                        .into(),
                ))
            }
            Some("verify-ca") => {
                return Err(Error::Invalid("sslmode=verify-ca is not supported; use verify-full (chain and host name)".into()))
            }
            Some(_) => return Err(Error::Invalid("unknown sslmode; use verify-full, require or disable".into())),
        };
        let mut s = Pg {
            client,
            locks: HashSet::new(),
            stmts: HashMap::new(),
            ns: String::new(),
            tx_tenant: None,
            tx_failed: false,
            tx_seen: HashSet::new(),
            tx_held: HashSet::new(),
            pending_known: Vec::new(),
            known: HashSet::new(),
        };
        let row = s.client.query_one("SELECT rolsuper OR rolbypassrls, current_user::text FROM pg_roles WHERE rolname = current_user", &[]).map_err(be)?;
        if row.get::<_, bool>(0) {
            return Err(Error::Invalid(format!(
                "the Postgres role {} is a superuser or has BYPASSRLS, so row-level tenant isolation would not apply; connect as a role without them",
                row.get::<_, String>(1)
            )));
        }
        if let Some(name) = schema {
            if !plain_ident(name) {
                return Err(Error::Invalid(
                    "schema must be a lower-case SQL identifier".into(),
                ));
            }
            s.client
                .batch_execute(&format!("SET search_path TO {name}"))
                .map_err(be)?;
        }
        // Named locks (lock below) wait at most this long; every lock in this
        // store is short, so a longer wait means something is stuck.
        s.client
            .batch_execute("SET lock_timeout = '30s'")
            .map_err(be)?;
        // Two processes opening a fresh database at once would race the DDL.
        let mut tx = s.client.transaction().map_err(be)?;
        tx.execute("SELECT pg_advisory_xact_lock(7476254331)", &[])
            .map_err(be)?;
        if let Some(name) = schema {
            tx.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS {name}"))
                .map_err(be)?;
        }
        sql::init(&mut PTx(&mut tx, None))?;
        tx.batch_execute(
            "CREATE TABLE IF NOT EXISTS attestix_tenants (tenant_id TEXT PRIMARY KEY)",
        )
        .map_err(be)?;
        let q = "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'attestix_records'::regclass";
        if !tx.query_one(q, &[]).map_err(be)?.get::<_, bool>(0) {
            tx.batch_execute("ALTER TABLE attestix_records ENABLE ROW LEVEL SECURITY; ALTER TABLE attestix_records FORCE ROW LEVEL SECURITY").map_err(be)?;
        }
        tx.batch_execute(POLICY).map_err(be)?;
        tx.commit().map_err(be)?;
        let row = s
            .client
            .query_one(
                "SELECT current_database()::text || '.' || coalesce(current_schema()::text, '')",
                &[],
            )
            .map_err(be)?;
        s.ns = row.get(0);
        Ok(s)
    }

    /// The advisory-lock key of a partition (database, schema, tenant, collection).
    fn part_key(&self, tenant: &str, collection: &str) -> String {
        format!("{}\u{1f}{tenant}\u{1f}{collection}", self.ns)
    }

    /// Start a locked section: one transaction on this connection, holding
    /// the exclusive transaction-scoped advisory lock of every `(tenant,
    /// collection, key)` (in one sorted order, after the shared partition
    /// locks). Every call until `end` runs inside it and sees the latest
    /// committed rows. Lock waits end after `timeout_ms` (a conflict).
    pub fn begin_section(
        &mut self,
        keys: &[(String, String, String)],
        timeout_ms: u64,
    ) -> Result<()> {
        let Some(first) = keys.first() else {
            return Err(Error::Invalid(
                "a locked section needs at least one key".into(),
            ));
        };
        for (t, _, _) in keys {
            crate::check_name("tenant", t)?;
        }
        if self.tx_tenant.is_some() {
            return Err(Error::Invalid(
                "a locked section is already open on this connection".into(),
            ));
        }
        let mut parts: Vec<String> = keys.iter().map(|(t, c, _)| self.part_key(t, c)).collect();
        let mut full: Vec<String> = keys
            .iter()
            .map(|(t, c, k)| format!("{}\u{1f}{k}", self.part_key(t, c)))
            .collect();
        parts.sort();
        parts.dedup();
        full.sort();
        full.dedup();
        let tenant = first.0.clone();
        self.client.batch_execute("BEGIN").map_err(be)?;
        self.tx_tenant = Some(tenant.clone());
        self.tx_failed = false;
        let mut tenants: Vec<String> = keys.iter().map(|(tn, _, _)| tn.clone()).collect();
        tenants.sort();
        tenants.dedup();
        let missing: Vec<String> = tenants
            .iter()
            .filter(|t| !self.known.contains(*t))
            .cloned()
            .collect();
        let r = (|| -> Result<()> {
            let Pg { client, stmts, .. } = &mut *self;
            let mut t = PTx(client, Some(stmts));
            for tn in &missing {
                t.exec(
                    "INSERT INTO attestix_tenants (tenant_id) VALUES (?) ON CONFLICT DO NOTHING",
                    &[P::T(tn.clone())],
                )?;
            }
            let lists = |v: &Vec<String>| {
                serde_json::to_string(v).map_err(|e| Error::Backend(e.to_string()))
            };
            // One statement: the tenant, the lock timeout, the shared partition
            // locks, then the exclusive list locks (each sorted; the select list
            // is evaluated left to right).
            t.exec(
                "SELECT set_config('attestix.tenant', ?, true), set_config('lock_timeout', ?, true), \
                 (SELECT count(pg_advisory_xact_lock_shared(hashtextextended(k, 0))) FROM \
                  (SELECT k FROM jsonb_array_elements_text((?::text)::jsonb) WITH ORDINALITY AS l(k, o) ORDER BY o) s), \
                 (SELECT count(pg_advisory_xact_lock(hashtextextended(k, 0))) FROM \
                  (SELECT k FROM jsonb_array_elements_text((?::text)::jsonb) WITH ORDINALITY AS l(k, o) ORDER BY o) x)",
                &[
                    P::T(tenant.clone()),
                    P::T(format!("{}ms", timeout_ms.max(1))),
                    P::T(lists(&parts)?),
                    P::T(lists(&full)?),
                ],
            )?;
            Ok(())
        })();
        if r.is_err() {
            let _ = self.client.batch_execute("ROLLBACK");
            self.tx_tenant = None;
        } else {
            self.tx_seen = tenants.into_iter().collect();
            self.tx_held = full.into_iter().collect();
            self.pending_known = missing;
        }
        r
    }

    /// Take more locks inside an open section (a nested one): the same
    /// shared-then-exclusive sorted order, before the nested block reads.
    pub fn lock_more(&mut self, keys: &[(String, String, String)]) -> Result<()> {
        if self.tx_tenant.is_none() {
            return Err(Error::Invalid(
                "no locked section is open on this connection".into(),
            ));
        }
        if self.tx_failed {
            return Err(Error::Conflict);
        }
        for (t, _, _) in keys {
            crate::check_name("tenant", t)?;
        }
        let mut parts: Vec<String> = keys.iter().map(|(t, c, _)| self.part_key(t, c)).collect();
        let mut full: Vec<String> = keys
            .iter()
            .map(|(t, c, k)| format!("{}\u{1f}{k}", self.part_key(t, c)))
            .collect();
        parts.sort();
        parts.dedup();
        full.sort();
        full.dedup();
        let unseen: Vec<String> = keys
            .iter()
            .map(|(t, _, _)| t.clone())
            .filter(|t| !self.tx_seen.contains(t) && !self.known.contains(t))
            .collect();
        let r = (|| -> Result<()> {
            let Pg { client, stmts, .. } = &mut *self;
            let mut t = PTx(client, Some(stmts));
            for tn in &unseen {
                t.exec(
                    "INSERT INTO attestix_tenants (tenant_id) VALUES (?) ON CONFLICT DO NOTHING",
                    &[P::T(tn.clone())],
                )?;
            }
            let lists = |v: &Vec<String>| {
                serde_json::to_string(v).map_err(|e| Error::Backend(e.to_string()))
            };
            t.exec(
                "SELECT count(pg_advisory_xact_lock_shared(hashtextextended(k, 0))) FROM \
                 (SELECT k FROM jsonb_array_elements_text((?::text)::jsonb) WITH ORDINALITY AS l(k, o) ORDER BY o) s",
                &[P::T(lists(&parts)?)],
            )?;
            t.exec(
                "SELECT count(pg_advisory_xact_lock(hashtextextended(k, 0))) FROM \
                 (SELECT k FROM jsonb_array_elements_text((?::text)::jsonb) WITH ORDINALITY AS l(k, o) ORDER BY o) s",
                &[P::T(lists(&full)?)],
            )?;
            Ok(())
        })();
        match &r {
            Ok(()) => {
                self.tx_seen.extend(unseen.iter().cloned());
                self.pending_known.extend(unseen);
                self.tx_held.extend(full);
            }
            Err(_) => {
                if self.client.simple_query("SELECT 1").is_err() {
                    self.tx_failed = true;
                }
            }
        }
        r
    }

    /// End the locked section: COMMIT (refused if a statement in it failed:
    /// Postgres would have rolled it back silently) or ROLLBACK.
    pub fn end_section(&mut self, commit: bool) -> Result<()> {
        if self.tx_tenant.take().is_none() {
            return Ok(());
        }
        self.tx_seen.clear();
        self.tx_held.clear();
        let pending = std::mem::take(&mut self.pending_known);
        let failed = std::mem::take(&mut self.tx_failed);
        if commit && !failed {
            self.client.batch_execute("COMMIT").map_err(be)?;
            self.known.extend(pending);
            return Ok(());
        }
        self.client.batch_execute("ROLLBACK").map_err(be)?;
        if commit {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// One call inside a locked section: no transaction of its own, the
    /// tenant switched if needed, write locks taken as outside (re-entrant).
    fn in_section<T>(
        &mut self,
        tenant: &str,
        collection: &str,
        write: Option<Vec<String>>,
        f: impl FnOnce(&mut dyn Tx) -> Result<T>,
    ) -> Result<T> {
        if self.tx_failed {
            return Err(Error::Conflict);
        }
        let partition = self.part_key(tenant, collection);
        let switch = self.tx_tenant.as_deref() != Some(tenant);
        let unseen = !self.tx_seen.contains(tenant) && !self.known.contains(tenant);
        let held = std::mem::take(&mut self.tx_held);
        let r = (|| -> Result<T> {
            let Pg { client, stmts, .. } = &mut *self;
            let mut t = PTx(client, Some(stmts));
            if switch {
                t.exec(
                    "SELECT set_config('attestix.tenant', ?, true)",
                    &[P::T(tenant.to_string())],
                )?;
            }
            if let Some(mut keys) = write {
                if unseen {
                    t.exec(
                        "INSERT INTO attestix_tenants (tenant_id) VALUES (?) ON CONFLICT DO NOTHING",
                        &[P::T(tenant.to_string())],
                    )?;
                }
                if keys.is_empty() {
                    t.exec(
                        "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))",
                        &[P::T(partition.clone())],
                    )?;
                } else {
                    keys.sort();
                    keys.dedup();
                    let full: Vec<String> = keys
                        .iter()
                        .map(|k| format!("{partition}\u{1f}{k}"))
                        .collect();
                    if full.iter().all(|k| held.contains(k)) {
                        return f(&mut t);
                    }
                    let list =
                        serde_json::to_string(&full).map_err(|e| Error::Backend(e.to_string()))?;
                    t.exec(
                        "SELECT pg_advisory_xact_lock_shared(hashtextextended(?, 0)), count(pg_advisory_xact_lock(hashtextextended(k, 0))) FROM \
                         (SELECT k FROM jsonb_array_elements_text((?::text)::jsonb) WITH ORDINALITY AS l(k, o) ORDER BY o) s",
                        &[P::T(partition.clone()), P::T(list)],
                    )?;
                }
            }
            f(&mut t)
        })();
        if switch {
            self.tx_tenant = Some(tenant.to_string());
        }
        self.tx_held = held;
        if unseen && r.is_ok() {
            self.tx_seen.insert(tenant.to_string());
            self.pending_known.push(tenant.to_string());
        }
        if r.is_err() && self.client.simple_query("SELECT 1").is_err() {
            // The statement aborted the transaction: everything after it fails
            // and COMMIT would roll back, so the section must be retried whole.
            self.tx_failed = true;
        }
        r
    }

    /// `write`: None for a read; Some(keys) for a write touching those list keys,
    /// Some(empty) for a whole-partition rewrite. Writers of one list key are
    /// serialized by a per-key advisory lock (held for this short transaction
    /// only); writers of other keys run in parallel; a whole-partition rewrite
    /// excludes them all.
    fn scoped<T>(
        &mut self,
        tenant: &str,
        collection: &str,
        write: Option<Vec<String>>,
        f: impl FnOnce(&mut dyn Tx) -> Result<T>,
    ) -> Result<T> {
        crate::check_name("tenant", tenant)?;
        if self.tx_tenant.is_some() {
            return self.in_section(tenant, collection, write, f);
        }
        let partition = self.part_key(tenant, collection);
        let Pg {
            client,
            stmts,
            known,
            ..
        } = self;
        let mut tx = if write.is_some() {
            client.transaction().map_err(be)?
        } else {
            // One snapshot for every statement of the read.
            client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .map_err(be)?
        };
        let mut t = PTx(&mut tx, Some(stmts));
        let tn = P::T(tenant.to_string());
        let Some(mut keys) = write else {
            t.exec(
                "SELECT set_config('attestix.tenant', ?, true)",
                std::slice::from_ref(&tn),
            )?;
            let out = f(&mut t)?;
            tx.commit().map_err(be)?;
            return Ok(out);
        };
        // At most two statements before the write: the tenant row (only the
        // first time this connection writes for the tenant), then the tenant
        // setting with the partition lock and every list lock in one sorted pass
        // (one global order, so writers of overlapping lists cannot deadlock).
        let whole = keys.is_empty();
        let new_tenant = !known.contains(tenant);
        if new_tenant {
            t.exec(
                "INSERT INTO attestix_tenants (tenant_id) VALUES (?) ON CONFLICT DO NOTHING",
                std::slice::from_ref(&tn),
            )?;
        }
        if whole {
            t.exec(
                "SELECT set_config('attestix.tenant', ?, true), pg_advisory_xact_lock(hashtextextended(?, 0))",
                &[P::T(tenant.to_string()), P::T(partition.clone())],
            )?;
        } else {
            keys.sort();
            keys.dedup();
            let full: Vec<String> = keys
                .iter()
                .map(|k| format!("{partition}\u{1f}{k}"))
                .collect();
            let list = serde_json::to_string(&full).map_err(|e| Error::Backend(e.to_string()))?;
            t.exec(
                "SELECT set_config('attestix.tenant', ?, true), pg_advisory_xact_lock_shared(hashtextextended(?, 0)), \
                 (SELECT count(pg_advisory_xact_lock(hashtextextended(k, 0))) FROM \
                  (SELECT k FROM jsonb_array_elements_text((?::text)::jsonb) WITH ORDINALITY AS l(k, o) ORDER BY o) s)",
                &[P::T(tenant.to_string()), P::T(partition.clone()), P::T(list)],
            )?;
        }
        let out = f(&mut t)?;
        tx.commit().map_err(be)?;
        if new_tenant {
            known.insert(tenant.to_string());
        }
        Ok(out)
    }
}

impl Repository for Pg {
    fn load(&mut self, tenant: &str, collection: &str) -> Result<Vec<Row>> {
        self.scoped(tenant, collection, None, |tx| {
            sql::load(tx, tenant, collection)
        })
    }
    fn last(&mut self, tenant: &str, collection: &str, key: &str) -> Result<Option<Row>> {
        self.scoped(tenant, collection, None, |tx| {
            sql::last(tx, tenant, collection, key)
        })
    }
    fn scan(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        after: i64,
        limit: i64,
    ) -> Result<Vec<Row>> {
        self.scoped(tenant, collection, None, |tx| {
            sql::scan(tx, tenant, collection, key, after, limit)
        })
    }
    fn find(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: &[(String, String)],
    ) -> Result<Option<Row>> {
        self.scoped(tenant, collection, None, |tx| {
            sql::find(tx, tenant, collection, key, filter)
        })
    }
    fn apply(
        &mut self,
        tenant: &str,
        collection: &str,
        ops: &[Op],
        guards: &[Guard],
    ) -> Result<()> {
        let keys: Vec<String> = ops
            .iter()
            .map(|o| o.key().to_string())
            .chain(guards.iter().map(|g| g.key().to_string()))
            .collect();
        let keys = if keys.is_empty() {
            vec!["-".into()]
        } else {
            keys
        };
        self.scoped(tenant, collection, Some(keys), |tx| {
            sql::apply(tx, tenant, collection, ops, guards)
        })
    }
    fn apply_many(&mut self, batch: &[Batch]) -> Result<()> {
        for b in batch {
            crate::check_name("tenant", &b.tenant)?;
        }
        if self.tx_tenant.is_some() {
            // In a locked section that holds these keys (or takes them now,
            // re-entrant); one transaction already.
            for b in batch {
                let keys = b
                    .ops
                    .iter()
                    .map(|o| o.key().to_string())
                    .chain(b.guards.iter().map(|g| g.key().to_string()))
                    .collect();
                self.in_section(&b.tenant, &b.collection, Some(keys), |tx| {
                    sql::apply(tx, &b.tenant, &b.collection, &b.ops, &b.guards)
                })?;
            }
            return Ok(());
        }
        let ns = self.ns.clone();
        let mut tx = self.client.transaction().map_err(be)?;
        // Every lock up front, in one global order (no deadlock between batches).
        let mut parts: Vec<String> = batch
            .iter()
            .map(|b| format!("{ns}\u{1f}{}\u{1f}{}", b.tenant, b.collection))
            .collect();
        let mut keys: Vec<String> = batch
            .iter()
            .flat_map(|b| {
                let base = format!("{ns}\u{1f}{}\u{1f}{}", b.tenant, b.collection);
                b.ops
                    .iter()
                    .map(|o| o.key().to_string())
                    .chain(b.guards.iter().map(|g| g.key().to_string()))
                    .map(move |k| format!("{base}\u{1f}{k}"))
                    .collect::<Vec<_>>()
            })
            .collect();
        parts.sort();
        parts.dedup();
        keys.sort();
        keys.dedup();
        for b in batch {
            tx.execute(
                "INSERT INTO attestix_tenants (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING",
                &[&b.tenant],
            )
            .map_err(be)?;
        }
        for p in &parts {
            tx.execute(
                "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))",
                &[p],
            )
            .map_err(be)?;
        }
        for k in &keys {
            tx.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                &[k],
            )
            .map_err(be)?;
        }
        sql::apply_many(
            &mut PTx(&mut tx, Some(&mut self.stmts)),
            batch,
            &mut |tx, tenant| {
                tx.exec(
                    "SELECT set_config('attestix.tenant', ?, true)",
                    &[sql::t(tenant)],
                )
                .map(|_| ())
            },
        )?;
        tx.commit().map_err(be)
    }
    fn find_last(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        filter: &[(String, String)],
    ) -> Result<Option<Row>> {
        self.scoped(tenant, collection, None, |tx| {
            sql::find_last(tx, tenant, collection, key, filter)
        })
    }
    fn lookup(
        &mut self,
        tenant: &str,
        collection: &str,
        key: &str,
        record_id: &str,
    ) -> Result<Vec<Row>> {
        self.scoped(tenant, collection, None, |tx| {
            sql::lookup(tx, tenant, collection, key, record_id)
        })
    }
    fn schema_version(&mut self) -> Result<i64> {
        Ok(self
            .client
            .query_one("SELECT COALESCE(MAX(version), 0) FROM attestix_schema", &[])
            .map_err(be)?
            .get(0))
    }
    fn backfill_ids(&mut self, spec: &[(String, String, String)]) -> Result<()> {
        // Row-level security scopes each update to one tenant: one pass per tenant.
        let tenants: Vec<String> = self
            .client
            .query("SELECT tenant_id FROM attestix_tenants", &[])
            .map_err(be)?
            .iter()
            .map(|r| r.get(0))
            .collect();
        for tenant in tenants {
            self.scoped(&tenant, "", Some(vec![]), |tx| {
                sql::backfill(tx, &tenant, spec)
            })?;
        }
        let mut tx = self.client.transaction().map_err(be)?;
        sql::mark_version(&mut PTx(&mut tx, None))?;
        tx.commit().map_err(be)
    }
    fn replace(
        &mut self,
        tenant: &str,
        collection: &str,
        rows: &[Row],
        expected: Option<&[Row]>,
    ) -> Result<()> {
        self.scoped(tenant, collection, Some(vec![]), |tx| {
            sql::replace(tx, tenant, collection, rows, expected)
        })
    }
    fn partitions(&mut self) -> Result<Vec<(String, String)>> {
        let tenants: Vec<String> = self
            .client
            .query("SELECT tenant_id FROM attestix_tenants ORDER BY 1", &[])
            .map_err(be)?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let mut out = Vec::new();
        for t in tenants {
            out.extend(self.scoped(&t, "", None, |tx| {
                tx.pairs(
                    "SELECT DISTINCT tenant_id, collection FROM attestix_records ORDER BY 1, 2",
                    &[],
                )
            })?);
        }
        Ok(out)
    }
    fn lock(&mut self, scope: &str, timeout_ms: u64) -> Result<bool> {
        if self.locks.contains(scope) {
            return Ok(true);
        }
        // A blocking wait bounded by the session's lock_timeout (30 s, set at
        // open; the caller's timeout_ms is the same 30 s), not a 20 ms poll: the
        // next waiter gets the lock as soon as it is released. Threads of one
        // process are serialized above this, so the client never waits on itself.
        let _ = timeout_ms;
        let key = format!("{}\u{1f}{scope}", self.ns);
        let got = self
            .client
            .execute("SELECT pg_advisory_lock(hashtextextended($1, 1))", &[&key]);
        match got {
            Ok(_) => {
                self.locks.insert(scope.into());
                Ok(true)
            }
            Err(e) if e.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) => Ok(false),
            Err(e) => Err(be(e)),
        }
    }
    fn unlock(&mut self, scope: &str) -> Result<()> {
        if self.locks.remove(scope) {
            let key = format!("{}\u{1f}{scope}", self.ns);
            self.client
                .execute(
                    "SELECT pg_advisory_unlock(hashtextextended($1, 1))",
                    &[&key],
                )
                .map_err(be)?;
        }
        Ok(())
    }
    fn begin(&mut self, keys: &[(String, String, String)], timeout_ms: u64) -> Result<()> {
        self.begin_section(keys, timeout_ms)
    }
    fn end(&mut self, commit: bool) -> Result<()> {
        self.end_section(commit)
    }
    fn lock_more(&mut self, keys: &[(String, String, String)]) -> Result<()> {
        Pg::lock_more(self, keys)
    }
    fn after_erase(&mut self) -> Result<()> {
        // Dead tuples stay in the table files until VACUUM reuses them and in
        // WAL archives and backups: docs/storage.md says to crypto-shred.
        Ok(())
    }
}
