//! SQL shared by the SQLite and Postgres backends. Statements use `?`; the
//! Postgres backend renumbers them to `$n`.

use crate::{check_field, check_name, Error, Guard, Op, Result, Row};

/// 1: rows. 2: record ids filled in for indexed lookups.
pub(crate) const SCHEMA_VERSION: i64 = 4;

pub(crate) enum P {
    T(String),
    I(i64),
    N,
}

pub(crate) fn t(s: &str) -> P {
    P::T(s.to_string())
}

/// One open transaction on either backend.
pub(crate) trait Tx {
    fn pg(&self) -> bool;
    /// Rows of `SELECT list_key, kind, seq, record_id, body ...`.
    fn rows(&mut self, sql: &str, p: &[P]) -> Result<Vec<Row>>;
    fn int(&mut self, sql: &str, p: &[P]) -> Result<Option<i64>>;
    fn pairs(&mut self, sql: &str, p: &[P]) -> Result<Vec<(String, String)>>;
    fn exec(&mut self, sql: &str, p: &[P]) -> Result<u64>;
}

pub(crate) const RECORDS_DDL: &str = "CREATE TABLE IF NOT EXISTS attestix_records (
    tenant_id TEXT NOT NULL,
    collection TEXT NOT NULL,
    list_key TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('l', 'm', 'v')),
    seq BIGINT NOT NULL,
    record_id TEXT,
    body TEXT NOT NULL,
    PRIMARY KEY (tenant_id, collection, list_key, seq))";

/// seq is in the index so an id lookup ordered by seq uses it: without it SQLite
/// (no ANALYZE statistics) walks the primary key over the whole list instead.
pub(crate) const INDEX_DDL: &str =
    "CREATE INDEX IF NOT EXISTS attestix_records_rid_seq ON attestix_records (tenant_id, collection, list_key, record_id, seq)";

/// Single-use rows: a second row with the same id in one of these lists is
/// refused by the database itself (the pre-action check's approval uses), not
/// only by the compare-and-set check, so two hosts can never both use one.
pub(crate) const ONCE_DDL: &str = "CREATE UNIQUE INDEX IF NOT EXISTS attestix_records_once ON attestix_records (tenant_id, collection, list_key, record_id) WHERE list_key = 'approval_uses'";

/// Create the schema or check the stored version. Newer schemas are refused.
pub(crate) fn init(tx: &mut dyn Tx) -> Result<()> {
    tx.exec(
        "CREATE TABLE IF NOT EXISTS attestix_schema (version BIGINT NOT NULL)",
        &[],
    )?;
    match tx.int("SELECT MAX(version) FROM attestix_schema", &[])? {
        None => {
            tx.exec(RECORDS_DDL, &[])?;
            tx.exec(INDEX_DDL, &[])?;
            tx.exec(ONCE_DDL, &[])?;
            tx.exec("INSERT INTO attestix_schema (version) VALUES (?)", &[P::I(SCHEMA_VERSION)])?;
        }
        // Pre-release stores (1, 2) gain the index now; backfill_ids fills any
        // missing ids and marks the version.
        Some(1 | 2) => {
            tx.exec(INDEX_DDL, &[])?;
            tx.exec(ONCE_DDL, &[])?;
            tx.exec("DROP INDEX IF EXISTS attestix_records_rid", &[])?;
        }
        // 0.7.0 pre-release schema 3 gains the single-use index.
        Some(3) => {
            tx.exec(ONCE_DDL, &[])?;
            mark_version(tx)?;
        }
        Some(v) if v > SCHEMA_VERSION => {
            return Err(Error::Invalid(format!(
                "the database has storage schema {v}; this Attestix reads schema {SCHEMA_VERSION}. Upgrade Attestix."
            )))
        }
        Some(_) => {}
    }
    Ok(())
}

const COLS: &str = "list_key, kind, seq, record_id, body";
const PART: &str = "tenant_id = ? AND collection = ?";

fn part(tenant: &str, collection: &str) -> Result<Vec<P>> {
    check_name("tenant", tenant)?;
    check_name("collection", collection)?;
    Ok(vec![t(tenant), t(collection)])
}

/// `AND` conditions for a filter, appending their parameters.
fn conds(pg: bool, filter: &[(String, String)], p: &mut Vec<P>) -> Result<String> {
    let mut s = String::new();
    for (field, value) in filter {
        if field.is_empty() {
            // The whole body (scalar rows such as status indexes or ids).
            s.push_str(" AND body = ?");
            p.push(t(value));
            continue;
        }
        check_field(field)?;
        if pg {
            s.push_str(" AND COALESCE(body::jsonb -> ?::text, 'null'::jsonb) = ?::text::jsonb");
            p.push(t(field));
        } else {
            s.push_str(" AND json_extract(body, ?) IS json_extract(?, '$')");
            p.push(P::T(format!("$.\"{field}\"")));
        }
        p.push(t(value));
    }
    Ok(s)
}

pub(crate) fn load(tx: &mut dyn Tx, tenant: &str, collection: &str) -> Result<Vec<Row>> {
    let p = part(tenant, collection)?;
    tx.rows(
        &format!("SELECT {COLS} FROM attestix_records WHERE {PART} ORDER BY list_key, seq"),
        &p,
    )
}

pub(crate) fn last(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
) -> Result<Option<Row>> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l' ORDER BY seq DESC LIMIT 1");
    Ok(tx.rows(&sql, &p)?.pop())
}

pub(crate) fn scan(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    after: i64,
    limit: i64,
) -> Result<Vec<Row>> {
    let mut p = part(tenant, collection)?;
    p.extend([t(key), P::I(after), P::I(limit.clamp(1, 10_000))]);
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l' AND seq > ? ORDER BY seq LIMIT ?");
    tx.rows(&sql, &p)
}

pub(crate) fn find(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    filter: &[(String, String)],
) -> Result<Option<Row>> {
    find_id(tx, tenant, collection, key, filter, None)
}

/// `find` restricted to one record id when the caller knows it (indexed).
fn find_id(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    filter: &[(String, String)],
    id: Option<&String>,
) -> Result<Option<Row>> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let mut c = conds(tx.pg(), filter, &mut p)?;
    if let Some(id) = id {
        c.push_str(" AND record_id = ?");
        p.push(t(id));
    }
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l'{c} ORDER BY seq LIMIT 1");
    Ok(tx.rows(&sql, &p)?.pop())
}

pub(crate) fn find_last(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    filter: &[(String, String)],
) -> Result<Option<Row>> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let c = conds(tx.pg(), filter, &mut p)?;
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l'{c} ORDER BY seq DESC LIMIT 1");
    Ok(tx.rows(&sql, &p)?.pop())
}

pub(crate) fn lookup(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    record_id: &str,
) -> Result<Vec<Row>> {
    let mut p = part(tenant, collection)?;
    p.extend([t(key), t(record_id)]);
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l' AND record_id = ? ORDER BY seq");
    tx.rows(&sql, &p)
}

/// Fill missing record ids for one tenant (the caller sets the tenant scope).
pub(crate) fn backfill(
    tx: &mut dyn Tx,
    tenant: &str,
    spec: &[(String, String, String)],
) -> Result<()> {
    for (collection, key, field) in spec {
        let value = match (tx.pg(), field.is_empty()) {
            (true, true) => "body::jsonb #>> '{}'".to_string(),
            (false, true) => "json_extract(body, '$')".to_string(),
            (true, false) => {
                check_field(field)?;
                format!("body::jsonb ->> '{field}'")
            }
            (false, false) => {
                check_field(field)?;
                format!("json_extract(body, '$.\"{field}\"')")
            }
        };
        let mut p = part(tenant, collection)?;
        p.push(t(key));
        tx.exec(&format!("UPDATE attestix_records SET record_id = {value} WHERE {PART} AND list_key = ? AND kind = 'l' AND record_id IS NULL"), &p)?;
    }
    Ok(())
}

pub(crate) fn mark_version(tx: &mut dyn Tx) -> Result<()> {
    tx.exec(
        "UPDATE attestix_schema SET version = ?",
        &[P::I(SCHEMA_VERSION)],
    )?;
    Ok(())
}

fn check_guard(tx: &mut dyn Tx, tenant: &str, collection: &str, guard: &Guard) -> Result<()> {
    let ok = match guard {
        Guard::Head {
            key,
            head: expected,
        } => head(tx, tenant, collection, key)? == *expected,
        Guard::Row {
            key,
            filter,
            expected,
            id,
        } => {
            let row = find_id(tx, tenant, collection, key, filter, id.as_ref())?;
            match (row, expected) {
                (None, None) => true,
                (Some(r), Some(e)) => &r.body == e,
                _ => false,
            }
        }
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

fn head(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str) -> Result<i64> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let sql = format!("SELECT COALESCE(MAX(seq), 0) FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l'");
    Ok(tx.int(&sql, &p)?.unwrap_or(0))
}

fn next_seq(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str) -> Result<i64> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let sql = format!(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM attestix_records WHERE {PART} AND list_key = ?"
    );
    Ok(tx.int(&sql, &p)?.unwrap_or(1))
}

fn insert(tx: &mut dyn Tx, tenant: &str, collection: &str, row: &Row) -> Result<()> {
    check_name("key", &row.key)?;
    if !matches!(row.kind.as_str(), "l" | "m" | "v") {
        return Err(Error::Invalid(format!("invalid row kind {:?}", row.kind)));
    }
    let rid = row.record_id.as_ref().map_or(P::N, |r| t(r));
    tx.exec(
        "INSERT INTO attestix_records (tenant_id, collection, list_key, kind, seq, record_id, body) VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[t(tenant), t(collection), t(&row.key), t(&row.kind), P::I(row.seq), rid, t(&row.body)],
    )?;
    Ok(())
}

fn first_seq(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    filter: &[(String, String)],
    id: Option<&String>,
) -> Result<Option<i64>> {
    Ok(find_id(tx, tenant, collection, key, filter, id)?.map(|r| r.seq))
}

fn append(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    key: &str,
    body: &str,
    id: Option<&String>,
) -> Result<()> {
    // One statement: the next sequence number and the insert together (the
    // list's lock is held by the caller, so MAX + 1 cannot race).
    check_name("key", key)?;
    let mut p = vec![t(tenant), t(collection), t(key)];
    p.push(id.map_or(P::N, |r| t(r)));
    p.push(t(body));
    p.extend(part(tenant, collection)?);
    p.push(t(key));
    tx.exec(
        &format!(
            "INSERT INTO attestix_records (tenant_id, collection, list_key, kind, seq, record_id, body) \
             SELECT CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT), 'l', COALESCE(MAX(seq), 0) + 1, \
             CAST(? AS TEXT), CAST(? AS TEXT) FROM attestix_records WHERE {PART} AND list_key = ?"
        ),
        &p,
    )?;
    Ok(())
}

pub(crate) fn apply(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    ops: &[Op],
    guards: &[Guard],
) -> Result<()> {
    for guard in guards {
        check_guard(tx, tenant, collection, guard)?;
    }
    for op in ops {
        match op {
            Op::Append { key, body, id } => append(tx, tenant, collection, key, body, id.as_ref())?,
            Op::PutBy {
                key,
                filter,
                body,
                upsert,
                id,
            } => match first_seq(tx, tenant, collection, key, filter, id.as_ref())? {
                Some(seq) => {
                    let mut p = part(tenant, collection)?;
                    p.extend([t(key), P::I(seq)]);
                    p.insert(0, t(body));
                    tx.exec(&format!("UPDATE attestix_records SET body = ? WHERE {PART} AND list_key = ? AND seq = ?"), &p)?;
                }
                None if *upsert => append(tx, tenant, collection, key, body, id.as_ref())?,
                None => {}
            },
            Op::DelBy {
                key,
                filter,
                all,
                id,
            } => {
                let mut p = part(tenant, collection)?;
                p.push(t(key));
                if *all {
                    let c = conds(tx.pg(), filter, &mut p)?;
                    tx.exec(&format!("DELETE FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l'{c}"), &p)?;
                } else if let Some(seq) =
                    first_seq(tx, tenant, collection, key, filter, id.as_ref())?
                {
                    p.push(P::I(seq));
                    tx.exec(&format!("DELETE FROM attestix_records WHERE {PART} AND list_key = ? AND seq = ?"), &p)?;
                }
            }
            Op::Swap { key, old, body, id } => {
                let mut p = part(tenant, collection)?;
                p.extend([t(key), t(old)]);
                let by_id = match id {
                    Some(id) => {
                        p.push(t(id));
                        " AND record_id = ?"
                    }
                    None => "",
                };
                let sql = format!("SELECT seq FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l' AND body = ?{by_id} ORDER BY seq LIMIT 1");
                let Some(seq) = tx.int(&sql, &p)? else {
                    return Err(Error::Conflict);
                };
                let mut p = vec![t(body)];
                p.extend(part(tenant, collection)?);
                p.extend([t(key), P::I(seq)]);
                tx.exec(&format!("UPDATE attestix_records SET body = ? WHERE {PART} AND list_key = ? AND seq = ?"), &p)?;
            }
            Op::AddUnique {
                key,
                filter,
                body,
                id,
                if_absent,
            } => {
                if find_id(tx, tenant, collection, key, filter, id.as_ref())?.is_some() {
                    if *if_absent {
                        continue;
                    }
                    return Err(Error::Conflict);
                }
                append(tx, tenant, collection, key, body, id.as_ref())?;
            }
            Op::PutKey { key, sub, body } => {
                let mut p = vec![t(body)];
                p.extend(part(tenant, collection)?);
                p.extend([t(key), t(sub)]);
                let n = tx.exec(&format!("UPDATE attestix_records SET body = ? WHERE {PART} AND list_key = ? AND kind = 'm' AND record_id = ?"), &p)?;
                if n == 0 {
                    let seq = next_seq(tx, tenant, collection, key)?;
                    let row = Row {
                        key: key.clone(),
                        kind: "m".into(),
                        seq,
                        record_id: Some(sub.clone()),
                        body: body.clone(),
                    };
                    insert(tx, tenant, collection, &row)?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn replace(
    tx: &mut dyn Tx,
    tenant: &str,
    collection: &str,
    rows: &[Row],
    expected: Option<&[Row]>,
) -> Result<()> {
    // Inside the write transaction (SQLite IMMEDIATE, Postgres partition
    // lock), so no writer can slip in between this check and the rewrite.
    if let Some(expected) = expected {
        if load(tx, tenant, collection)? != expected {
            return Err(Error::Conflict);
        }
    }
    let p = part(tenant, collection)?;
    tx.exec(&format!("DELETE FROM attestix_records WHERE {PART}"), &p)?;
    for row in rows {
        insert(tx, tenant, collection, row)?;
    }
    Ok(())
}

/// `?` placeholders to Postgres `$n` (no statement here has `?` in a literal).
pub(crate) fn numbered(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n = 0;
    for c in sql.chars() {
        if c == '?' {
            n += 1;
            out.push('$');
            out.push_str(&n.to_string());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers_placeholders() {
        assert_eq!(
            super::numbered("a = ? AND b = ?::text"),
            "a = $1 AND b = $2::text"
        );
    }
}

/// Apply several partitions' operations in the caller's one transaction.
pub(crate) fn apply_many(
    tx: &mut dyn Tx,
    batch: &[crate::Batch],
    set_tenant: &mut dyn FnMut(&mut dyn Tx, &str) -> Result<()>,
) -> Result<()> {
    for b in batch {
        set_tenant(tx, &b.tenant)?;
        apply(tx, &b.tenant, &b.collection, &b.ops, &b.guards)?;
    }
    Ok(())
}
