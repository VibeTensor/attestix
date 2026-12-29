//! SQL shared by the SQLite and Postgres backends. Statements use `?`; the
//! Postgres backend renumbers them to `$n`.

use crate::{check_field, check_name, Error, Op, Result, Row};

pub(crate) const SCHEMA_VERSION: i64 = 1;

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

/// Create the schema or check the stored version. Newer schemas are refused.
pub(crate) fn init(tx: &mut dyn Tx) -> Result<()> {
    tx.exec("CREATE TABLE IF NOT EXISTS attestix_schema (version BIGINT NOT NULL)", &[])?;
    match tx.int("SELECT MAX(version) FROM attestix_schema", &[])? {
        None => {
            tx.exec(RECORDS_DDL, &[])?;
            tx.exec("INSERT INTO attestix_schema (version) VALUES (?)", &[P::I(SCHEMA_VERSION)])?;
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
    tx.rows(&format!("SELECT {COLS} FROM attestix_records WHERE {PART} ORDER BY list_key, seq"), &p)
}

pub(crate) fn last(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str) -> Result<Option<Row>> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l' ORDER BY seq DESC LIMIT 1");
    Ok(tx.rows(&sql, &p)?.pop())
}

pub(crate) fn scan(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str, after: i64, limit: i64) -> Result<Vec<Row>> {
    let mut p = part(tenant, collection)?;
    p.extend([t(key), P::I(after), P::I(limit.clamp(1, 10_000))]);
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l' AND seq > ? ORDER BY seq LIMIT ?");
    tx.rows(&sql, &p)
}

pub(crate) fn find(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str, filter: &[(String, String)]) -> Result<Option<Row>> {
    let mut p = part(tenant, collection)?;
    p.push(t(key));
    let c = conds(tx.pg(), filter, &mut p)?;
    let sql = format!("SELECT {COLS} FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l'{c} ORDER BY seq LIMIT 1");
    Ok(tx.rows(&sql, &p)?.pop())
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
    let sql = format!("SELECT COALESCE(MAX(seq), 0) + 1 FROM attestix_records WHERE {PART} AND list_key = ?");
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

fn first_seq(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str, filter: &[(String, String)]) -> Result<Option<i64>> {
    Ok(find(tx, tenant, collection, key, filter)?.map(|r| r.seq))
}

fn append(tx: &mut dyn Tx, tenant: &str, collection: &str, key: &str, body: &str, id: Option<&String>) -> Result<()> {
    let seq = next_seq(tx, tenant, collection, key)?;
    let row = Row { key: key.into(), kind: "l".into(), seq, record_id: id.cloned(), body: body.into() };
    insert(tx, tenant, collection, &row)
}

pub(crate) fn apply(tx: &mut dyn Tx, tenant: &str, collection: &str, ops: &[Op], guard: Option<(&str, i64)>) -> Result<()> {
    if let Some((key, expected)) = guard {
        if head(tx, tenant, collection, key)? != expected {
            return Err(Error::Conflict);
        }
    }
    for op in ops {
        match op {
            Op::Append { key, body, id } => append(tx, tenant, collection, key, body, id.as_ref())?,
            Op::PutBy { key, filter, body, upsert } => match first_seq(tx, tenant, collection, key, filter)? {
                Some(seq) => {
                    let mut p = part(tenant, collection)?;
                    p.extend([t(key), P::I(seq)]);
                    p.insert(0, t(body));
                    tx.exec(&format!("UPDATE attestix_records SET body = ? WHERE {PART} AND list_key = ? AND seq = ?"), &p)?;
                }
                None if *upsert => append(tx, tenant, collection, key, body, None)?,
                None => {}
            },
            Op::DelBy { key, filter, all } => {
                let mut p = part(tenant, collection)?;
                p.push(t(key));
                if *all {
                    let c = conds(tx.pg(), filter, &mut p)?;
                    tx.exec(&format!("DELETE FROM attestix_records WHERE {PART} AND list_key = ? AND kind = 'l'{c}"), &p)?;
                } else if let Some(seq) = first_seq(tx, tenant, collection, key, filter)? {
                    p.push(P::I(seq));
                    tx.exec(&format!("DELETE FROM attestix_records WHERE {PART} AND list_key = ? AND seq = ?"), &p)?;
                }
            }
            Op::PutKey { key, sub, body } => {
                let mut p = vec![t(body)];
                p.extend(part(tenant, collection)?);
                p.extend([t(key), t(sub)]);
                let n = tx.exec(&format!("UPDATE attestix_records SET body = ? WHERE {PART} AND list_key = ? AND kind = 'm' AND record_id = ?"), &p)?;
                if n == 0 {
                    let seq = next_seq(tx, tenant, collection, key)?;
                    let row = Row { key: key.clone(), kind: "m".into(), seq, record_id: Some(sub.clone()), body: body.clone() };
                    insert(tx, tenant, collection, &row)?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn replace(tx: &mut dyn Tx, tenant: &str, collection: &str, rows: &[Row], expected: Option<&[Row]>) -> Result<()> {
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
        assert_eq!(super::numbered("a = ? AND b = ?::text"), "a = $1 AND b = $2::text");
    }
}
