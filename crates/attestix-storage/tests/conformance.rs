//! One suite for every SQL backend. SQLite always runs; Postgres runs when
//! ATTESTIX_TEST_PG_URL (app role) and ATTESTIX_TEST_PG_ADMIN_URL are set.

use attestix_storage::pg::Pg;
use attestix_storage::sqlite::Sqlite;
use attestix_storage::{Error, Op, Repository};

fn tmp(name: &str) -> String {
    let d = std::env::temp_dir().join(format!("atx-storage-{}-{}-{name}", std::process::id(), rand_tag()));
    std::fs::create_dir_all(&d).unwrap();
    d.join("db.sqlite3").display().to_string()
}

fn rand_tag() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

fn app(name: &str) -> Option<(String, String)> {
    let url = std::env::var("ATTESTIX_TEST_PG_URL").ok()?;
    Some((url, format!("t_{name}_{}", rand_tag() % 1_000_000_007)))
}

fn f(field: &str, v: &str) -> Vec<(String, String)> {
    vec![(field.into(), v.into())]
}

fn ap(key: &str, body: &str) -> Op {
    Op::Append { key: key.into(), body: body.into(), id: None }
}

fn suite(r: &mut dyn Repository, other: &mut dyn Repository) {
    // CAS append: head 0 -> 1; a second writer still at head 0 loses.
    assert_eq!(r.append("t1", "audit", "events", r#"{"n":1}"#, 0).unwrap(), 1);
    assert_eq!(other.append("t1", "audit", "events", r#"{"n":"fork"}"#, 0), Err(Error::Conflict));
    assert_eq!(other.append("t1", "audit", "events", r#"{"n":2}"#, 1).unwrap(), 2);
    assert_eq!(r.last("t1", "audit", "events").unwrap().unwrap().body, r#"{"n":2}"#);

    // Record operations keep positions; filters treat a missing field as null.
    let ops = vec![
        ap("agents", r#"{"agent_id":"a","v":1}"#),
        ap("agents", r#"{"agent_id":"b","v":1,"flag":true}"#),
        ap("agents", r#"{"agent_id":"c","v":1}"#),
        Op::PutBy { key: "agents".into(), filter: f("agent_id", r#""b""#), body: r#"{"agent_id":"b","v":2}"#.into(), upsert: false },
        Op::PutBy { key: "agents".into(), filter: f("agent_id", r#""z""#), body: r#"{"agent_id":"z"}"#.into(), upsert: false },
        Op::PutBy { key: "agents".into(), filter: f("agent_id", r#""d""#), body: r#"{"agent_id":"d"}"#.into(), upsert: true },
        Op::DelBy { key: "agents".into(), filter: f("agent_id", r#""a""#), all: false },
        Op::PutKey { key: "scores".into(), sub: "b".into(), body: "1".into() },
        Op::PutKey { key: "scores".into(), sub: "b".into(), body: "2".into() },
        Op::PutKey { key: "scores".into(), sub: "c".into(), body: "3".into() },
    ];
    r.apply("t1", "identities", &ops, None).unwrap();
    let rows = r.load("t1", "identities").unwrap();
    let agents: Vec<_> = rows.iter().filter(|x| x.key == "agents").map(|x| (x.seq, x.body.as_str())).collect();
    assert_eq!(agents, vec![(2, r#"{"agent_id":"b","v":2}"#), (3, r#"{"agent_id":"c","v":1}"#), (4, r#"{"agent_id":"d"}"#)]);
    let scores: Vec<_> = rows.iter().filter(|x| x.key == "scores").map(|x| (x.record_id.clone().unwrap(), x.body.clone())).collect();
    assert_eq!(scores, vec![("b".into(), "2".into()), ("c".into(), "3".into())]);
    assert_eq!(r.find("t1", "identities", "agents", &f("flag", "null")).unwrap().unwrap().seq, 2);
    assert_eq!(r.find("t1", "identities", "agents", &f("v", "1")).unwrap().unwrap().seq, 3);
    assert!(r.find("t1", "identities", "agents", &f("agent_id", r#""a""#)).unwrap().is_none());

    // A guarded batch is all or nothing.
    let batch = vec![ap("agents", r#"{"agent_id":"e"}"#)];
    assert_eq!(r.apply("t1", "identities", &batch, Some(("agents", 3))), Err(Error::Conflict));
    assert_eq!(r.load("t1", "identities").unwrap().len(), rows.len());
    r.apply("t1", "identities", &batch, Some(("agents", 4))).unwrap();

    // Cursor scan is a range query over seq.
    for i in 3..=10 {
        r.append("t1", "audit", "events", &format!(r#"{{"n":{i}}}"#), i - 1).unwrap();
    }
    let page1 = r.scan("t1", "audit", "events", 0, 4).unwrap();
    let page2 = r.scan("t1", "audit", "events", page1.last().unwrap().seq, 4).unwrap();
    assert_eq!(page1.iter().chain(&page2).map(|x| x.seq).collect::<Vec<_>>(), (1..=8).collect::<Vec<_>>());

    // Tenants never see each other; replace rewrites one partition only.
    assert!(r.load("t2", "identities").unwrap().is_empty());
    r.append("t2", "identities", "agents", r#"{"agent_id":"a"}"#, 0).unwrap();
    assert_eq!(r.load("t2", "identities").unwrap().len(), 1);
    let rows = vec![attestix_storage::Row { key: "agents".into(), kind: "l".into(), seq: 1, record_id: None, body: r#"{"agent_id":"x"}"#.into() }];
    r.replace("t2", "identities", &rows, None).unwrap();
    assert_eq!(r.load("t2", "identities").unwrap(), rows);
    assert_eq!(r.load("t1", "identities").unwrap().iter().filter(|x| x.key == "agents").count(), 4);
    let mut parts = r.partitions().unwrap();
    parts.sort();
    assert_eq!(parts, vec![("t1".into(), "audit".into()), ("t1".into(), "identities".into()), ("t2".into(), "identities".into())]);

    // Erase deletes the rows.
    r.apply("t1", "identities", &[Op::DelBy { key: "agents".into(), filter: vec![], all: true }], None).unwrap();
    r.after_erase().unwrap();
    assert!(r.load("t1", "identities").unwrap().iter().all(|x| x.key != "agents"));

    // Locks exclude a second connection until released.
    assert!(r.lock("global", 1000).unwrap());
    assert!(r.lock("global", 10).unwrap()); // re-entrant on one connection
    assert!(!other.lock("global", 50).unwrap());
    r.unlock("global").unwrap();
    assert!(other.lock("global", 1000).unwrap());
    other.unlock("global").unwrap();

    assert!(matches!(r.apply("t1", "c", &[Op::DelBy { key: "k".into(), filter: f("bad field", "1"), all: true }], None), Err(Error::Invalid(_))));
    assert!(matches!(r.load("", "c"), Err(Error::Invalid(_))));
}

/// Two connections race CAS appends with retry: the chain stays linear.
fn race(open: impl Fn() -> Box<dyn Repository> + Sync) {
    let per = 40;
    std::thread::scope(|s| {
        for w in 0..2 {
            let open = &open;
            s.spawn(move || {
                let mut r = open();
                let mut done = 0;
                while done < per {
                    let head = r.last("t", "audit", "events").unwrap().map_or(0, |x| x.seq);
                    match r.append("t", "audit", "events", &format!(r#"{{"w":{w},"i":{done},"prev":{head}}}"#), head) {
                        Ok(_) => done += 1,
                        Err(Error::Conflict) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
            });
        }
    });
    let rows = open().load("t", "audit").unwrap();
    assert_eq!(rows.len(), 2 * per);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.seq, i as i64 + 1);
        assert!(row.body.ends_with(&format!(r#""prev":{i}}}"#)), "row {i} does not extend its predecessor");
    }
}

#[test]
fn sqlite_conformance() {
    let path = tmp("conf");
    let mut a = Sqlite::open(&path).unwrap();
    let mut b = Sqlite::open(&path).unwrap();
    suite(&mut a, &mut b);
}

#[test]
fn sqlite_concurrent_append() {
    let path = tmp("race");
    race(|| Box::new(Sqlite::open(&path).unwrap()));
}

#[test]
fn sqlite_memory_and_wal() {
    let mut m = Sqlite::open(":memory:").unwrap();
    m.append("t", "c", "k", "1", 0).unwrap();
    assert!(m.lock("x", 1).unwrap());
    m.after_erase().unwrap();
    let path = tmp("wal");
    drop(Sqlite::open(&path).unwrap());
    let c = rusqlite::Connection::open(&path).unwrap();
    let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn sqlite_refuses_newer_schema() {
    let path = tmp("schema");
    drop(Sqlite::open(&path).unwrap());
    rusqlite::Connection::open(&path).unwrap().execute("UPDATE attestix_schema SET version = 99", []).unwrap();
    assert!(matches!(Sqlite::open(&path), Err(Error::Invalid(m)) if m.contains("schema 99")));
}

#[test]
fn pg_conformance() {
    let Some((url, schema)) = app("conf") else { return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set") };
    let mut a = Pg::open(&url, None, Some(&schema), None).unwrap();
    let mut b = Pg::open(&url, None, Some(&schema), None).unwrap();
    suite(&mut a, &mut b);
}

#[test]
fn pg_concurrent_append() {
    let Some((url, schema)) = app("race") else { return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set") };
    race(|| Box::new(Pg::open(&url, None, Some(&schema), None).unwrap()));
}

#[test]
fn pg_row_level_security_holds_for_raw_sql() {
    let Some((url, schema)) = app("rls") else { return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set") };
    let mut r = Pg::open(&url, None, Some(&schema), None).unwrap();
    r.append("tenant-a", "identities", "agents", r#"{"agent_id":"a"}"#, 0).unwrap();
    r.append("tenant-b", "identities", "agents", r#"{"agent_id":"b"}"#, 0).unwrap();

    let mut c = postgres::Client::connect(&url, postgres::NoTls).unwrap();
    c.batch_execute(&format!("SET search_path TO {schema}")).unwrap();
    let count = |c: &mut postgres::Client, sql: &str| -> i64 { c.query_one(sql, &[]).unwrap().get(0) };
    // No tenant set: nothing is visible, not even with an explicit tenant filter.
    assert_eq!(count(&mut c, "SELECT count(*) FROM attestix_records"), 0);
    let mut tx = c.transaction().unwrap();
    tx.execute("SELECT set_config('attestix.tenant', 'tenant-a', true)", &[]).unwrap();
    let seen: Vec<String> = tx.query("SELECT tenant_id FROM attestix_records", &[]).unwrap().iter().map(|x| x.get(0)).collect();
    assert_eq!(seen, vec!["tenant-a".to_string()]);
    let b: i64 = tx.query_one("SELECT count(*) FROM attestix_records WHERE tenant_id = 'tenant-b'", &[]).unwrap().get(0);
    assert_eq!(b, 0);
    // Writing into another tenant is refused by the policy's WITH CHECK.
    let bad = tx.execute("INSERT INTO attestix_records VALUES ('tenant-b','identities','agents','l',9,NULL,'{}')", &[]);
    assert!(bad.is_err());
    drop(tx);
    let mut tx = c.transaction().unwrap();
    tx.execute("SELECT set_config('attestix.tenant', 'tenant-a', true)", &[]).unwrap();
    let n = tx.execute("UPDATE attestix_records SET body = '{}' WHERE tenant_id = 'tenant-b'", &[]).unwrap();
    assert_eq!(n, 0);
    let n = tx.execute("DELETE FROM attestix_records", &[]).unwrap();
    assert_eq!(n, 1); // only tenant-a's row
    drop(tx); // rolled back

    // FORCE RLS is on, so even the owning role is filtered.
    let forced: bool = c.query_one("SELECT relforcerowsecurity FROM pg_class WHERE oid = 'attestix_records'::regclass", &[]).unwrap().get(0);
    assert!(forced);
}

#[test]
fn pg_refuses_superuser_and_plaintext_remote() {
    let Ok(admin) = std::env::var("ATTESTIX_TEST_PG_ADMIN_URL") else { return eprintln!("skipped: ATTESTIX_TEST_PG_ADMIN_URL not set") };
    assert!(matches!(Pg::open(&admin, None, None, None), Err(Error::Invalid(m)) if m.contains("BYPASSRLS")));
    assert!(matches!(Pg::open("postgres://u@db.example.com/x", None, None, None), Err(Error::Invalid(m)) if m.contains("TLS")));
    assert!(matches!(Pg::open("postgres://u@db.example.com/x?sslmode=prefer", None, None, None), Err(Error::Invalid(m)) if m.contains("TLS")));
    match Pg::open("not a url %%", Some("s3cret"), None, None) {
        Err(Error::Invalid(m)) => assert!(!m.contains("s3cret") && !m.contains("%%")),
        _ => panic!("bad URL accepted"),
    }
}

/// Conditional writes on a real endpoint (RustFS for S3, Azurite for Azure).
fn blob_conditionals(b: &attestix_storage::blob::Blob, prefix: &str) {
    use attestix_storage::blob::When;
    let p = format!("{prefix}/obj");
    b.delete(&p).unwrap();
    assert!(b.get(&p).unwrap().is_none());
    let v1 = b.put(&p, b"1".to_vec(), When::Absent).unwrap().expect("create");
    assert!(b.put(&p, b"x".to_vec(), When::Absent).unwrap().is_none(), "second create must lose");
    let v2 = b.put(&p, b"2".to_vec(), When::Matches(v1.clone())).unwrap().expect("matching replace");
    assert!(b.put(&p, b"3".to_vec(), When::Matches(v1)).unwrap().is_none(), "stale replace must lose");
    let (data, v) = b.get(&p).unwrap().unwrap();
    assert_eq!((data.as_slice(), v.e_tag), (&b"2"[..], v2.e_tag));
    assert_eq!(b.list(prefix).unwrap(), vec![p.clone()]);
    b.put(&p, b"4".to_vec(), When::Always).unwrap().unwrap();
    b.delete(&p).unwrap();
    b.delete(&p).unwrap(); // deleting a missing object is fine
}

#[test]
fn s3_and_azure_conditional_writes() {
    use std::collections::HashMap;
    let tag = format!("rust-{}", rand_tag());
    if let Ok(ep) = std::env::var("ATTESTIX_TEST_S3_ENDPOINT") {
        let o: HashMap<String, String> = [("bucket", "attestix"), ("endpoint", ep.as_str()), ("region", "us-east-1"), ("allow_http", "true"),
            ("access_key_id", &std::env::var("ATTESTIX_TEST_S3_KEY").unwrap()), ("secret_access_key", &std::env::var("ATTESTIX_TEST_S3_SECRET").unwrap())]
            .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        blob_conditionals(&attestix_storage::blob::Blob::open("s3", &o).unwrap(), &tag);
    } else {
        eprintln!("skipped s3: ATTESTIX_TEST_S3_ENDPOINT not set");
    }
    if let Ok(key) = std::env::var("ATTESTIX_TEST_AZURE_KEY") {
        let o: HashMap<String, String> = [("container", "attestix"), ("account", "devstoreaccount1"), ("access_key", key.as_str()),
            ("use_emulator", "true"), ("allow_http", "true")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        blob_conditionals(&attestix_storage::blob::Blob::open("azure", &o).unwrap(), &tag);
    } else {
        eprintln!("skipped azure: ATTESTIX_TEST_AZURE_KEY not set");
    }
    if let Ok(url) = std::env::var("ATTESTIX_TEST_GCS_URL") {
        // The emulator ignores ifGenerationMatch: a second create succeeds. The
        // Python repository's probe turns exactly this into a refusal.
        let key = format!(r#"{{"gcs_base_url":"{url}","disable_oauth":true,"client_email":"","private_key":"","private_key_id":""}}"#);
        let o: HashMap<String, String> = [("bucket".to_string(), "attestix".to_string()), ("service_account_key".to_string(), key)].into();
        let b = attestix_storage::blob::Blob::open("gcs", &o).unwrap();
        let p = format!("{tag}/gcs");
        assert!(b.put(&p, b"1".to_vec(), attestix_storage::blob::When::Absent).unwrap().is_some());
        assert!(b.get(&p).unwrap().is_some());
        b.delete(&p).unwrap();
    }
    use attestix_storage::Error;
    let bad: HashMap<String, String> = [("bucket".to_string(), "b".to_string()), ("nope".to_string(), "1".to_string())].into();
    assert!(matches!(attestix_storage::blob::Blob::open("s3", &bad), Err(Error::Invalid(m)) if m.contains("nope")));
    assert!(matches!(attestix_storage::blob::Blob::open("ftp", &HashMap::new()), Err(Error::Invalid(_))));
    assert!(matches!(attestix_storage::blob::Blob::open("gcs", &HashMap::new()), Err(Error::Invalid(m)) if m.contains("bucket")));
}

#[test]
fn pg_tls_verify_full() {
    let (Ok(url), Ok(ca)) = (std::env::var("ATTESTIX_TEST_PG_TLS_URL"), std::env::var("ATTESTIX_TEST_PG_CA")) else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_TLS_URL / ATTESTIX_TEST_PG_CA not set");
    };
    let schema = format!("tls_{}", rand_tag() % 1_000_000_007);
    // The server's self-signed CA: verify-full passes with it, fails with the public roots.
    let mut r = Pg::open(&url, None, Some(&schema), Some(&ca)).expect("verify-full with the CA");
    r.append("t", "c", "k", "1", 0).unwrap();
    let in_url = format!("{url}&sslrootcert={ca}");
    assert!(Pg::open(&in_url, None, Some(&schema), None).is_ok(), "sslrootcert in the URL");
    assert!(Pg::open(&url, None, Some(&schema), None).is_err(), "verify-full must fail without the CA");
    let require = url.replace("sslmode=verify-full", "sslmode=require");
    assert!(Pg::open(&require, None, Some(&schema), None).is_err(), "require verifies the chain too");
    assert!(Pg::open(&require, None, Some(&schema), Some(&ca)).is_ok());
    let ca_only = url.replace("sslmode=verify-full", "sslmode=verify-ca");
    assert!(matches!(Pg::open(&ca_only, None, None, Some(&ca)), Err(Error::Invalid(m)) if m.contains("verify-full")));
}

#[test]
fn sqlite_erasure_fails_while_a_reader_pins_the_wal() {
    // PRAGMA wal_checkpoint(TRUNCATE) reports busy as a result row, not an
    // error: erasure must notice and fail instead of leaving plaintext in the WAL.
    let path = tmp("walbusy");
    let mut r = Sqlite::open(&path).unwrap();
    r.append("t", "c", "k", r#"{"secret":"x"}"#, 0).unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader.query_row("SELECT count(*) FROM attestix_records", [], |x| x.get(0)).unwrap();
    r.apply("t", "c", &[Op::DelBy { key: "k".into(), filter: vec![], all: true }], None).unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(r.after_erase(), Err(Error::Backend(m)) if m.contains("WAL")), "busy checkpoint reported success");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    reader.execute_batch("COMMIT").unwrap();
    r.after_erase().unwrap();
}

#[test]
fn replace_is_conditional_on_the_rows_read() {
    let mut r = Sqlite::open(&tmp("cond")).unwrap();
    r.append("t", "c", "k", "1", 0).unwrap();
    let seen = r.load("t", "c").unwrap();
    r.append("t", "c", "k", "2", 1).unwrap(); // a concurrent write after the read
    let clean = vec![attestix_storage::Row { key: "k".into(), kind: "l".into(), seq: 1, record_id: None, body: "0".into() }];
    assert_eq!(r.replace("t", "c", &clean, Some(&seen)), Err(Error::Conflict));
    assert_eq!(r.load("t", "c").unwrap().len(), 2);
    let seen = r.load("t", "c").unwrap();
    r.replace("t", "c", &clean, Some(&seen)).unwrap();
    assert_eq!(r.load("t", "c").unwrap(), clean);
}
