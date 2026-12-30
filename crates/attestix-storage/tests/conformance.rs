//! One suite for every SQL backend. SQLite always runs; Postgres runs when
//! ATTESTIX_TEST_PG_URL (app role) and ATTESTIX_TEST_PG_ADMIN_URL are set.

use attestix_storage::pg::Pg;
use attestix_storage::sqlite::Sqlite;
use attestix_storage::{Error, Guard, Op, Repository};

fn tmp(name: &str) -> String {
    let d = std::env::temp_dir().join(format!(
        "atx-storage-{}-{}-{name}",
        std::process::id(),
        rand_tag()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d.join("db.sqlite3").display().to_string()
}

fn rand_tag() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn app(name: &str) -> Option<(String, String)> {
    let url = std::env::var("ATTESTIX_TEST_PG_URL").ok()?;
    Some((url, format!("t_{name}_{}", rand_tag() % 1_000_000_007)))
}

fn f(field: &str, v: &str) -> Vec<(String, String)> {
    vec![(field.into(), v.into())]
}

fn ap(key: &str, body: &str) -> Op {
    Op::Append {
        key: key.into(),
        body: body.into(),
        id: None,
    }
}

fn suite(r: &mut dyn Repository, other: &mut dyn Repository) {
    // CAS append: head 0 -> 1; a second writer still at head 0 loses.
    assert_eq!(
        r.append("t1", "audit", "events", r#"{"n":1}"#, 0).unwrap(),
        1
    );
    assert_eq!(
        other.append("t1", "audit", "events", r#"{"n":"fork"}"#, 0),
        Err(Error::Conflict)
    );
    assert_eq!(
        other
            .append("t1", "audit", "events", r#"{"n":2}"#, 1)
            .unwrap(),
        2
    );
    assert_eq!(
        r.last("t1", "audit", "events").unwrap().unwrap().body,
        r#"{"n":2}"#
    );

    // Record operations keep positions; filters treat a missing field as null.
    let ops = vec![
        ap("agents", r#"{"agent_id":"a","v":1}"#),
        ap("agents", r#"{"agent_id":"b","v":1,"flag":true}"#),
        ap("agents", r#"{"agent_id":"c","v":1}"#),
        Op::PutBy {
            key: "agents".into(),
            filter: f("agent_id", r#""b""#),
            body: r#"{"agent_id":"b","v":2}"#.into(),
            upsert: false,
            id: None,
        },
        Op::PutBy {
            key: "agents".into(),
            filter: f("agent_id", r#""z""#),
            body: r#"{"agent_id":"z"}"#.into(),
            upsert: false,
            id: None,
        },
        Op::PutBy {
            key: "agents".into(),
            filter: f("agent_id", r#""d""#),
            body: r#"{"agent_id":"d"}"#.into(),
            upsert: true,
            id: None,
        },
        Op::DelBy {
            key: "agents".into(),
            filter: f("agent_id", r#""a""#),
            all: false,
            id: None,
        },
        Op::PutKey {
            key: "scores".into(),
            sub: "b".into(),
            body: "1".into(),
        },
        Op::PutKey {
            key: "scores".into(),
            sub: "b".into(),
            body: "2".into(),
        },
        Op::PutKey {
            key: "scores".into(),
            sub: "c".into(),
            body: "3".into(),
        },
    ];
    r.apply("t1", "identities", &ops, &[]).unwrap();
    let rows = r.load("t1", "identities").unwrap();
    let agents: Vec<_> = rows
        .iter()
        .filter(|x| x.key == "agents")
        .map(|x| (x.seq, x.body.as_str()))
        .collect();
    assert_eq!(
        agents,
        vec![
            (2, r#"{"agent_id":"b","v":2}"#),
            (3, r#"{"agent_id":"c","v":1}"#),
            (4, r#"{"agent_id":"d"}"#)
        ]
    );
    let scores: Vec<_> = rows
        .iter()
        .filter(|x| x.key == "scores")
        .map(|x| (x.record_id.clone().unwrap(), x.body.clone()))
        .collect();
    assert_eq!(
        scores,
        vec![("b".into(), "2".into()), ("c".into(), "3".into())]
    );
    assert_eq!(
        r.find("t1", "identities", "agents", &f("flag", "null"))
            .unwrap()
            .unwrap()
            .seq,
        2
    );
    assert_eq!(
        r.find("t1", "identities", "agents", &f("v", "1"))
            .unwrap()
            .unwrap()
            .seq,
        3
    );
    assert!(r
        .find("t1", "identities", "agents", &f("agent_id", r#""a""#))
        .unwrap()
        .is_none());

    // A guarded batch is all or nothing.
    let batch = vec![ap("agents", r#"{"agent_id":"e"}"#)];
    assert_eq!(
        r.apply(
            "t1",
            "identities",
            &batch,
            &[Guard::Head {
                key: "agents".into(),
                head: 3
            }]
        ),
        Err(Error::Conflict)
    );
    assert_eq!(r.load("t1", "identities").unwrap().len(), rows.len());
    r.apply(
        "t1",
        "identities",
        &batch,
        &[Guard::Head {
            key: "agents".into(),
            head: 4,
        }],
    )
    .unwrap();

    // Cursor scan is a range query over seq.
    for i in 3..=10 {
        r.append("t1", "audit", "events", &format!(r#"{{"n":{i}}}"#), i - 1)
            .unwrap();
    }
    let page1 = r.scan("t1", "audit", "events", 0, 4).unwrap();
    let page2 = r
        .scan("t1", "audit", "events", page1.last().unwrap().seq, 4)
        .unwrap();
    assert_eq!(
        page1
            .iter()
            .chain(&page2)
            .map(|x| x.seq)
            .collect::<Vec<_>>(),
        (1..=8).collect::<Vec<_>>()
    );

    // Tenants never see each other; replace rewrites one partition only.
    assert!(r.load("t2", "identities").unwrap().is_empty());
    r.append("t2", "identities", "agents", r#"{"agent_id":"a"}"#, 0)
        .unwrap();
    assert_eq!(r.load("t2", "identities").unwrap().len(), 1);
    let rows = vec![attestix_storage::Row {
        key: "agents".into(),
        kind: "l".into(),
        seq: 1,
        record_id: None,
        body: r#"{"agent_id":"x"}"#.into(),
    }];
    r.replace("t2", "identities", &rows, None).unwrap();
    assert_eq!(r.load("t2", "identities").unwrap(), rows);
    assert_eq!(
        r.load("t1", "identities")
            .unwrap()
            .iter()
            .filter(|x| x.key == "agents")
            .count(),
        4
    );
    let mut parts = r.partitions().unwrap();
    parts.sort();
    assert_eq!(
        parts,
        vec![
            ("t1".into(), "audit".into()),
            ("t1".into(), "identities".into()),
            ("t2".into(), "identities".into())
        ]
    );

    // Erase deletes the rows.
    r.apply(
        "t1",
        "identities",
        &[Op::DelBy {
            key: "agents".into(),
            filter: vec![],
            all: true,
            id: None,
        }],
        &[],
    )
    .unwrap();
    r.after_erase().unwrap();
    assert!(r
        .load("t1", "identities")
        .unwrap()
        .iter()
        .all(|x| x.key != "agents"));

    // Record compare-and-swap, unique insert, row guards, last match, id lookup.
    let up = |id: &str, v: i64| format!(r#"{{"agent_id":"{id}","v":{v}}}"#);
    r.apply(
        "t3",
        "identities",
        &[
            Op::Append {
                key: "agents".into(),
                body: up("a", 1),
                id: Some("a".into()),
            },
            Op::Append {
                key: "agents".into(),
                body: up("b", 1),
                id: Some("b".into()),
            },
        ],
        &[],
    )
    .unwrap();
    let swap = |old: String, new: String| Op::Swap {
        key: "agents".into(),
        old,
        body: new,
        id: Some("a".into()),
    };
    r.apply("t3", "identities", &[swap(up("a", 1), up("a", 2))], &[])
        .unwrap();
    assert_eq!(
        other.apply("t3", "identities", &[swap(up("a", 1), up("a", 9))], &[]),
        Err(Error::Conflict),
        "stale swap must lose"
    );
    let uniq = |if_absent| Op::AddUnique {
        key: "agents".into(),
        filter: f("agent_id", r#""a""#),
        body: up("a", 0),
        id: Some("a".into()),
        if_absent,
    };
    assert_eq!(
        r.apply("t3", "identities", &[uniq(false)], &[]),
        Err(Error::Conflict)
    );
    r.apply("t3", "identities", &[uniq(true)], &[]).unwrap(); // no-op
    let scalar = |v: &str| Op::AddUnique {
        key: "revoked".into(),
        filter: vec![("".into(), v.into())],
        body: v.into(),
        id: Some(v.into()),
        if_absent: true,
    };
    r.apply(
        "t3",
        "identities",
        &[scalar("5"), scalar("5"), scalar("7")],
        &[],
    )
    .unwrap();
    assert_eq!(
        r.lookup("t3", "identities", "revoked", "5").unwrap().len(),
        1
    );
    let row_guard = |exp: Option<String>| Guard::Row {
        key: "agents".into(),
        filter: f("agent_id", r#""b""#),
        expected: exp,
        id: Some("b".into()),
    };
    let app = Op::Append {
        key: "agents".into(),
        body: up("c", 1),
        id: Some("c".into()),
    };
    assert_eq!(
        r.apply(
            "t3",
            "identities",
            std::slice::from_ref(&app),
            &[row_guard(Some(up("b", 0)))]
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        r.apply(
            "t3",
            "identities",
            std::slice::from_ref(&app),
            &[row_guard(None)]
        ),
        Err(Error::Conflict)
    );
    r.apply(
        "t3",
        "identities",
        std::slice::from_ref(&app),
        &[row_guard(Some(up("b", 1)))],
    )
    .unwrap();
    let missing = Guard::Row {
        key: "agents".into(),
        filter: f("agent_id", r#""zz""#),
        expected: None,
        id: None,
    };
    r.apply("t3", "identities", &[], &[missing]).unwrap();
    assert_eq!(
        r.find_last("t3", "identities", "agents", &f("v", "1"))
            .unwrap()
            .unwrap()
            .body,
        up("c", 1)
    );
    let got = r.lookup("t3", "identities", "agents", "a").unwrap();
    assert_eq!(
        got.iter().map(|x| x.body.clone()).collect::<Vec<_>>(),
        vec![up("a", 2)]
    );
    assert!(r
        .lookup("t3", "identities", "agents", "nobody")
        .unwrap()
        .is_empty());
    assert_eq!(r.schema_version().unwrap(), 4); // schema 4: single-use index (0.7.0 review)

    // Several partitions in one transaction: all or nothing.
    let b = |coll: &str, body: &str, head: i64| attestix_storage::Batch {
        tenant: "t4".into(),
        collection: coll.into(),
        ops: vec![Op::Append {
            key: "log".into(),
            body: body.into(),
            id: None,
        }],
        guards: vec![Guard::Head {
            key: "log".into(),
            head,
        }],
    };
    r.apply_many(&[b("provenance", "1", 0), b("audit", "1", 0)])
        .unwrap();
    assert_eq!(
        r.apply_many(&[b("provenance", "2", 1), b("audit", "2", 0)]),
        Err(Error::Conflict)
    );
    assert_eq!(
        r.load("t4", "provenance").unwrap().len(),
        1,
        "a lost guard in one partition wrote the other"
    );
    r.apply_many(&[b("provenance", "2", 1), b("audit", "2", 1)])
        .unwrap();
    assert_eq!(r.load("t4", "audit").unwrap().len(), 2);

    // Locks exclude a second connection until released.
    assert!(r.lock("global", 1000).unwrap());
    assert!(r.lock("global", 10).unwrap()); // re-entrant on one connection
    assert!(!other.lock("global", 50).unwrap());
    r.unlock("global").unwrap();
    assert!(other.lock("global", 1000).unwrap());
    other.unlock("global").unwrap();

    assert!(matches!(
        r.apply(
            "t1",
            "c",
            &[Op::DelBy {
                key: "k".into(),
                filter: f("bad field", "1"),
                all: true,
                id: None
            }],
            &[]
        ),
        Err(Error::Invalid(_))
    ));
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
                    match r.append(
                        "t",
                        "audit",
                        "events",
                        &format!(r#"{{"w":{w},"i":{done},"prev":{head}}}"#),
                        head,
                    ) {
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
        assert!(
            row.body.ends_with(&format!(r#""prev":{i}}}"#)),
            "row {i} does not extend its predecessor"
        );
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
    let mode: String = c
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn sqlite_refuses_newer_schema() {
    let path = tmp("schema");
    drop(Sqlite::open(&path).unwrap());
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE attestix_schema SET version = 99", [])
        .unwrap();
    assert!(matches!(Sqlite::open(&path), Err(Error::Invalid(m)) if m.contains("schema 99")));
}

#[test]
fn pg_conformance() {
    let Some((url, schema)) = app("conf") else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set");
    };
    let mut a = Pg::open(&url, None, Some(&schema), None).unwrap();
    let mut b = Pg::open(&url, None, Some(&schema), None).unwrap();
    suite(&mut a, &mut b);
}

#[test]
fn pg_concurrent_append() {
    let Some((url, schema)) = app("race") else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set");
    };
    race(|| Box::new(Pg::open(&url, None, Some(&schema), None).unwrap()));
}

#[test]
fn pg_row_level_security_holds_for_raw_sql() {
    let Some((url, schema)) = app("rls") else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set");
    };
    let mut r = Pg::open(&url, None, Some(&schema), None).unwrap();
    r.append("tenant-a", "identities", "agents", r#"{"agent_id":"a"}"#, 0)
        .unwrap();
    r.append("tenant-b", "identities", "agents", r#"{"agent_id":"b"}"#, 0)
        .unwrap();

    let mut c = postgres::Client::connect(&url, postgres::NoTls).unwrap();
    c.batch_execute(&format!("SET search_path TO {schema}"))
        .unwrap();
    let count =
        |c: &mut postgres::Client, sql: &str| -> i64 { c.query_one(sql, &[]).unwrap().get(0) };
    // No tenant set: nothing is visible, not even with an explicit tenant filter.
    assert_eq!(count(&mut c, "SELECT count(*) FROM attestix_records"), 0);
    let mut tx = c.transaction().unwrap();
    tx.execute(
        "SELECT set_config('attestix.tenant', 'tenant-a', true)",
        &[],
    )
    .unwrap();
    let seen: Vec<String> = tx
        .query("SELECT tenant_id FROM attestix_records", &[])
        .unwrap()
        .iter()
        .map(|x| x.get(0))
        .collect();
    assert_eq!(seen, vec!["tenant-a".to_string()]);
    let b: i64 = tx
        .query_one(
            "SELECT count(*) FROM attestix_records WHERE tenant_id = 'tenant-b'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(b, 0);
    // Writing into another tenant is refused by the policy's WITH CHECK.
    let bad = tx.execute(
        "INSERT INTO attestix_records VALUES ('tenant-b','identities','agents','l',9,NULL,'{}')",
        &[],
    );
    assert!(bad.is_err());
    drop(tx);
    let mut tx = c.transaction().unwrap();
    tx.execute(
        "SELECT set_config('attestix.tenant', 'tenant-a', true)",
        &[],
    )
    .unwrap();
    let n = tx
        .execute(
            "UPDATE attestix_records SET body = '{}' WHERE tenant_id = 'tenant-b'",
            &[],
        )
        .unwrap();
    assert_eq!(n, 0);
    let n = tx.execute("DELETE FROM attestix_records", &[]).unwrap();
    assert_eq!(n, 1); // only tenant-a's row
    drop(tx); // rolled back

    // FORCE RLS is on, so even the owning role is filtered.
    let forced: bool = c
        .query_one(
            "SELECT relforcerowsecurity FROM pg_class WHERE oid = 'attestix_records'::regclass",
            &[],
        )
        .unwrap()
        .get(0);
    assert!(forced);
}

#[test]
fn pg_refuses_superuser_and_plaintext_remote() {
    let Ok(admin) = std::env::var("ATTESTIX_TEST_PG_ADMIN_URL") else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_ADMIN_URL not set");
    };
    assert!(
        matches!(Pg::open(&admin, None, None, None), Err(Error::Invalid(m)) if m.contains("BYPASSRLS"))
    );
    assert!(
        matches!(Pg::open("postgres://u@db.example.com/x", None, None, None), Err(Error::Invalid(m)) if m.contains("TLS"))
    );
    assert!(
        matches!(Pg::open("postgres://u@db.example.com/x?sslmode=prefer", None, None, None), Err(Error::Invalid(m)) if m.contains("TLS"))
    );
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
    let v1 = b
        .put(&p, b"1".to_vec(), When::Absent)
        .unwrap()
        .expect("create");
    assert!(
        b.put(&p, b"x".to_vec(), When::Absent).unwrap().is_none(),
        "second create must lose"
    );
    let v2 = b
        .put(&p, b"2".to_vec(), When::Matches(v1.clone()))
        .unwrap()
        .expect("matching replace");
    assert!(
        b.put(&p, b"3".to_vec(), When::Matches(v1))
            .unwrap()
            .is_none(),
        "stale replace must lose"
    );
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
        let o: HashMap<String, String> = [
            ("bucket", "attestix"),
            ("endpoint", ep.as_str()),
            ("region", "us-east-1"),
            ("allow_http", "true"),
            (
                "access_key_id",
                &std::env::var("ATTESTIX_TEST_S3_KEY").unwrap(),
            ),
            (
                "secret_access_key",
                &std::env::var("ATTESTIX_TEST_S3_SECRET").unwrap(),
            ),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        blob_conditionals(&attestix_storage::blob::Blob::open("s3", &o).unwrap(), &tag);
    } else {
        eprintln!("skipped s3: ATTESTIX_TEST_S3_ENDPOINT not set");
    }
    if let Ok(key) = std::env::var("ATTESTIX_TEST_AZURE_KEY") {
        let o: HashMap<String, String> = [
            ("container", "attestix"),
            ("account", "devstoreaccount1"),
            ("access_key", key.as_str()),
            ("use_emulator", "true"),
            ("allow_http", "true"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        blob_conditionals(
            &attestix_storage::blob::Blob::open("azure", &o).unwrap(),
            &tag,
        );
    } else {
        eprintln!("skipped azure: ATTESTIX_TEST_AZURE_KEY not set");
    }
    if let Ok(url) = std::env::var("ATTESTIX_TEST_GCS_URL") {
        // The emulator ignores ifGenerationMatch: a second create succeeds. The
        // Python repository's probe turns exactly this into a refusal.
        let key = format!(
            r#"{{"gcs_base_url":"{url}","disable_oauth":true,"client_email":"","private_key":"","private_key_id":""}}"#
        );
        let o: HashMap<String, String> = [
            ("bucket".to_string(), "attestix".to_string()),
            ("service_account_key".to_string(), key),
        ]
        .into();
        let b = attestix_storage::blob::Blob::open("gcs", &o).unwrap();
        let p = format!("{tag}/gcs");
        assert!(b
            .put(&p, b"1".to_vec(), attestix_storage::blob::When::Absent)
            .unwrap()
            .is_some());
        assert!(b.get(&p).unwrap().is_some());
        b.delete(&p).unwrap();
    }
    use attestix_storage::Error;
    let bad: HashMap<String, String> = [
        ("bucket".to_string(), "b".to_string()),
        ("nope".to_string(), "1".to_string()),
    ]
    .into();
    assert!(
        matches!(attestix_storage::blob::Blob::open("s3", &bad), Err(Error::Invalid(m)) if m.contains("nope"))
    );
    assert!(matches!(
        attestix_storage::blob::Blob::open("ftp", &HashMap::new()),
        Err(Error::Invalid(_))
    ));
    assert!(
        matches!(attestix_storage::blob::Blob::open("gcs", &HashMap::new()), Err(Error::Invalid(m)) if m.contains("bucket"))
    );
}

#[test]
fn pg_tls_verify_full() {
    let (Ok(url), Ok(ca)) = (
        std::env::var("ATTESTIX_TEST_PG_TLS_URL"),
        std::env::var("ATTESTIX_TEST_PG_CA"),
    ) else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_TLS_URL / ATTESTIX_TEST_PG_CA not set");
    };
    // The Python suite reads the same URL without a password (its literal-password
    // refusal) and the password from ATTESTIX_TEST_PG_TLS_PASSWORD; accept both forms.
    let pw = std::env::var("ATTESTIX_TEST_PG_TLS_PASSWORD").ok();
    let pw = pw.as_deref();
    let schema = format!("tls_{}", rand_tag() % 1_000_000_007);
    // The server's self-signed CA: verify-full passes with it, fails with the public roots.
    let mut r = Pg::open(&url, pw, Some(&schema), Some(&ca)).expect("verify-full with the CA");
    r.append("t", "c", "k", "1", 0).unwrap();
    let in_url = format!("{url}&sslrootcert={ca}");
    assert!(
        Pg::open(&in_url, pw, Some(&schema), None).is_ok(),
        "sslrootcert in the URL"
    );
    assert!(
        Pg::open(&url, pw, Some(&schema), None).is_err(),
        "verify-full must fail without the CA"
    );
    let require = url.replace("sslmode=verify-full", "sslmode=require");
    assert!(
        Pg::open(&require, pw, Some(&schema), None).is_err(),
        "require verifies the chain too"
    );
    assert!(Pg::open(&require, pw, Some(&schema), Some(&ca)).is_ok());
    let ca_only = url.replace("sslmode=verify-full", "sslmode=verify-ca");
    assert!(
        matches!(Pg::open(&ca_only, pw, None, Some(&ca)), Err(Error::Invalid(m)) if m.contains("verify-full"))
    );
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
    let _: i64 = reader
        .query_row("SELECT count(*) FROM attestix_records", [], |x| x.get(0))
        .unwrap();
    r.apply(
        "t",
        "c",
        &[Op::DelBy {
            key: "k".into(),
            filter: vec![],
            all: true,
            id: None,
        }],
        &[],
    )
    .unwrap();
    let started = std::time::Instant::now();
    assert!(
        matches!(r.after_erase(), Err(Error::Backend(m)) if m.contains("WAL")),
        "busy checkpoint reported success"
    );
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
    let clean = vec![attestix_storage::Row {
        key: "k".into(),
        kind: "l".into(),
        seq: 1,
        record_id: None,
        body: "0".into(),
    }];
    assert_eq!(
        r.replace("t", "c", &clean, Some(&seen)),
        Err(Error::Conflict)
    );
    assert_eq!(r.load("t", "c").unwrap().len(), 2);
    let seen = r.load("t", "c").unwrap();
    r.replace("t", "c", &clean, Some(&seen)).unwrap();
    assert_eq!(r.load("t", "c").unwrap(), clean);
}

#[test]
fn sqlite_v1_store_gets_record_ids_backfilled() {
    let path = tmp("v1");
    let mut r = Sqlite::open(&path).unwrap();
    r.append(
        "t",
        "credentials",
        "credentials",
        r#"{"id":"urn:1","x":1}"#,
        0,
    )
    .unwrap();
    r.apply(
        "t",
        "credentials",
        &[Op::Append {
            key: "revoked_ids".into(),
            body: r#""urn:1""#.into(),
            id: None,
        }],
        &[],
    )
    .unwrap();
    drop(r);
    // An older store: version 1, no record ids, no index.
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch("UPDATE attestix_records SET record_id = NULL; UPDATE attestix_schema SET version = 1; DROP INDEX attestix_records_rid_seq;").unwrap();
    drop(c);
    let mut r = Sqlite::open(&path).unwrap();
    assert_eq!(r.schema_version().unwrap(), 1);
    assert!(r
        .lookup("t", "credentials", "credentials", "urn:1")
        .unwrap()
        .is_empty());
    let spec = vec![
        (
            "credentials".to_string(),
            "credentials".to_string(),
            "id".to_string(),
        ),
        (
            "credentials".to_string(),
            "revoked_ids".to_string(),
            String::new(),
        ),
    ];
    r.backfill_ids(&spec).unwrap();
    assert_eq!(r.schema_version().unwrap(), 4); // schema 4: single-use index (0.7.0 review)
    assert_eq!(
        r.lookup("t", "credentials", "credentials", "urn:1")
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        r.lookup("t", "credentials", "revoked_ids", "urn:1")
            .unwrap()
            .len(),
        1
    );
    let plan: String = rusqlite::Connection::open(&path).unwrap()
        .query_row("EXPLAIN QUERY PLAN SELECT seq FROM attestix_records WHERE tenant_id='t' AND collection='credentials' AND list_key='credentials' AND record_id='urn:1'", [], |x| x.get(3)).unwrap();
    assert!(plan.contains("attestix_records_rid_seq"), "{plan}");
}

#[test]
fn sqlite_id_lookup_searches_the_id_index_not_the_whole_list() {
    // Benchmark V2 rerun: without ANALYZE statistics SQLite answered an id
    // lookup ordered by seq by walking the primary key over the whole list,
    // so each log append got slower as the log grew (8 ms at 10k, 15 ms at 20k).
    let path = tmp("plan");
    let mut r = Sqlite::open(&path).unwrap();
    for i in 0..50 {
        r.append(
            "t",
            "provenance",
            "audit_log",
            &format!(r#"{{"log_id":"l{i}"}}"#),
            i,
        )
        .unwrap();
    }
    drop(r);
    let c = rusqlite::Connection::open(&path).unwrap();
    for sql in [
        "SELECT seq FROM attestix_records WHERE tenant_id = 't' AND collection = 'provenance' AND list_key = 'audit_log' AND kind = 'l' AND record_id = 'l7' ORDER BY seq",
        "SELECT seq FROM attestix_records WHERE tenant_id = 't' AND collection = 'provenance' AND list_key = 'audit_log' AND kind = 'l' AND body = '{}' AND record_id = 'l7' ORDER BY seq LIMIT 1",
    ] {
        let plan: String = c.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [], |x| x.get(3)).unwrap();
        assert!(plan.contains("record_id=?"), "an id lookup must search the id index: {plan}");
    }
}

#[test]
fn pg_writers_of_different_keys_do_not_wait_for_each_other() {
    let Some((url, schema)) = app("keys") else {
        return eprintln!("skipped: ATTESTIX_TEST_PG_URL not set");
    };
    let mut a = Pg::open(&url, None, Some(&schema), None).unwrap();
    a.append("t", "provenance", "audit_log", "1", 0).unwrap();
    // Hold the per-key lock of audit_log in an open transaction on a raw connection.
    let mut raw = postgres::Client::connect(&url, postgres::NoTls).unwrap();
    raw.batch_execute(&format!("SET search_path TO {schema}"))
        .unwrap();
    let mut tx = raw.transaction().unwrap();
    let held = "t\u{1f}provenance\u{1f}audit_log";
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        &[&held],
    )
    .unwrap();
    let started = std::time::Instant::now();
    a.apply(
        "t",
        "provenance",
        &[Op::Append {
            key: "entries".into(),
            body: "2".into(),
            id: None,
        }],
        &[],
    )
    .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "a write to another key waited for the lock"
    );
    drop(tx);
}
