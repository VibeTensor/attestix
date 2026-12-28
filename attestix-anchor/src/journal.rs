//! Append-only publish journal. The signed bytes or request are written before
//! sending, so a crash or timeout resumes by lookup or by resending the same
//! bytes, never by building a second anchor for the same root.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Prepared,
    Submitted,
    Pending,
    Final,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub instance: String,
    pub root: String,
    pub state: State,
    pub at: i64,
    #[serde(default)]
    pub data: Map<String, Value>,
}

pub trait Journal {
    fn record(&mut self, e: Entry) -> Result<(), String>;
    fn entries(&self) -> &[Entry];

    fn latest(&self, instance: &str, root: &str) -> Option<Entry> {
        self.entries()
            .iter()
            .rev()
            .find(|e| e.instance == instance && e.root == root)
            .cloned()
    }
}

#[derive(Default)]
pub struct MemJournal {
    pub entries: Vec<Entry>,
}

impl Journal for MemJournal {
    fn record(&mut self, e: Entry) -> Result<(), String> {
        self.entries.push(e);
        Ok(())
    }
    fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

// ponytail: one writer at a time (the fixed-interval timer); add a file lock if ticks can overlap.
pub struct FileJournal {
    path: PathBuf,
    entries: Vec<Entry>,
}

impl FileJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<FileJournal, String> {
        let path = path.into();
        let mut text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => return Err("cannot read journal".into()),
        };
        // A crash mid-append leaves one partial last line; that write never
        // completed, so cut it off before appending anything after it.
        if !text.is_empty() && !text.ends_with('\n') {
            let keep = text.rfind('\n').map(|i| i + 1).unwrap_or(0);
            let f = OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(|_| "cannot repair journal")?;
            f.set_len(keep as u64)
                .and_then(|_| f.sync_all())
                .map_err(|_| "cannot repair journal")?;
            text.truncate(keep);
        }
        let mut entries = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            entries.push(
                serde_json::from_str::<Entry>(line)
                    .map_err(|_| format!("journal line {} is corrupt", i + 1))?,
            );
        }
        Ok(FileJournal { path, entries })
    }
}

impl Journal for FileJournal {
    fn record(&mut self, e: Entry) -> Result<(), String> {
        let mut line = serde_json::to_vec(&e).map_err(|_| "journal entry does not serialise")?;
        line.push(b'\n');
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&self.path).map_err(|_| "cannot open journal")?;
        f.write_all(&line)
            .and_then(|_| f.sync_all())
            .map_err(|_| "journal write failed")?;
        self.entries.push(e);
        Ok(())
    }
    fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

/// Backlog, 24 h spend and last success per instance, for `attestix anchor --status`.
pub fn summary(j: &dyn Journal, now: i64) -> Value {
    let mut out = Map::new();
    let mut latest: Vec<&Entry> = Vec::new();
    for e in j.entries().iter().rev() {
        if !latest
            .iter()
            .any(|l| l.instance == e.instance && l.root == e.root)
        {
            latest.push(e);
        }
    }
    let instances: std::collections::BTreeSet<&str> =
        j.entries().iter().map(|e| e.instance.as_str()).collect();
    for inst in instances {
        let backlog = latest
            .iter()
            .filter(|e| e.instance == inst && !matches!(e.state, State::Final | State::Failed))
            .count();
        let failed = latest
            .iter()
            .filter(|e| e.instance == inst && e.state == State::Failed)
            .count();
        let (count, fee) = spend(j, inst, now - 86_400);
        let last = j
            .entries()
            .iter()
            .rev()
            .find(|e| e.instance == inst && e.state == State::Final)
            .map(|e| crate::receipt::rfc3339(e.at));
        out.insert(inst.into(), json!({"backlog": backlog, "failed": failed, "anchors_24h": count, "max_fee_24h_wei": fee.to_string(), "last_final": last}));
    }
    Value::Object(out)
}

/// Distinct roots prepared since `from`, and the sum of their worst-case fees.
pub fn spend(j: &dyn Journal, instance: &str, from: i64) -> (u64, u128) {
    let mut roots = std::collections::BTreeSet::new();
    let mut fee = 0u128;
    for e in j
        .entries()
        .iter()
        .filter(|e| e.instance == instance && e.at >= from && e.state == State::Prepared)
    {
        if roots.insert(e.root.clone()) {
            fee = fee.saturating_add(
                e.data
                    .get("max_cost_wei")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            );
        }
    }
    (roots.len() as u64, fee)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(root: &str, state: State, at: i64) -> Entry {
        let mut data = Map::new();
        data.insert("max_cost_wei".into(), json!("100"));
        Entry {
            instance: "a".into(),
            root: root.into(),
            state,
            at,
            data,
        }
    }

    #[test]
    fn file_journal_survives_partial_last_line() {
        let dir = std::env::temp_dir().join(format!("atx-journal-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let mut j = FileJournal::open(&dir).unwrap();
        j.record(entry("r1", State::Prepared, 10)).unwrap();
        j.record(entry("r1", State::Final, 11)).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&dir)
            .unwrap()
            .write_all(b"{\"instance\":\"a\",\"ro")
            .unwrap();
        let mut j = FileJournal::open(&dir).unwrap();
        assert_eq!(j.entries().len(), 2);
        assert_eq!(j.latest("a", "r1").unwrap().state, State::Final);
        j.record(entry("r2", State::Prepared, 12)).unwrap();
        let j = FileJournal::open(&dir).unwrap();
        assert_eq!(
            j.entries().len(),
            3,
            "the entry after a partial line is kept"
        );
        assert_eq!(spend(&j, "a", 0), (2, 200));
        let s = summary(&j, 20);
        assert_eq!(s["a"]["backlog"], 1);
        std::fs::write(&dir, "garbage\n{}\n").unwrap();
        assert!(FileJournal::open(&dir).is_err());
        let _ = std::fs::remove_file(&dir);
    }
}
