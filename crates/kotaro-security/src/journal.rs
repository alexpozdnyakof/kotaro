//! Append-only, hash-chained journal of everything the agent did to the outside world.
//! Each line carries the hash of the previous one, so editing or dropping a line is detectable.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::redact::Redactor;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    /// Unix time in milliseconds.
    pub ts_ms: u64,
    pub agent_id: String,
    pub task_id: String,
    /// `exec`, `denied`, `approval`, ...
    pub kind: String,
    pub tool: String,
    /// The command or a description of the action, with secrets redacted.
    pub summary: String,
    pub class: String,
    /// `allowed`, `approved`, `rejected`, `denied`.
    pub decision: String,
    pub result: Option<String>,
    pub prev: String,
    pub hash: String,
}

/// The fields a caller provides; sequence, time and hashes are filled in by the journal.
#[derive(Debug, Clone, Default)]
pub struct Record {
    pub agent_id: String,
    pub task_id: String,
    pub kind: String,
    pub tool: String,
    pub summary: String,
    pub class: String,
    pub decision: String,
    pub result: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("journal I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal line {line} is not valid: {source}")]
    Corrupt {
        line: usize,
        source: serde_json::Error,
    },
    #[error("journal chain broken at line {line}: {reason}")]
    Broken { line: usize, reason: String },
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct State {
    file: File,
    seq: u64,
    prev: String,
}

pub struct Journal {
    path: PathBuf,
    state: Mutex<State>,
    redactor: Redactor,
}

impl Journal {
    /// Opens (creating if needed) a journal and continues its chain.
    pub fn open(path: impl Into<PathBuf>, redactor: Redactor) -> Result<Self, JournalError> {
        let path = path.into();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let (seq, prev) = if path.exists() {
            let n = verify(&path)?;
            let last = last_hash(&path)?;
            (n as u64, last)
        } else {
            (0, GENESIS.to_string())
        };
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            state: Mutex::new(State { file, seq, prev }),
            redactor,
        })
    }

    /// A journal whose writes always fail. For testing fail-closed behaviour in other crates.
    #[doc(hidden)]
    pub fn unwritable() -> Self {
        let file = File::open("/dev/null").expect("/dev/null exists");
        Self {
            path: PathBuf::from("/dev/null"),
            state: Mutex::new(State {
                file,
                seq: 0,
                prev: GENESIS.to_string(),
            }),
            redactor: Redactor::default(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, record: Record) -> Result<Entry, JournalError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut entry = Entry {
            seq: st.seq + 1,
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
            agent_id: record.agent_id,
            task_id: record.task_id,
            kind: record.kind,
            tool: record.tool,
            summary: self.redactor.redact(&record.summary),
            class: record.class,
            decision: record.decision,
            result: record.result.map(|r| self.redactor.redact(&r)),
            prev: st.prev.clone(),
            hash: String::new(),
        };
        entry.hash = hash_entry(&entry);
        let mut line = serde_json::to_string(&entry).expect("entry serializes");
        line.push('\n');
        st.file.write_all(line.as_bytes())?;
        st.file.flush()?;
        st.seq = entry.seq;
        st.prev = entry.hash.clone();
        Ok(entry)
    }
}

fn hash_entry(e: &Entry) -> String {
    let mut unsigned = e.clone();
    unsigned.hash = String::new();
    let json = serde_json::to_string(&unsigned).expect("entry serializes");
    let digest = Sha256::digest(json.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn last_hash(path: &Path) -> Result<String, JournalError> {
    let mut last = GENESIS.to_string();
    for (i, line) in BufReader::new(File::open(path)?).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let e: Entry = serde_json::from_str(&line).map_err(|source| JournalError::Corrupt {
            line: i + 1,
            source,
        })?;
        last = e.hash;
    }
    Ok(last)
}

/// Checks every entry's hash and its link to the previous one. Returns the entry count.
pub fn verify(path: &Path) -> Result<usize, JournalError> {
    let mut prev = GENESIS.to_string();
    let mut count = 0usize;
    for (i, line) in BufReader::new(File::open(path)?).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let e: Entry = serde_json::from_str(&line)
            .map_err(|source| JournalError::Corrupt { line: n, source })?;
        if e.prev != prev {
            return Err(JournalError::Broken {
                line: n,
                reason: "previous hash does not match".into(),
            });
        }
        if e.hash != hash_entry(&e) {
            return Err(JournalError::Broken {
                line: n,
                reason: "entry was modified".into(),
            });
        }
        if e.seq != count as u64 + 1 {
            return Err(JournalError::Broken {
                line: n,
                reason: "sequence gap".into(),
            });
        }
        prev = e.hash;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(summary: &str) -> Record {
        Record {
            agent_id: "main".into(),
            task_id: "t1".into(),
            kind: "exec".into(),
            tool: "run".into(),
            summary: summary.into(),
            class: "recon".into(),
            decision: "allowed".into(),
            result: Some("ok".into()),
        }
    }

    fn journal(dir: &Path) -> Journal {
        Journal::open(dir.join("j/journal.jsonl"), Redactor::default()).unwrap()
    }

    #[test]
    fn appends_a_verifiable_chain() {
        let dir = tempfile::tempdir().unwrap();
        let j = journal(dir.path());
        let a = j.append(rec("dig a.com")).unwrap();
        let b = j.append(rec("dig b.com")).unwrap();
        assert_eq!(a.prev, GENESIS);
        assert_eq!(b.prev, a.hash);
        assert_eq!((a.seq, b.seq), (1, 2));
        assert_eq!(verify(j.path()).unwrap(), 2);
    }

    #[test]
    fn reopening_continues_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        journal(dir.path()).append(rec("one")).unwrap();
        let j = journal(dir.path());
        let e = j.append(rec("two")).unwrap();
        assert_eq!(e.seq, 2);
        assert_eq!(verify(j.path()).unwrap(), 2);
    }

    #[test]
    fn editing_an_entry_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let j = journal(dir.path());
        j.append(rec("curl a.com")).unwrap();
        j.append(rec("curl b.com")).unwrap();
        let text = fs::read_to_string(j.path())
            .unwrap()
            .replace("a.com", "z.com");
        fs::write(j.path(), text).unwrap();
        assert!(matches!(
            verify(j.path()),
            Err(JournalError::Broken { line: 1, .. })
        ));
    }

    #[test]
    fn dropping_an_entry_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let j = journal(dir.path());
        for s in ["a", "b", "c"] {
            j.append(rec(s)).unwrap();
        }
        let kept: Vec<String> = fs::read_to_string(j.path())
            .unwrap()
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, l)| l.to_string())
            .collect();
        fs::write(j.path(), kept.join("\n") + "\n").unwrap();
        assert!(matches!(
            verify(j.path()),
            Err(JournalError::Broken { line: 2, .. })
        ));
    }

    #[test]
    fn opening_a_tampered_journal_fails() {
        let dir = tempfile::tempdir().unwrap();
        let j = journal(dir.path());
        j.append(rec("x")).unwrap();
        let p = j.path().to_path_buf();
        drop(j);
        fs::write(
            &p,
            fs::read_to_string(&p).unwrap().replace("\"x\"", "\"y\""),
        )
        .unwrap();
        assert!(Journal::open(&p, Redactor::default()).is_err());
    }

    #[test]
    fn secrets_never_reach_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open(
            dir.path().join("j.jsonl"),
            Redactor::new(vec!["topsecretvalue".into()]),
        )
        .unwrap();
        j.append(rec("cast send --private-key 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318 topsecretvalue")).unwrap();
        let raw = fs::read_to_string(j.path()).unwrap();
        assert!(
            !raw.contains("4c0883") && !raw.contains("topsecretvalue"),
            "{raw}"
        );
        assert_eq!(verify(j.path()).unwrap(), 1);
    }
}
