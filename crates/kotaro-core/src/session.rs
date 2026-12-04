//! Session log: an append-only JSONL file per session. It holds what the user typed, the
//! durable agent events (for scrolling back through earlier steps) and snapshots of the
//! conversation history (for `--resume`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use kotaro_llm::Message;
use serde::{Deserialize, Serialize};

use crate::{AgentEvent, EventKind};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Record {
    Meta {
        model: String,
        started_ms: u64,
    },
    /// The model profile the session continues under, written when it changes on resume.
    Provider {
        label: String,
    },
    User {
        text: String,
    },
    Event(AgentEvent),
    /// The whole history after a finished turn. The last one in the file wins.
    History {
        messages: Vec<Message>,
    },
}

/// Streaming deltas are redundant with the final message and would bloat the log.
pub fn is_durable(kind: &EventKind) -> bool {
    !matches!(
        kind,
        EventKind::AssistantDelta(_) | EventKind::ThinkingDelta(_) | EventKind::ContextStats { .. }
    )
}

pub struct SessionLog {
    path: PathBuf,
    file: Mutex<File>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl SessionLog {
    /// Starts a new session file in `dir`. The id is its start time in milliseconds.
    pub fn create(dir: &Path, model: &str) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        let started = now_ms();
        let mut path = dir.join(format!("{started}.jsonl"));
        let mut n = 1;
        while path.exists() {
            path = dir.join(format!("{started}-{n}.jsonl"));
            n += 1;
        }
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)?;
        let log = Self {
            path,
            file: Mutex::new(file),
        };
        log.append(&Record::Meta {
            model: model.to_string(),
            started_ms: started,
        });
        Ok(log)
    }

    /// Continues an existing session file.
    pub fn reopen(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file: Mutex::new(file),
        })
    }

    pub fn id(&self) -> String {
        self.path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Best effort: a full disk must not take the agent down.
    pub fn append(&self, record: &Record) {
        let Ok(mut line) = serde_json::to_string(record) else {
            return;
        };
        line.push('\n');
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(line.as_bytes()).and_then(|_| f.flush());
    }

    pub fn provider(&self, label: &str) {
        self.append(&Record::Provider {
            label: label.to_string(),
        });
    }

    pub fn user(&self, text: &str) {
        self.append(&Record::User {
            text: text.to_string(),
        });
    }

    pub fn event(&self, event: &AgentEvent) {
        if is_durable(&event.kind) {
            self.append(&Record::Event(event.clone()));
        }
    }

    pub fn snapshot(&self, history: &[Message]) {
        self.append(&Record::History {
            messages: history.to_vec(),
        });
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    pub id: String,
    pub path: PathBuf,
    pub started_ms: u64,
    pub model: String,
    /// The first thing the user asked, for the listing.
    pub title: String,
    pub turns: usize,
}

/// The model profile a session last ran under: the latest switch, else the one it started with.
pub fn last_provider(records: &[Record]) -> Option<&str> {
    records.iter().rev().find_map(|r| match r {
        Record::Provider { label } => Some(label.as_str()),
        Record::Meta { model, .. } => Some(model.as_str()),
        _ => None,
    })
}

/// Reads a session file. Unreadable lines (for example a half-written last line after a crash)
/// are skipped.
pub fn load(path: &Path) -> std::io::Result<Vec<Record>> {
    let mut out = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        if let Ok(rec) = serde_json::from_str::<Record>(&line?) {
            out.push(rec);
        }
    }
    Ok(out)
}

/// The conversation as of the last finished turn.
pub fn last_history(records: &[Record]) -> Vec<Message> {
    records
        .iter()
        .rev()
        .find_map(|r| match r {
            Record::History { messages } => Some(messages.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

/// Sessions in `dir`, newest first.
pub fn list(dir: &Path) -> Vec<SessionInfo> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut infos: Vec<SessionInfo> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .filter_map(|path| {
            let records = load(&path).ok()?;
            let (model, started_ms) = records.iter().find_map(|r| match r {
                Record::Meta { model, started_ms } => Some((model.clone(), *started_ms)),
                _ => None,
            })?;
            let users: Vec<&str> = records
                .iter()
                .filter_map(|r| match r {
                    Record::User { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            Some(SessionInfo {
                id: path.file_stem()?.to_string_lossy().into_owned(),
                // One line: a multi-line first message must not break the listing.
                title: users
                    .first()
                    .map(|t| t.lines().next().unwrap_or("").chars().take(60).collect())
                    .unwrap_or_default(),
                turns: users.len(),
                path,
                started_ms,
                model,
            })
        })
        .collect();
    infos.sort_by(|a, b| b.started_ms.cmp(&a.started_ms).then(b.id.cmp(&a.id)));
    infos
}

/// Resolves `latest`, a full id or a unique id prefix to a session file.
pub fn resolve(dir: &Path, which: &str) -> Result<PathBuf, String> {
    let all = list(dir);
    if which == "latest" {
        return all
            .first()
            .map(|s| s.path.clone())
            .ok_or_else(|| "there are no sessions to resume".to_string());
    }
    let matches: Vec<&SessionInfo> = all.iter().filter(|s| s.id.starts_with(which)).collect();
    match matches.as_slice() {
        [one] => Ok(one.path.clone()),
        [] => Err(format!("no session matches `{which}`")),
        _ => Err(format!(
            "`{which}` matches {} sessions; give more of the id",
            matches.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: EventKind) -> AgentEvent {
        AgentEvent {
            agent_id: "main".into(),
            task_id: "t".into(),
            kind,
        }
    }

    #[test]
    fn records_round_trip_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::create(dir.path(), "m1").unwrap();
        log.user("hello");
        log.event(&event(EventKind::AssistantMessage("hi".into())));
        log.event(&event(EventKind::ToolCall {
            call_id: "c".into(),
            name: "run".into(),
            arguments: "{}".into(),
        }));
        log.snapshot(&[Message::user("hello"), Message::assistant("hi", vec![])]);

        let records = load(log.path()).unwrap();
        assert!(matches!(&records[0], Record::Meta { model, .. } if model == "m1"));
        assert_eq!(
            records[1],
            Record::User {
                text: "hello".into()
            }
        );
        assert!(
            matches!(&records[3], Record::Event(e) if matches!(e.kind, EventKind::ToolCall { .. }))
        );
        assert_eq!(last_history(&records).len(), 2);
    }

    #[test]
    fn deltas_are_not_logged_but_decisions_are() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::create(dir.path(), "m").unwrap();
        log.event(&event(EventKind::AssistantDelta("x".into())));
        log.event(&event(EventKind::ThinkingDelta("x".into())));
        log.event(&event(EventKind::ContextStats { used_tokens: 5 }));
        log.event(&event(EventKind::InjectionFlagged {
            tool: "run".into(),
            reasons: vec!["r".into()],
        }));
        log.event(&event(EventKind::PlanChanged(vec![])));
        assert_eq!(
            load(log.path()).unwrap().len(),
            3,
            "meta + two durable events"
        );
    }

    #[test]
    fn the_last_snapshot_wins_and_damaged_lines_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::create(dir.path(), "m").unwrap();
        log.snapshot(&[Message::user("a")]);
        log.snapshot(&[Message::user("a"), Message::user("b")]);
        // A crash can leave half a line at the end.
        let mut f = OpenOptions::new().append(true).open(log.path()).unwrap();
        f.write_all(b"{\"t\":\"history\",\"mess").unwrap();
        let records = load(log.path()).unwrap();
        assert_eq!(last_history(&records).len(), 2);
    }

    #[test]
    fn reopening_appends_to_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let first = SessionLog::create(dir.path(), "m").unwrap();
        first.user("one");
        let again = SessionLog::reopen(first.path()).unwrap();
        again.user("two");
        let users = load(first.path())
            .unwrap()
            .into_iter()
            .filter(|r| matches!(r, Record::User { .. }))
            .count();
        assert_eq!(users, 2);
        assert_eq!(first.id(), again.id());
    }

    #[test]
    fn listing_is_newest_first_with_titles() {
        let dir = tempfile::tempdir().unwrap();
        let a = SessionLog::create(dir.path(), "m").unwrap();
        a.user("analyze the first thing");
        std::thread::sleep(std::time::Duration::from_millis(3));
        let b = SessionLog::create(dir.path(), "m").unwrap();
        b.user("second");
        b.user("third");
        let all = list(dir.path());
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, b.id());
        assert_eq!((all[0].turns, all[0].title.as_str()), (2, "second"));
        assert_eq!(all[1].title, "analyze the first thing");
        assert!(list(&dir.path().join("missing")).is_empty());
    }

    #[test]
    fn resolve_accepts_latest_ids_and_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let a = SessionLog::create(dir.path(), "m").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let b = SessionLog::create(dir.path(), "m").unwrap();
        assert_eq!(resolve(dir.path(), "latest").unwrap(), b.path());
        assert_eq!(resolve(dir.path(), &a.id()).unwrap(), a.path());
        assert!(
            resolve(dir.path(), "nope")
                .unwrap_err()
                .contains("no session")
        );
        // The common prefix of both ids is ambiguous.
        let common: String = a.id().chars().take(5).collect();
        assert!(
            resolve(dir.path(), &common)
                .unwrap_err()
                .contains("matches 2")
        );
        assert!(resolve(&dir.path().join("empty"), "latest").is_err());
    }

    #[test]
    fn last_provider_is_the_latest_switch_or_the_starting_model() {
        let meta = Record::Meta {
            model: "local/q".into(),
            started_ms: 1,
        };
        assert_eq!(last_provider(&[]), None);
        assert_eq!(last_provider(std::slice::from_ref(&meta)), Some("local/q"));
        let switched = [
            meta,
            Record::Provider {
                label: "☁ xai/grok".into(),
            },
            Record::User { text: "x".into() },
        ];
        assert_eq!(last_provider(&switched), Some("☁ xai/grok"));
    }

    #[test]
    fn the_title_of_a_multi_line_first_message_is_its_first_line() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::create(dir.path(), "m").unwrap();
        log.user("first line\nsecond line");
        assert_eq!(list(dir.path())[0].title, "first line");
    }
}
