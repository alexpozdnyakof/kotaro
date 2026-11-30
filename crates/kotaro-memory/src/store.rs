use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::plan::{NewTask, PlanTask, Status};

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Invalid(String),
}

pub struct Memory {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFinding {
    pub title: String,
    pub severity: String,
    pub target: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: i64,
    pub title: String,
    pub severity: String,
    pub target: String,
    pub description: String,
    /// `hypothesis`, `confirmed` or `false_positive`.
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub kind: String,
    pub id: i64,
    pub snippet: String,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS plan_tasks (
    pos INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE, title TEXT NOT NULL, status TEXT NOT NULL,
    skill TEXT, done_when TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, source TEXT,
    agent_id TEXT, task_id TEXT, ts INTEGER DEFAULT (unixepoch()), UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY, text TEXT NOT NULL, source TEXT,
    agent_id TEXT, task_id TEXT, ts INTEGER DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL, target TEXT NOT NULL,
    description TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'hypothesis',
    agent_id TEXT, task_id TEXT, ts INTEGER DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY, finding_id INTEGER REFERENCES findings(id), reference TEXT NOT NULL,
    ts INTEGER DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY, text TEXT NOT NULL,
    agent_id TEXT, task_id TEXT, ts INTEGER DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY, src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL,
    UNIQUE(src, rel, dst)
);
CREATE VIRTUAL TABLE IF NOT EXISTS search_idx USING fts5(kind UNINDEXED, ref_id UNINDEXED, text);
";

impl Memory {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MemoryError> {
        if let Some(dir) = path.as_ref().parent() {
            std::fs::create_dir_all(dir).map_err(|e| MemoryError::Invalid(e.to_string()))?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    pub fn in_memory() -> Result<Self, MemoryError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, MemoryError> {
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- plan ----

    pub fn plan(&self) -> Result<Vec<PlanTask>, MemoryError> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT id, title, status, skill, done_when, note FROM plan_tasks ORDER BY pos",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PlanTask {
                id: r.get(0)?,
                title: r.get(1)?,
                status: Status::parse(&r.get::<_, String>(2)?).unwrap_or(Status::Pending),
                skill: r.get(3)?,
                done_when: r.get(4)?,
                note: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Replaces the whole plan. Ids are assigned here: `1`, `1.1`, `1.2`, `2`, ...
    pub fn plan_set(&self, tasks: &[NewTask]) -> Result<Vec<PlanTask>, MemoryError> {
        if tasks.is_empty() {
            return Err(MemoryError::Invalid(
                "a plan needs at least one task".into(),
            ));
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM plan_tasks", [])?;
        for (i, t) in tasks.iter().enumerate() {
            let id = (i + 1).to_string();
            insert_task(&tx, &id, t)?;
            for (j, sub) in t.subtasks.iter().enumerate() {
                if !sub.subtasks.is_empty() {
                    return Err(MemoryError::Invalid("plans nest at most two levels".into()));
                }
                insert_task(&tx, &format!("{id}.{}", j + 1), sub)?;
            }
        }
        tx.commit()?;
        drop(db);
        self.plan()
    }

    /// Appends a task (top-level, or a subtask when `parent` is given).
    pub fn plan_add(&self, task: &NewTask, parent: Option<&str>) -> Result<String, MemoryError> {
        let plan = self.plan()?;
        let id = match parent {
            None => (plan.iter().filter(|t| !t.id.contains('.')).count() + 1).to_string(),
            Some(p) => {
                if p.contains('.') || !plan.iter().any(|t| t.id == p) {
                    return Err(MemoryError::Invalid(format!("no top-level task `{p}`")));
                }
                let n = plan
                    .iter()
                    .filter(|t| t.id.starts_with(&format!("{p}.")))
                    .count()
                    + 1;
                format!("{p}.{n}")
            }
        };
        // A subtask has to sit right after its siblings, so rebuild the order when needed.
        let mut db = self.db();
        let tx = db.transaction()?;
        match parent {
            None => insert_task(&tx, &id, task)?,
            Some(p) => {
                let mut all: Vec<PlanTask> = plan;
                let last_pos = all
                    .iter()
                    .rposition(|t| t.id == p || t.id.starts_with(&format!("{p}.")))
                    .unwrap_or(all.len() - 1);
                all.insert(
                    last_pos + 1,
                    PlanTask {
                        id: id.clone(),
                        title: task.title.clone(),
                        status: Status::Pending,
                        skill: task.skill.clone(),
                        done_when: task.done_when.clone(),
                        note: None,
                    },
                );
                tx.execute("DELETE FROM plan_tasks", [])?;
                for t in &all {
                    tx.execute(
                        "INSERT INTO plan_tasks (id, title, status, skill, done_when, note) VALUES (?1,?2,?3,?4,?5,?6)",
                        params![t.id, t.title, t.status.as_str(), t.skill, t.done_when, t.note],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(id)
    }

    /// Changes a task's status. Only one task may be `in_progress` at a time.
    pub fn plan_update(
        &self,
        id: &str,
        status: Status,
        note: Option<&str>,
    ) -> Result<(), MemoryError> {
        let plan = self.plan()?;
        let Some(task) = plan.iter().find(|t| t.id == id) else {
            return Err(MemoryError::Invalid(format!("no task `{id}`")));
        };
        if status == Status::InProgress
            && let Some(other) = plan
                .iter()
                .find(|t| t.status == Status::InProgress && t.id != id)
        {
            return Err(MemoryError::Invalid(format!(
                "task {} is still in progress; finish, block or skip it first",
                other.id
            )));
        }
        if matches!(status, Status::Blocked | Status::Skipped) && note.is_none_or(str::is_empty) {
            return Err(MemoryError::Invalid(format!(
                "say why task {id} is {}",
                status.as_str()
            )));
        }
        let note = note
            .filter(|n| !n.is_empty())
            .map(String::from)
            .or(task.note.clone());
        self.db().execute(
            "UPDATE plan_tasks SET status = ?1, note = ?2 WHERE id = ?3",
            params![status.as_str(), note, id],
        )?;
        Ok(())
    }

    // ---- knowledge ----

    fn index(&self, kind: &str, id: i64, text: &str) -> Result<(), MemoryError> {
        self.db().execute(
            "INSERT INTO search_idx (kind, ref_id, text) VALUES (?1, ?2, ?3)",
            params![kind, id, text],
        )?;
        Ok(())
    }

    pub fn add_note(&self, text: &str, agent: &str, task: &str) -> Result<i64, MemoryError> {
        let id = {
            let db = self.db();
            db.execute(
                "INSERT INTO notes (text, agent_id, task_id) VALUES (?1,?2,?3)",
                params![text, agent, task],
            )?;
            db.last_insert_rowid()
        };
        self.index("note", id, text)?;
        Ok(id)
    }

    pub fn add_fact(
        &self,
        text: &str,
        source: &str,
        agent: &str,
        task: &str,
    ) -> Result<i64, MemoryError> {
        let id = {
            let db = self.db();
            db.execute(
                "INSERT INTO facts (text, source, agent_id, task_id) VALUES (?1,?2,?3,?4)",
                params![text, source, agent, task],
            )?;
            db.last_insert_rowid()
        };
        self.index("fact", id, text)?;
        Ok(id)
    }

    /// Records an asset once; a repeat of the same (kind, value) is a no-op.
    pub fn add_asset(&self, kind: &str, value: &str, source: &str) -> Result<bool, MemoryError> {
        let inserted = self.db().execute(
            "INSERT OR IGNORE INTO assets (kind, value, source) VALUES (?1,?2,?3)",
            params![kind, value, source],
        )?;
        if inserted > 0 {
            let id = self.db().last_insert_rowid();
            self.index("asset", id, &format!("{kind} {value}"))?;
        }
        Ok(inserted > 0)
    }

    pub fn add_finding(&self, f: &NewFinding, agent: &str, task: &str) -> Result<i64, MemoryError> {
        let id = {
            let db = self.db();
            db.execute(
                "INSERT INTO findings (title, severity, target, description, agent_id, task_id) VALUES (?1,?2,?3,?4,?5,?6)",
                params![f.title, f.severity, f.target, f.description, agent, task],
            )?;
            db.last_insert_rowid()
        };
        self.index(
            "finding",
            id,
            &format!("{} {} {}", f.title, f.target, f.description),
        )?;
        Ok(id)
    }

    pub fn set_finding_status(&self, id: i64, status: &str) -> Result<(), MemoryError> {
        if !["hypothesis", "confirmed", "false_positive"].contains(&status) {
            return Err(MemoryError::Invalid(
                "status must be hypothesis, confirmed or false_positive".into(),
            ));
        }
        let n = self.db().execute(
            "UPDATE findings SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        if n == 0 {
            return Err(MemoryError::Invalid(format!("no finding #{id}")));
        }
        Ok(())
    }

    pub fn add_evidence(&self, finding_id: i64, reference: &str) -> Result<(), MemoryError> {
        let exists: Option<i64> = self
            .db()
            .query_row("SELECT id FROM findings WHERE id = ?1", [finding_id], |r| {
                r.get(0)
            })
            .optional()?;
        if exists.is_none() {
            return Err(MemoryError::Invalid(format!("no finding #{finding_id}")));
        }
        self.db().execute(
            "INSERT INTO evidence (finding_id, reference) VALUES (?1, ?2)",
            params![finding_id, reference],
        )?;
        Ok(())
    }

    pub fn link(&self, src: &str, rel: &str, dst: &str) -> Result<(), MemoryError> {
        self.db().execute(
            "INSERT OR IGNORE INTO links (src, rel, dst) VALUES (?1,?2,?3)",
            params![src, rel, dst],
        )?;
        Ok(())
    }

    pub fn findings(&self) -> Result<Vec<Finding>, MemoryError> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT id, title, severity, target, description, status FROM findings ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Finding {
                id: r.get(0)?,
                title: r.get(1)?,
                severity: r.get(2)?,
                target: r.get(3)?,
                description: r.get(4)?,
                status: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn evidence_for(&self, finding_id: i64) -> Result<Vec<String>, MemoryError> {
        let db = self.db();
        let mut stmt =
            db.prepare("SELECT reference FROM evidence WHERE finding_id = ?1 ORDER BY id")?;
        let rows = stmt.query_map([finding_id], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Full-text search over notes, facts, findings and assets.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Hit>, MemoryError> {
        let fts = fts_query(query);
        if fts.is_empty() {
            return Ok(Vec::new());
        }
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT kind, ref_id, snippet(search_idx, 2, '[', ']', '…', 12) FROM search_idx
             WHERE search_idx MATCH ?1 ORDER BY rank LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![fts, limit as i64], |r| {
            Ok(Hit {
                kind: r.get(0)?,
                id: r.get(1)?,
                snippet: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// A compact summary that goes into every prompt: the plan's current position plus counts
    /// and the latest findings. Capped at roughly `max_chars`.
    pub fn header(&self, max_chars: usize) -> Result<String, MemoryError> {
        let plan = self.plan()?;
        let mut out = String::new();
        if !plan.is_empty() {
            out.push_str("## Plan\n");
            out.push_str(&crate::plan::render(&plan));
            out.push('\n');
            let next = plan
                .iter()
                .find(|t| t.status == Status::InProgress)
                .or_else(|| plan.iter().find(|t| t.status == Status::Pending));
            if let Some(t) = next {
                out.push_str(&format!("Current task: {} {}\n", t.id, t.title));
            }
        }
        let (assets, facts, notes): (i64, i64, i64) = {
            let db = self.db();
            let count = |t: &str| {
                db.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| {
                    r.get::<_, i64>(0)
                })
            };
            (count("assets")?, count("facts")?, count("notes")?)
        };
        let findings = self.findings()?;
        if assets + facts + notes > 0 || !findings.is_empty() {
            out.push_str(&format!(
                "## Memory\n{assets} assets, {facts} facts, {notes} notes, {} findings. Use memory_search to look things up.\n",
                findings.len()
            ));
            for f in findings.iter().rev().take(5) {
                out.push_str(&format!(
                    "- #{} [{}] {} ({}, {})\n",
                    f.id, f.severity, f.title, f.target, f.status
                ));
            }
        }
        if out.chars().count() > max_chars {
            out = out.chars().take(max_chars).collect::<String>() + "\n…";
        }
        Ok(out)
    }
}

fn insert_task(tx: &rusqlite::Transaction, id: &str, t: &NewTask) -> Result<(), MemoryError> {
    if t.title.trim().is_empty() {
        return Err(MemoryError::Invalid("a task needs a title".into()));
    }
    tx.execute(
        "INSERT INTO plan_tasks (id, title, status, skill, done_when) VALUES (?1,?2,'pending',?3,?4)",
        params![id, t.title.trim(), t.skill, t.done_when],
    )?;
    Ok(())
}

/// Turns free text into a safe FTS5 query: every word quoted, joined with AND.
fn fts_query(q: &str) -> String {
    q.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
        .filter(|w| !w.is_empty())
        .map(|w| format!("\"{w}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(title: &str) -> NewTask {
        NewTask {
            title: title.into(),
            ..Default::default()
        }
    }

    fn mem() -> Memory {
        Memory::in_memory().unwrap()
    }

    #[test]
    fn plan_set_assigns_ids_and_nests_one_level() {
        let m = mem();
        let mut a = task("Recon");
        a.subtasks = vec![task("DNS"), task("Ports")];
        let plan = m.plan_set(&[a, task("Report")]).unwrap();
        let ids: Vec<&str> = plan.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["1", "1.1", "1.2", "2"]);
        assert!(plan.iter().all(|t| t.status == Status::Pending));

        let mut deep = task("x");
        let mut mid = task("y");
        mid.subtasks = vec![task("z")];
        deep.subtasks = vec![mid];
        assert!(m.plan_set(&[deep]).is_err());
        assert!(m.plan_set(&[]).is_err());
        assert_eq!(
            m.plan().unwrap().len(),
            4,
            "a rejected plan must not replace the old one"
        );
    }

    #[test]
    fn only_one_task_may_be_in_progress() {
        let m = mem();
        m.plan_set(&[task("a"), task("b")]).unwrap();
        m.plan_update("1", Status::InProgress, None).unwrap();
        let err = m
            .plan_update("2", Status::InProgress, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("task 1 is still in progress"), "{err}");
        m.plan_update("1", Status::Done, None).unwrap();
        m.plan_update("2", Status::InProgress, None).unwrap();
        // Re-asserting the same task is fine.
        m.plan_update("2", Status::InProgress, None).unwrap();
    }

    #[test]
    fn blocking_or_skipping_needs_a_reason() {
        let m = mem();
        m.plan_set(&[task("a")]).unwrap();
        assert!(m.plan_update("1", Status::Blocked, None).is_err());
        m.plan_update("1", Status::Skipped, Some("out of scope"))
            .unwrap();
        assert_eq!(m.plan().unwrap()[0].note.as_deref(), Some("out of scope"));
        assert!(m.plan_update("9", Status::Done, None).is_err());
    }

    #[test]
    fn plan_add_keeps_subtasks_next_to_their_parent() {
        let m = mem();
        m.plan_set(&[task("a"), task("b")]).unwrap();
        m.plan_add(&task("a1"), Some("1")).unwrap();
        let id = m.plan_add(&task("c"), None).unwrap();
        assert_eq!(id, "3");
        let ids: Vec<String> = m.plan().unwrap().into_iter().map(|t| t.id).collect();
        assert_eq!(ids, vec!["1", "1.1", "2", "3"]);
        assert!(m.plan_add(&task("x"), Some("1.1")).is_err());
        assert!(m.plan_add(&task("x"), Some("7")).is_err());
    }

    #[test]
    fn search_finds_notes_facts_findings_and_assets() {
        let m = mem();
        m.add_note("Router exposes admin panel on port 8443", "main", "t1")
            .unwrap();
        m.add_fact("Token 0xabc is a honeypot", "threat-intel", "main", "t1")
            .unwrap();
        m.add_asset("domain", "app.example.com", "dns").unwrap();
        m.add_finding(
            &NewFinding {
                title: "Reentrancy in withdraw".into(),
                severity: "high".into(),
                target: "Vault.sol".into(),
                description: "external call before state update".into(),
            },
            "main",
            "t1",
        )
        .unwrap();
        let kinds = |q: &str| {
            m.search(q, 10)
                .unwrap()
                .into_iter()
                .map(|h| h.kind)
                .collect::<Vec<_>>()
        };
        assert_eq!(kinds("admin panel"), vec!["note"]);
        assert_eq!(kinds("honeypot"), vec!["fact"]);
        assert_eq!(kinds("app.example.com"), vec!["asset"]);
        assert_eq!(kinds("reentrancy"), vec!["finding"]);
        assert!(kinds("nonexistent").is_empty());
    }

    #[test]
    fn search_survives_hostile_query_syntax() {
        let m = mem();
        m.add_note("hello world", "a", "t").unwrap();
        for q in ["\"", "AND OR NOT", "a*", "(", "NEAR(", "-x", "", "   "] {
            assert!(m.search(q, 5).is_ok(), "{q:?}");
        }
    }

    #[test]
    fn assets_deduplicate() {
        let m = mem();
        assert!(m.add_asset("ip", "1.2.3.4", "scan").unwrap());
        assert!(!m.add_asset("ip", "1.2.3.4", "other").unwrap());
        assert_eq!(m.search("1.2.3.4", 5).unwrap().len(), 1);
    }

    #[test]
    fn findings_carry_status_and_evidence() {
        let m = mem();
        let id = m
            .add_finding(
                &NewFinding {
                    title: "t".into(),
                    severity: "low".into(),
                    target: "x".into(),
                    description: "d".into(),
                },
                "main",
                "t1",
            )
            .unwrap();
        assert_eq!(m.findings().unwrap()[0].status, "hypothesis");
        m.set_finding_status(id, "confirmed").unwrap();
        m.add_evidence(id, "artifact://req-1").unwrap();
        assert_eq!(m.findings().unwrap()[0].status, "confirmed");
        assert_eq!(m.evidence_for(id).unwrap(), vec!["artifact://req-1"]);
        assert!(m.set_finding_status(id, "weird").is_err());
        assert!(m.set_finding_status(99, "confirmed").is_err());
        assert!(m.add_evidence(99, "x").is_err());
    }

    #[test]
    fn header_shows_plan_position_and_latest_findings_within_budget() {
        let m = mem();
        assert_eq!(m.header(1000).unwrap(), "");
        m.plan_set(&[task("Recon"), task("Report")]).unwrap();
        m.plan_update("1", Status::InProgress, None).unwrap();
        m.add_note("n", "a", "t").unwrap();
        let h = m.header(1000).unwrap();
        assert!(
            h.contains("[~] 1 Recon") && h.contains("Current task: 1 Recon"),
            "{h}"
        );
        assert!(h.contains("1 notes"), "{h}");
        assert!(m.header(30).unwrap().chars().count() <= 32);
    }

    #[test]
    fn data_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/memory.db");
        {
            let m = Memory::open(&path).unwrap();
            m.plan_set(&[task("a")]).unwrap();
            m.add_note("persisted", "a", "t").unwrap();
        }
        let m = Memory::open(&path).unwrap();
        assert_eq!(m.plan().unwrap().len(), 1);
        assert_eq!(m.search("persisted", 5).unwrap().len(), 1);
    }
}
