//! Plan and memory tools. They operate on the project's [`Memory`].

use std::sync::Arc;

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_memory::{Memory, NewFinding, NewTask, Status};
use kotaro_security::{Assessment, Class};
use serde_json::{Value, json};

use crate::{Tool, ToolError};

fn fail(e: impl std::fmt::Display) -> ToolError {
    ToolError::Failed(e.to_string())
}

fn show(memory: &Memory) -> Result<String, ToolError> {
    Ok(kotaro_memory_render(&memory.plan().map_err(fail)?))
}

fn kotaro_memory_render(plan: &[kotaro_memory::PlanTask]) -> String {
    plan.iter()
        .map(|t| format!("{} [{}] {}", t.id, t.status.as_str(), t.title))
        .collect::<Vec<_>>()
        .join("\n")
}

pub struct PlanSet(pub Arc<Memory>);

#[async_trait]
impl Tool for PlanSet {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "plan_set".into(),
            description: "Create the task list for the current goal, replacing any existing one. Do this first for any multi-step job, then work through the tasks in order, \
                updating each with plan_update. Keep tasks concrete and checkable; use `done_when` for the completion criterion. The user approves the first plan.".into(),
            parameters: json!({
                "type": "object",
                "properties": {"tasks": {"type": "array", "items": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "skill": {"type": "string"},
                        "done_when": {"type": "string"},
                        "subtasks": {"type": "array", "items": {"type": "object",
                            "properties": {"title": {"type": "string"}, "skill": {"type": "string"}, "done_when": {"type": "string"}},
                            "required": ["title"]}}
                    },
                    "required": ["title"]
                }}},
                "required": ["tasks"]
            }),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    /// A first plan, or a replan once work has started, needs the user's approval.
    fn assess(&self, args: &Value) -> Assessment {
        let tasks: Vec<NewTask> = serde_json::from_value(args["tasks"].clone()).unwrap_or_default();
        let mut summary = String::from("plan:\n");
        for (i, t) in tasks.iter().enumerate() {
            summary.push_str(&format!("{}. {}\n", i + 1, t.title));
            for (j, s) in t.subtasks.iter().enumerate() {
                summary.push_str(&format!("   {}.{} {}\n", i + 1, j + 1, s.title));
            }
        }
        let existing = self.0.plan().unwrap_or_default();
        let started = existing.iter().any(|t| t.status != Status::Pending);
        let class = if existing.is_empty() || started {
            Class::Active
        } else {
            Class::Read
        };
        let mut a = Assessment::new(class, summary.trim_end());
        a.note = Some(if existing.is_empty() {
            "new plan".into()
        } else {
            "replaces a plan that is already in progress".into()
        });
        a
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let tasks: Vec<NewTask> = serde_json::from_value(args["tasks"].clone())
            .map_err(|e| fail(format!("invalid tasks: {e}")))?;
        self.0.plan_set(&tasks).map_err(fail)?;
        Ok(format!("plan saved:\n{}", show(&self.0)?))
    }
}

pub struct PlanUpdate(pub Arc<Memory>);

#[async_trait]
impl Tool for PlanUpdate {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "plan_update".into(),
            description: "Change a task's status: pending, in_progress, done, blocked or skipped. Only one task can be in_progress. `note` is required for blocked and skipped.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Task id such as 2 or 2.1"},
                    "status": {"type": "string", "enum": ["pending", "in_progress", "done", "blocked", "skipped"]},
                    "note": {"type": "string"}
                },
                "required": ["id", "status"]
            }),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, _: &Value) -> Assessment {
        Assessment::new(Class::Read, "plan_update")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let id = args["id"].as_str().ok_or_else(|| fail("missing `id`"))?;
        let status = args["status"]
            .as_str()
            .and_then(Status::parse)
            .ok_or_else(|| {
                fail("`status` must be pending, in_progress, done, blocked or skipped")
            })?;
        self.0
            .plan_update(id, status, args["note"].as_str())
            .map_err(fail)?;
        show(&self.0)
    }
}

pub struct PlanAdd(pub Arc<Memory>);

#[async_trait]
impl Tool for PlanAdd {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "plan_add".into(),
            description:
                "Append a task to the plan, or a subtask under a top-level task via `parent`."
                    .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string"}, "parent": {"type": "string"},
                    "skill": {"type": "string"}, "done_when": {"type": "string"}
                },
                "required": ["title"]
            }),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, _: &Value) -> Assessment {
        Assessment::new(Class::Read, "plan_add")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let task = NewTask {
            title: args["title"]
                .as_str()
                .ok_or_else(|| fail("missing `title`"))?
                .to_string(),
            skill: args["skill"].as_str().map(String::from),
            done_when: args["done_when"].as_str().map(String::from),
            subtasks: Vec::new(),
        };
        self.0
            .plan_add(&task, args["parent"].as_str())
            .map_err(fail)?;
        show(&self.0)
    }
}

pub struct MemoryAdd {
    memory: Arc<Memory>,
    agent_id: String,
    task_id: String,
    pause_on_findings: bool,
}

impl MemoryAdd {
    pub fn new(
        memory: Arc<Memory>,
        agent_id: impl Into<String>,
        task_id: impl Into<String>,
    ) -> Self {
        Self {
            memory,
            agent_id: agent_id.into(),
            task_id: task_id.into(),
            pause_on_findings: false,
        }
    }

    /// Ask the user before a finding is recorded (the `pause_on_findings` setting).
    pub fn pause_on_findings(mut self, on: bool) -> Self {
        self.pause_on_findings = on;
        self
    }
}

#[async_trait]
impl Tool for MemoryAdd {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "memory_add".into(),
            description: "Save something worth keeping across the session into project memory. kinds: `note` (free text), `fact` (observation, give `source`), \
                `asset` (domain, ip, contract, wallet, tx; give `value`), `finding` (give title, severity, target, description), \
                `evidence` (give finding_id and `text` as the reference), `finding_status` (finding_id and status: hypothesis, confirmed, false_positive), `link` (from, rel, to).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["note", "fact", "asset", "finding", "evidence", "finding_status", "link"]},
                    "text": {"type": "string"}, "source": {"type": "string"},
                    "asset_kind": {"type": "string"}, "value": {"type": "string"},
                    "title": {"type": "string"}, "severity": {"type": "string"}, "target": {"type": "string"}, "description": {"type": "string"},
                    "finding_id": {"type": "integer"}, "status": {"type": "string"},
                    "from": {"type": "string"}, "rel": {"type": "string"}, "to": {"type": "string"}
                },
                "required": ["kind"]
            }),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, args: &Value) -> Assessment {
        if self.pause_on_findings && args["kind"].as_str() == Some("finding") {
            let field = |k: &str| args[k].as_str().unwrap_or("?");
            let mut a = Assessment::new(
                Class::Active,
                format!(
                    "finding [{}] {} ({})\n{}",
                    field("severity"),
                    field("title"),
                    field("target"),
                    field("description")
                ),
            );
            a.note = Some("a finding was found; confirm before it is recorded".into());
            return a;
        }
        Assessment::new(Class::Read, "memory_add")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let s = |k: &str| -> Result<&str, ToolError> {
            args[k]
                .as_str()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| fail(format!("missing `{k}`")))
        };
        let (a, t) = (self.agent_id.as_str(), self.task_id.as_str());
        let m = &self.memory;
        match s("kind")? {
            "note" => Ok(format!(
                "saved note #{}",
                m.add_note(s("text")?, a, t).map_err(fail)?
            )),
            "fact" => Ok(format!(
                "saved fact #{}",
                m.add_fact(s("text")?, args["source"].as_str().unwrap_or(""), a, t)
                    .map_err(fail)?
            )),
            "asset" => {
                let new = m
                    .add_asset(
                        args["asset_kind"].as_str().unwrap_or("unknown"),
                        s("value")?,
                        args["source"].as_str().unwrap_or(""),
                    )
                    .map_err(fail)?;
                Ok(if new {
                    "saved asset".into()
                } else {
                    "asset already known".into()
                })
            }
            "finding" => {
                let f = NewFinding {
                    title: s("title")?.into(),
                    severity: s("severity")?.into(),
                    target: s("target")?.into(),
                    description: s("description")?.into(),
                };
                Ok(format!(
                    "saved finding #{} (hypothesis)",
                    m.add_finding(&f, a, t).map_err(fail)?
                ))
            }
            "finding_status" => {
                let id = args["finding_id"]
                    .as_i64()
                    .ok_or_else(|| fail("missing `finding_id`"))?;
                m.set_finding_status(id, s("status")?).map_err(fail)?;
                Ok(format!("finding #{id} is now {}", s("status")?))
            }
            "evidence" => {
                let id = args["finding_id"]
                    .as_i64()
                    .ok_or_else(|| fail("missing `finding_id`"))?;
                m.add_evidence(id, s("text")?).map_err(fail)?;
                Ok(format!("evidence attached to finding #{id}"))
            }
            "link" => {
                m.link(s("from")?, s("rel")?, s("to")?).map_err(fail)?;
                Ok("linked".into())
            }
            other => Err(fail(format!("unknown kind `{other}`"))),
        }
    }
}

pub struct MemorySearch(pub Arc<Memory>);

#[async_trait]
impl Tool for MemorySearch {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "memory_search".into(),
            description:
                "Full-text search over notes, facts, findings and assets saved in this project."
                    .into(),
            parameters: json!({
                "type": "object",
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
                "required": ["query"]
            }),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, _: &Value) -> Assessment {
        Assessment::new(Class::Read, "memory_search")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let q = args["query"]
            .as_str()
            .ok_or_else(|| fail("missing `query`"))?;
        let limit = args["limit"].as_u64().unwrap_or(10).clamp(1, 50) as usize;
        let hits = self.0.search(q, limit).map_err(fail)?;
        if hits.is_empty() {
            return Ok("no matches".into());
        }
        Ok(hits
            .iter()
            .map(|h| format!("{} #{}: {}", h.kind, h.id, h.snippet))
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use kotaro_security::{Decision, PermissionsFile, Policy};

    use super::*;

    fn mem() -> Arc<Memory> {
        Arc::new(Memory::in_memory().unwrap())
    }

    fn policy() -> Policy {
        Policy::new(PermissionsFile::default(), None)
    }

    #[tokio::test]
    async fn full_plan_lifecycle_through_tools() {
        let m = mem();
        let out = PlanSet(m.clone())
            .call(json!({"tasks": [{"title": "Recon", "subtasks": [{"title": "DNS"}]}, {"title": "Report"}]}))
            .await
            .unwrap();
        assert!(
            out.contains("1 [pending] Recon") && out.contains("1.1 [pending] DNS"),
            "{out}"
        );

        let up = PlanUpdate(m.clone());
        up.call(json!({"id": "1", "status": "in_progress"}))
            .await
            .unwrap();
        let err = up
            .call(json!({"id": "2", "status": "in_progress"}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("still in progress"), "{err}");
        assert!(
            up.call(json!({"id": "1", "status": "bogus"}))
                .await
                .is_err()
        );
        let out = up.call(json!({"id": "1", "status": "done"})).await.unwrap();
        assert!(out.contains("1 [done] Recon"));

        PlanAdd(m.clone())
            .call(json!({"title": "Retest", "parent": "2"}))
            .await
            .unwrap();
        assert_eq!(m.plan().unwrap().len(), 4);
    }

    #[test]
    fn first_plan_and_replans_need_approval_but_edits_do_not() {
        let m = mem();
        let set = PlanSet(m.clone());
        let args = json!({"tasks": [{"title": "Recon"}, {"title": "Report", "subtasks": [{"title": "Draft"}]}]});

        let first = set.assess(&args);
        assert!(
            first.summary.contains("1. Recon") && first.summary.contains("2.1 Draft"),
            "{}",
            first.summary
        );
        assert!(matches!(policy().decide(&first), Decision::Ask { .. }));

        m.plan_set(&[NewTask {
            title: "x".into(),
            ..Default::default()
        }])
        .unwrap();
        assert_eq!(
            policy().decide(&set.assess(&args)),
            Decision::Allow,
            "an untouched plan can be swapped silently"
        );
        m.plan_update("1", Status::InProgress, None).unwrap();
        assert!(matches!(
            policy().decide(&set.assess(&args)),
            Decision::Ask { .. }
        ));

        assert_eq!(
            policy().decide(&PlanUpdate(m.clone()).assess(&json!({}))),
            Decision::Allow
        );
    }

    #[test]
    fn findings_pause_for_confirmation_only_when_enabled() {
        let finding = json!({"kind": "finding", "title": "XSS", "severity": "high", "target": "a.com", "description": "reflected"});
        let note = json!({"kind": "note", "text": "x"});
        let off = MemoryAdd::new(mem(), "a", "t");
        assert_eq!(policy().decide(&off.assess(&finding)), Decision::Allow);

        let on = MemoryAdd::new(mem(), "a", "t").pause_on_findings(true);
        let a = on.assess(&finding);
        assert!(matches!(policy().decide(&a), Decision::Ask { .. }));
        assert!(a.summary.contains("[high] XSS (a.com)") && a.summary.contains("reflected"));
        assert_eq!(
            policy().decide(&on.assess(&note)),
            Decision::Allow,
            "only findings pause"
        );
    }

    #[tokio::test]
    async fn memory_tools_store_and_search() {
        let m = mem();
        let add = MemoryAdd::new(m.clone(), "main", "t1");
        add.call(json!({"kind": "note", "text": "admin panel on 8443"}))
            .await
            .unwrap();
        let out = add
            .call(json!({"kind": "finding", "title": "XSS in search", "severity": "medium", "target": "app.example.com", "description": "reflected"}))
            .await
            .unwrap();
        assert!(out.contains("finding #1"));
        add.call(json!({"kind": "finding_status", "finding_id": 1, "status": "confirmed"}))
            .await
            .unwrap();
        add.call(json!({"kind": "evidence", "finding_id": 1, "text": "GET /?q=<x>"}))
            .await
            .unwrap();
        assert!(
            add.call(json!({"kind": "evidence", "finding_id": 9, "text": "x"}))
                .await
                .is_err()
        );
        assert!(
            add.call(json!({"kind": "note"}))
                .await
                .unwrap_err()
                .to_string()
                .contains("text")
        );
        assert!(add.call(json!({"kind": "nope"})).await.is_err());

        let search = MemorySearch(m.clone());
        let out = search.call(json!({"query": "admin"})).await.unwrap();
        assert!(out.contains("note #1"), "{out}");
        assert_eq!(
            search.call(json!({"query": "zzz"})).await.unwrap(),
            "no matches"
        );
        assert_eq!(m.findings().unwrap()[0].status, "confirmed");
    }
}
