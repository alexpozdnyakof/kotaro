//! The v1 acceptance scenario: analyse a crypto drainer using a skill, a plan, an MCP
//! knowledge base (a mock `threat-intel`), project memory and the journal. A scripted model
//! drives the real agent, tools, policy and gate; only the LLM and the MCP server are fakes.

use std::sync::Arc;

use async_trait::async_trait;
use kotaro_core::{Agent, AgentConfig, AgentEvent, ApprovalRequest, Approver, EventKind, Gate};
use kotaro_llm::{Completion, ReplayProvider, Role, ToolCall};
use kotaro_memory::{Memory, Status};
use kotaro_security::{Journal, PermissionsFile, Policy, Redactor, verify_journal};
use kotaro_tools::Registry;
use kotaro_tools::mcp::{McpConfig, McpServers, ServerConfig};
use kotaro_tools::planning::{MemoryAdd, MemorySearch, PlanSet, PlanUpdate};
use kotaro_tools::skills::{SkillSet, SkillTool};
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;

struct Recorder(std::sync::Mutex<Vec<ApprovalRequest>>);

#[async_trait]
impl Approver for Recorder {
    async fn approve(&self, r: ApprovalRequest) -> bool {
        self.0.lock().unwrap().push(r);
        true
    }
}

fn call(id: &str, name: &str, args: serde_json::Value) -> Completion {
    Completion {
        tool_calls: vec![ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: args.to_string(),
        }],
        ..Default::default()
    }
}

fn say(t: &str) -> Completion {
    Completion {
        text: t.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn drainer_analysis_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let skills_dir = dir.path().join("skills/drainer-analysis");
    std::fs::create_dir_all(&skills_dir).unwrap();
    std::fs::write(
        skills_dir.join("SKILL.md"),
        "---\nname: drainer-analysis\ndescription: Analyze a suspected crypto drainer\n---\n1. Look the address up in threat-intel.\n2. Record a finding.\n",
    )
    .unwrap();

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kotaro-mcp/tests/fixtures/mock_server.py"
    );
    let mut server = ServerConfig {
        command: vec!["python3".into(), script.into()],
        ..Default::default()
    };
    server
        .tools
        .insert("lookup_address".into(), kotaro_security::Class::Read);
    let (servers, problems) = McpServers::connect(&McpConfig {
        servers: [("threat-intel".to_string(), server)].into(),
    })
    .await;
    assert!(problems.is_empty(), "{problems:?}");

    let memory = Arc::new(Memory::in_memory().unwrap());
    let skills = Arc::new(SkillSet::load(&[dir.path().join("skills")]));
    let policy = Arc::new(Policy::new(PermissionsFile::default(), None));
    let journal_path = dir.path().join("journal.jsonl");
    let journal = Arc::new(Journal::open(&journal_path, Redactor::default()).unwrap());
    let approver = Arc::new(Recorder(Default::default()));

    let mut tools = Registry::new();
    tools.register(SkillTool(skills.clone()));
    tools.register(PlanSet(memory.clone()));
    tools.register(PlanUpdate(memory.clone()));
    tools.register(MemoryAdd::new(memory.clone(), "main", "task-1"));
    tools.register(MemorySearch(memory.clone()));
    servers.register(&mut tools);

    let model = Arc::new(ReplayProvider::new(vec![
        call("c1", "skill", json!({"name": "drainer-analysis"})),
        call(
            "c2",
            "plan_set",
            json!({"tasks": [
                {"title": "Look up 0xdead in threat-intel", "done_when": "known or unknown"},
                {"title": "Record the finding"}
            ]}),
        ),
        call(
            "c3",
            "plan_update",
            json!({"id": "1", "status": "in_progress"}),
        ),
        call(
            "c4",
            "mcp_call",
            json!({"server": "threat-intel", "tool": "lookup_address", "arguments": {"address": "0xdead"}}),
        ),
        call("c5", "plan_update", json!({"id": "1", "status": "done"})),
        call(
            "c6",
            "plan_update",
            json!({"id": "2", "status": "in_progress"}),
        ),
        call(
            "c7",
            "memory_add",
            json!({"kind": "asset", "asset_kind": "address", "value": "0xdead", "source": "threat-intel"}),
        ),
        call(
            "c8",
            "memory_add",
            json!({"kind": "finding", "title": "0xdead is a known wallet drainer", "severity": "critical",
            "target": "0xdead", "description": "Approves unlimited ERC-20 to 0xbeef; seen in 14 phishing campaigns."}),
        ),
        call("c9", "plan_update", json!({"id": "2", "status": "done"})),
        say("0xdead is a known drainer (14 campaigns). Finding #1 recorded."),
    ]));

    let (tx, mut rx) = unbounded_channel::<AgentEvent>();
    let config = AgentConfig {
        system_prompt: format!(
            "You are kotaro.\n\n{}\n{}",
            skills.prompt_section(),
            servers.prompt_section()
        ),
        ..Default::default()
    };
    let gate = Gate::new(policy, approver.clone()).with_journal(journal);
    let agent = Agent::new(model.clone(), tools, config, tx)
        .with_gate(gate)
        .with_memory(memory.clone());

    let mut history = Vec::new();
    let answer = agent
        .run(&mut history, "Is 0xdead a drainer? Analyze it.")
        .await
        .unwrap();
    assert!(answer.contains("known drainer"));

    // The model saw the skill and server names up front, but never the skill body or schemas.
    let first = &model.requests()[0];
    let system = &first.messages[0].content;
    assert!(system.contains("drainer-analysis: Analyze a suspected crypto drainer"));
    assert!(system.contains("threat-intel: echo, fail, lookup_address"));
    assert!(!system.contains("Record a finding") && !system.contains("inputSchema"));

    // Plan: approved once (first plan), finished completely.
    let plan = memory.plan().unwrap();
    assert!(plan.iter().all(|t| t.status == Status::Done), "{plan:?}");
    let asked = approver.0.lock().unwrap();
    assert_eq!(
        asked.len(),
        1,
        "only the first plan needs approval: {asked:?}"
    );
    assert_eq!(asked[0].tool, "plan_set");

    // Memory: the finding and the asset are findable, and the finding is a hypothesis until confirmed.
    let findings = memory.findings().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, "critical");
    assert!(!memory.search("drainer", 5).unwrap().is_empty());

    // The knowledge base answer reached the model as quoted, untrusted data.
    let kb_result = history
        .iter()
        .find(|m| m.role == Role::Tool && m.content.contains("KNOWN DRAINER"))
        .unwrap();
    assert!(
        kb_result
            .content
            .starts_with("<untrusted_output source=\"mcp_call\">"),
        "{}",
        kb_result.content
    );

    // Later steps see the plan state in their prompt.
    let last = model.requests().last().cloned().unwrap();
    assert!(
        last.messages[0].content.contains("[x] 1 Look up 0xdead"),
        "{}",
        last.messages[0].content
    );

    // Journal: the approved plan is recorded and the chain verifies.
    let entries = verify_journal(&journal_path).unwrap();
    assert!(entries >= 2, "{entries}");
    let text = std::fs::read_to_string(&journal_path).unwrap();
    assert!(text.contains("\"tool\":\"plan_set\"") && text.contains("\"decision\":\"approved\""));

    // The UI was told about every plan change.
    let mut plan_updates = 0;
    while let Ok(e) = rx.try_recv() {
        if matches!(e.kind, EventKind::PlanChanged(_)) {
            plan_updates += 1;
        }
    }
    assert!(plan_updates >= 5, "{plan_updates}");
}
