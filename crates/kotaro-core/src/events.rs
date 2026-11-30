/// Every event carries the agent and task it belongs to, even though v1 has a single agent,
/// so that memory, journal and frontends never need a schema change for multi-agent runs.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AgentEvent {
    pub agent_id: String,
    pub task_id: String,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum EventKind {
    /// Model reasoning, streamed live; not part of history.
    ThinkingDelta(String),
    AssistantDelta(String),
    AssistantMessage(String),
    ToolCall {
        call_id: String,
        name: String,
        arguments: String,
    },
    ToolResult {
        call_id: String,
        name: String,
        output: String,
        is_error: bool,
    },
    /// The plan changed (or was first seen). Carries the whole plan.
    PlanChanged(Vec<kotaro_memory::PlanTask>),
    /// Tool output matched injection heuristics and was quarantined.
    InjectionFlagged {
        tool: String,
        reasons: Vec<String>,
    },
    /// Older history was replaced by a summary.
    Compacted {
        before_tokens: u64,
        after_tokens: u64,
    },
    ContextStats {
        used_tokens: u64,
    },
    Finished {
        steps: usize,
    },
}
