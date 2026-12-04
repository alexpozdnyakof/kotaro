//! The gate between "the model asked for a tool" and "the tool runs": policy, approval, journal.

use std::sync::Arc;

use async_trait::async_trait;
use kotaro_security::{Assessment, Class, Decision, Journal, JournalRecord, Policy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub call_id: String,
    pub tool: String,
    pub summary: String,
    pub class: Class,
    /// Why the policy wants a human to look at this.
    pub reason: String,
}

/// Asks a human (or a stand-in) whether an action may run.
#[async_trait]
pub trait Approver: Send + Sync {
    async fn approve(&self, request: ApprovalRequest) -> bool;
}

/// Refuses everything that needs approval. The default for headless runs.
pub struct DenyAll;

#[async_trait]
impl Approver for DenyAll {
    async fn approve(&self, _: ApprovalRequest) -> bool {
        false
    }
}

/// Approves everything that is not denied by policy (`--yes`).
pub struct AllowAll;

#[async_trait]
impl Approver for AllowAll {
    async fn approve(&self, _: ApprovalRequest) -> bool {
        true
    }
}

/// The id under which commands typed by the user (`!cmd`) pass the gate.
pub const USER: &str = "user";

#[derive(Clone)]
pub struct Gate {
    pub policy: Arc<Policy>,
    pub approver: Arc<dyn Approver>,
    pub journal: Option<Arc<Journal>>,
    /// Questions to the user go one at a time, even when sub-agents run side by side.
    approvals: Arc<tokio::sync::Mutex<()>>,
}

/// What the gate decided about one call.
pub(crate) enum Verdict {
    Run { decision: &'static str },
    Blocked { message: String },
}

impl Gate {
    pub fn new(policy: Arc<Policy>, approver: Arc<dyn Approver>) -> Self {
        Self {
            policy,
            approver,
            journal: None,
            approvals: Arc::default(),
        }
    }

    pub fn with_journal(mut self, journal: Arc<Journal>) -> Self {
        self.journal = Some(journal);
        self
    }

    pub(crate) async fn check(
        &self,
        ctx: &CallContext<'_>,
        assessment: &Assessment,
        tainted: bool,
    ) -> Verdict {
        let mut decision = self.policy.decide(assessment);
        // Right after output that looked like an injection, even harmless calls need a human.
        if tainted && decision == Decision::Allow {
            decision = Decision::Ask {
                reason: "the previous tool output looked like a prompt injection".into(),
            };
        }
        let (verdict, label) = match decision {
            Decision::Allow => (
                Verdict::Run {
                    decision: "allowed",
                },
                "allowed",
            ),
            Decision::Deny { reason } => (
                Verdict::Blocked {
                    message: format!(
                        "denied by policy: {reason}. Do not retry this; choose another approach."
                    ),
                },
                "denied",
            ),
            // A command the user typed themselves: deny rules and scope still hold, but nobody
            // needs to ask them whether they meant it.
            Decision::Ask { .. } if ctx.agent_id == USER => (
                Verdict::Run {
                    decision: "approved",
                },
                "approved",
            ),
            Decision::Ask { reason } => {
                // Say which sub-agent is asking, so the user knows who wants to act.
                let reason = if ctx.agent_id == "main" {
                    reason
                } else {
                    format!("[{}] {reason}", ctx.agent_id)
                };
                let _one_at_a_time = self.approvals.lock().await;
                let approved = self
                    .approver
                    .approve(ApprovalRequest {
                        call_id: ctx.call_id.to_string(),
                        tool: ctx.tool.to_string(),
                        summary: assessment.summary.clone(),
                        class: assessment.class,
                        reason,
                    })
                    .await;
                if approved {
                    (
                        Verdict::Run {
                            decision: "approved",
                        },
                        "approved",
                    )
                } else {
                    (
                        Verdict::Blocked {
                            message: "the user rejected this action. Ask what they want instead."
                                .into(),
                        },
                        "rejected",
                    )
                }
            }
        };
        if let Verdict::Blocked { .. } = &verdict {
            // Refusals are journaled too; failing to write one is not worth stopping for.
            let _ = self.record(ctx, assessment, "decision", label, None);
        }
        verdict
    }

    /// Writes one journal entry. Read-only actions are not journaled.
    pub(crate) fn record(
        &self,
        ctx: &CallContext<'_>,
        assessment: &Assessment,
        kind: &str,
        decision: &str,
        result: Option<String>,
    ) -> Result<(), String> {
        let Some(journal) = &self.journal else {
            return Ok(());
        };
        if assessment.class == Class::Read && decision == "allowed" {
            return Ok(());
        }
        journal
            .append(JournalRecord {
                agent_id: ctx.agent_id.to_string(),
                task_id: ctx.task_id.to_string(),
                kind: kind.to_string(),
                tool: ctx.tool.to_string(),
                summary: assessment.summary.clone(),
                class: assessment.class.to_string(),
                decision: decision.to_string(),
                result,
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

pub(crate) struct CallContext<'a> {
    pub agent_id: &'a str,
    pub task_id: &'a str,
    pub call_id: &'a str,
    pub tool: &'a str,
}
