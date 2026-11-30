use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    InProgress,
    Done,
    Blocked,
    Skipped,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::InProgress => "in_progress",
            Status::Done => "done",
            Status::Blocked => "blocked",
            Status::Skipped => "skipped",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Status::Pending,
            "in_progress" => Status::InProgress,
            "done" => Status::Done,
            "blocked" => Status::Blocked,
            "skipped" => Status::Skipped,
            _ => return None,
        })
    }

    pub fn is_finished(self) -> bool {
        matches!(self, Status::Done | Status::Skipped)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanTask {
    /// `1`, `2`, and `1.1` for a subtask. Stable for the life of a plan.
    pub id: String,
    pub title: String,
    pub status: Status,
    pub skill: Option<String>,
    pub done_when: Option<String>,
    /// Why the task is blocked or was skipped.
    pub note: Option<String>,
}

/// A task as the model submits it. Subtasks nest one level.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NewTask {
    pub title: String,
    #[serde(default)]
    pub skill: Option<String>,
    #[serde(default)]
    pub done_when: Option<String>,
    #[serde(default)]
    pub subtasks: Vec<NewTask>,
}

/// The one-line-per-task rendering used in prompts and approval prompts.
pub fn render(tasks: &[PlanTask]) -> String {
    tasks
        .iter()
        .map(|t| {
            let mark = match t.status {
                Status::Pending => "[ ]",
                Status::InProgress => "[~]",
                Status::Done => "[x]",
                Status::Blocked => "[!]",
                Status::Skipped => "[-]",
            };
            let indent = if t.id.contains('.') { "  " } else { "" };
            let mut line = format!("{indent}{mark} {} {}", t.id, t.title);
            if let Some(d) = &t.done_when {
                line.push_str(&format!(" (done when: {d})"));
            }
            if let Some(n) = &t.note {
                line.push_str(&format!(" — {n}"));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}
