//! `ask_user`: interactive questions with choices. The frontend implements [`Asker`].

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_security::{Assessment, Class};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

use crate::{Tool, ToolError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionKind {
    #[default]
    Single,
    Multi,
    Text,
    YesNo,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Choice {
    pub label: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub recommended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Question {
    pub prompt: String,
    #[serde(default)]
    pub kind: QuestionKind,
    #[serde(default)]
    pub options: Vec<Choice>,
}

impl Question {
    /// What an unattended run answers: the recommended options, else the first one.
    pub fn default_answer(&self) -> String {
        match self.kind {
            QuestionKind::YesNo => "yes".into(),
            QuestionKind::Text => String::new(),
            QuestionKind::Single | QuestionKind::Multi => {
                let rec: Vec<&str> = self
                    .options
                    .iter()
                    .filter(|o| o.recommended)
                    .map(|o| o.label.as_str())
                    .collect();
                match (rec.is_empty(), self.kind) {
                    (false, QuestionKind::Multi) => rec.join(", "),
                    (false, _) => rec[0].to_string(),
                    (true, _) => self
                        .options
                        .first()
                        .map(|o| o.label.clone())
                        .unwrap_or_default(),
                }
            }
        }
    }
}

/// Answers a batch of questions. `None` means nobody is there to answer.
#[async_trait]
pub trait Asker: Send + Sync {
    async fn ask(&self, questions: Vec<Question>) -> Option<Vec<String>>;
}

/// For headless runs: answers with the recommended options (`--auto-answer`).
pub struct AutoAnswer;

#[async_trait]
impl Asker for AutoAnswer {
    async fn ask(&self, questions: Vec<Question>) -> Option<Vec<String>> {
        Some(questions.iter().map(Question::default_answer).collect())
    }
}

/// For headless runs without `--auto-answer`: nobody to ask.
pub struct NoUser;

#[async_trait]
impl Asker for NoUser {
    async fn ask(&self, _: Vec<Question>) -> Option<Vec<String>> {
        None
    }
}

pub struct AskUser(Arc<dyn Asker>);

impl AskUser {
    pub fn new(asker: Arc<dyn Asker>) -> Self {
        Self(asker)
    }
}

const MAX_QUESTIONS: usize = 6;

#[async_trait]
impl Tool for AskUser {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "ask_user".into(),
            description: "Ask the user one or more questions and wait for the answers. Use it when a choice is really theirs to make (scope, target, risk). \
                Prefer choices with short labels and mark the option you recommend. The user can always type their own answer. Do not ask what you can find out yourself.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "questions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "prompt": {"type": "string"},
                                "kind": {"type": "string", "enum": ["single", "multi", "text", "yes_no"]},
                                "options": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "label": {"type": "string"},
                                            "description": {"type": "string"},
                                            "recommended": {"type": "boolean"}
                                        },
                                        "required": ["label"]
                                    }
                                }
                            },
                            "required": ["prompt"]
                        }
                    }
                },
                "required": ["questions"]
            }),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, _: &Value) -> Assessment {
        Assessment::new(Class::Read, "ask_user")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let questions: Vec<Question> = serde_json::from_value(args["questions"].clone())
            .map_err(|e| ToolError::Failed(format!("invalid questions: {e}")))?;
        if questions.is_empty() || questions.len() > MAX_QUESTIONS {
            return Err(ToolError::Failed(format!(
                "ask between 1 and {MAX_QUESTIONS} questions at a time"
            )));
        }
        for q in &questions {
            if q.prompt.trim().is_empty() {
                return Err(ToolError::Failed("every question needs a prompt".into()));
            }
            if matches!(q.kind, QuestionKind::Single | QuestionKind::Multi) && q.options.is_empty()
            {
                return Err(ToolError::Failed(format!(
                    "`{}` is a choice question but has no options",
                    q.prompt
                )));
            }
        }
        let answers = self.0.ask(questions.clone()).await.ok_or_else(|| {
            ToolError::Failed("the user is not available to answer. Make a reasonable assumption, state it, and continue.".into())
        })?;
        Ok(questions
            .iter()
            .zip(answers)
            .map(|(q, a)| format!("Q: {}\nA: {a}", q.prompt))
            .collect::<Vec<_>>()
            .join("\n\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> Value {
        json!({"questions": [
            {"prompt": "Which target?", "kind": "single", "options": [
                {"label": "app.example.com"}, {"label": "api.example.com", "recommended": true}]},
            {"prompt": "Run intrusive scans?", "kind": "yes_no"},
            {"prompt": "Notes?", "kind": "text"}
        ]})
    }

    #[tokio::test]
    async fn auto_answer_picks_recommended_options() {
        let out = AskUser::new(Arc::new(AutoAnswer))
            .call(args())
            .await
            .unwrap();
        assert!(
            out.contains("Q: Which target?\nA: api.example.com"),
            "{out}"
        );
        assert!(out.contains("Q: Run intrusive scans?\nA: yes"), "{out}");
    }

    #[tokio::test]
    async fn no_user_tells_the_model_to_assume() {
        let err = AskUser::new(Arc::new(NoUser))
            .call(args())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not available") && err.contains("assumption"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn invalid_questions_are_rejected_before_asking() {
        let t = AskUser::new(Arc::new(AutoAnswer));
        assert!(t.call(json!({"questions": []})).await.is_err());
        assert!(
            t.call(json!({"questions": [{"prompt": "x", "kind": "single"}]}))
                .await
                .is_err()
        );
        assert!(
            t.call(json!({"questions": [{"prompt": " "}]}))
                .await
                .is_err()
        );
        assert!(t.call(json!({})).await.is_err());
        let many: Vec<Value> = (0..7)
            .map(|i| json!({"prompt": format!("q{i}"), "kind": "text"}))
            .collect();
        assert!(t.call(json!({"questions": many})).await.is_err());
    }

    #[test]
    fn multi_default_joins_all_recommended() {
        let q = Question {
            prompt: "p".into(),
            kind: QuestionKind::Multi,
            options: vec![
                Choice {
                    label: "a".into(),
                    recommended: true,
                    ..Default::default()
                },
                Choice {
                    label: "b".into(),
                    ..Default::default()
                },
                Choice {
                    label: "c".into(),
                    recommended: true,
                    ..Default::default()
                },
            ],
        };
        assert_eq!(q.default_answer(), "a, c");
    }
}
