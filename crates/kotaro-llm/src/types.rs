use std::collections::HashMap;

use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::LlmError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

/// `arguments` stays a raw string: models emit broken JSON and repair happens in `toolcall`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl Message {
    pub fn system(content: impl Into<String>) -> Self {
        Self::plain(Role::System, content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::plain(Role::User, content)
    }

    pub fn assistant(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            tool_calls,
            ..Self::plain(Role::Assistant, content)
        }
    }

    pub fn tool_result(call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            tool_call_id: Some(call_id.into()),
            ..Self::plain(Role::Tool, content)
        }
    }

    fn plain(role: Role, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// JSON Schema of the arguments object.
    pub parameters: Value,
}

#[derive(Debug, Clone, Default)]
pub struct ChatRequest {
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
    pub temperature: Option<f32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    TextDelta(String),
    /// Model "thinking" streamed separately from the answer. Shown to the user, never stored
    /// in history.
    ReasoningDelta(String),
    ToolCallDelta {
        index: usize,
        id: Option<String>,
        name: Option<String>,
        arguments: String,
    },
    Done {
        usage: Option<Usage>,
        finish_reason: Option<String>,
    },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Completion {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Option<Usage>,
    pub finish_reason: Option<String>,
}

#[derive(Default)]
struct PartialCall {
    id: Option<String>,
    name: String,
    arguments: String,
}

/// Folds a stream of events into a `Completion`.
#[derive(Default)]
pub struct CompletionBuilder {
    text: String,
    calls: Vec<PartialCall>,
    slots: HashMap<usize, usize>,
    usage: Option<Usage>,
    finish_reason: Option<String>,
}

impl CompletionBuilder {
    pub fn push(&mut self, event: StreamEvent) {
        match event {
            StreamEvent::TextDelta(t) => self.text.push_str(&t),
            StreamEvent::ReasoningDelta(_) => {}
            StreamEvent::ToolCallDelta {
                index,
                id,
                name,
                arguments,
            } => {
                let slot = self.slot_for(index, id.as_deref());
                let call = &mut self.calls[slot];
                if call.id.is_none() {
                    call.id = id;
                }
                if let Some(n) = name {
                    call.name.push_str(&n);
                }
                call.arguments.push_str(&arguments);
            }
            StreamEvent::Done {
                usage,
                finish_reason,
            } => {
                self.usage = usage.or(self.usage);
                self.finish_reason = finish_reason.or(self.finish_reason.take());
            }
        }
    }

    // Some servers reuse index 0 for several parallel calls; a new non-empty id means a new call.
    fn slot_for(&mut self, index: usize, id: Option<&str>) -> usize {
        if let Some(&slot) = self.slots.get(&index) {
            let existing = self.calls[slot].id.as_deref();
            if id.is_none() || existing.is_none() || existing == id {
                return slot;
            }
        }
        self.calls.push(PartialCall::default());
        let slot = self.calls.len() - 1;
        self.slots.insert(index, slot);
        slot
    }

    pub fn finish(self) -> Completion {
        let tool_calls = self
            .calls
            .into_iter()
            .enumerate()
            .map(|(i, c)| ToolCall {
                id: c.id.unwrap_or_else(|| format!("call_{i}")),
                name: c.name,
                arguments: c.arguments,
            })
            .collect();
        Completion {
            text: self.text,
            tool_calls,
            usage: self.usage,
            finish_reason: self.finish_reason,
        }
    }

    /// Drains a stream, calling `on_event` for every event as it arrives.
    pub async fn collect<S>(
        mut stream: S,
        mut on_event: impl FnMut(&StreamEvent),
    ) -> Result<Completion, LlmError>
    where
        S: Stream<Item = Result<StreamEvent, LlmError>> + Unpin,
    {
        let mut builder = Self::default();
        while let Some(event) = stream.next().await {
            let event = event?;
            on_event(&event);
            builder.push(event);
        }
        Ok(builder.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reasoning_is_reported_but_not_part_of_the_completion() {
        let events = vec![
            Ok(StreamEvent::ReasoningDelta("think".into())),
            Ok(StreamEvent::TextDelta("answer".into())),
            Ok(StreamEvent::Done {
                usage: None,
                finish_reason: None,
            }),
        ];
        let mut seen = Vec::new();
        let c = CompletionBuilder::collect(futures::stream::iter(events), |e| seen.push(e.clone()))
            .await
            .unwrap();
        assert_eq!(c.text, "answer");
        assert!(seen.contains(&StreamEvent::ReasoningDelta("think".into())));
    }

    fn delta(index: usize, id: Option<&str>, name: Option<&str>, args: &str) -> StreamEvent {
        StreamEvent::ToolCallDelta {
            index,
            id: id.map(Into::into),
            name: name.map(Into::into),
            arguments: args.into(),
        }
    }

    #[test]
    fn accumulates_fragmented_tool_call() {
        let mut b = CompletionBuilder::default();
        b.push(delta(0, Some("a"), Some("read"), "{\"p"));
        b.push(delta(0, None, None, "ath\":1}"));
        let c = b.finish();
        assert_eq!(c.tool_calls.len(), 1);
        assert_eq!(c.tool_calls[0].arguments, "{\"path\":1}");
        assert_eq!(c.tool_calls[0].name, "read");
    }

    #[test]
    fn same_index_with_new_id_is_a_new_call() {
        let mut b = CompletionBuilder::default();
        b.push(delta(0, Some("a"), Some("one"), "{}"));
        b.push(delta(0, Some("b"), Some("two"), "{}"));
        let c = b.finish();
        assert_eq!(c.tool_calls.len(), 2);
        assert_eq!(c.tool_calls[1].name, "two");
    }

    #[test]
    fn missing_id_gets_a_generated_one() {
        let mut b = CompletionBuilder::default();
        b.push(delta(0, None, Some("one"), "{}"));
        assert_eq!(b.finish().tool_calls[0].id, "call_0");
    }
}
