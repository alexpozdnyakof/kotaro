use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use futures::stream;

use crate::{ChatRequest, Completion, EventStream, LlmError, LlmProvider, StreamEvent};

/// Plays back scripted completions and records the requests it received.
/// Lets the agent loop be tested without a model.
pub struct ReplayProvider {
    script: Mutex<VecDeque<Completion>>,
    requests: Mutex<Vec<ChatRequest>>,
}

impl ReplayProvider {
    pub fn new(script: impl IntoIterator<Item = Completion>) -> Self {
        Self {
            script: Mutex::new(script.into_iter().collect()),
            requests: Mutex::default(),
        }
    }

    pub fn requests(&self) -> Vec<ChatRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl LlmProvider for ReplayProvider {
    async fn stream_chat(&self, req: ChatRequest) -> Result<EventStream, LlmError> {
        self.requests.lock().unwrap().push(req);
        let c = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(LlmError::ReplayExhausted)?;

        let mut events = Vec::new();
        if !c.text.is_empty() {
            events.push(StreamEvent::TextDelta(c.text));
        }
        for (index, call) in c.tool_calls.into_iter().enumerate() {
            events.push(StreamEvent::ToolCallDelta {
                index,
                id: Some(call.id),
                name: Some(call.name),
                arguments: call.arguments,
            });
        }
        events.push(StreamEvent::Done {
            usage: c.usage,
            finish_reason: c.finish_reason,
        });
        Ok(Box::pin(stream::iter(events.into_iter().map(Ok))))
    }
}
