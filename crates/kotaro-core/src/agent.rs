use std::sync::Arc;

use kotaro_llm::{
    ChatRequest, CompletionBuilder, LlmError, LlmProvider, Message, StreamEvent, ToolCall, tokens,
    toolcall,
};
use kotaro_tools::Registry;
use tokio::sync::mpsc::UnboundedSender;

use crate::{AgentEvent, EventKind};

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub agent_id: String,
    pub task_id: String,
    pub system_prompt: String,
    /// Upper bound on model calls per user message.
    pub max_steps: usize,
    pub temperature: Option<f32>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            agent_id: "main".into(),
            task_id: "task-1".into(),
            system_prompt: String::new(),
            max_steps: 20,
            temperature: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error(transparent)]
    Llm(#[from] LlmError),
    #[error("agent did not finish within {0} steps")]
    MaxSteps(usize),
}

pub struct Agent {
    provider: Arc<dyn LlmProvider>,
    tools: Registry,
    config: AgentConfig,
    events: UnboundedSender<AgentEvent>,
}

impl Agent {
    pub fn new(
        provider: Arc<dyn LlmProvider>,
        tools: Registry,
        config: AgentConfig,
        events: UnboundedSender<AgentEvent>,
    ) -> Self {
        Self {
            provider,
            tools,
            config,
            events,
        }
    }

    fn emit(&self, kind: EventKind) {
        // A closed receiver just means nobody is listening anymore.
        let _ = self.events.send(AgentEvent {
            agent_id: self.config.agent_id.clone(),
            task_id: self.config.task_id.clone(),
            kind,
        });
    }

    /// Runs one user turn to completion and returns the final assistant text.
    /// `history` holds the conversation without the system prompt and is extended in place.
    pub async fn run(
        &self,
        history: &mut Vec<Message>,
        user_input: &str,
    ) -> Result<String, AgentError> {
        history.push(Message::user(user_input));

        for step in 1..=self.config.max_steps {
            let mut messages = Vec::with_capacity(history.len() + 1);
            if !self.config.system_prompt.is_empty() {
                messages.push(Message::system(&self.config.system_prompt));
            }
            messages.extend(history.iter().cloned());
            self.emit(EventKind::ContextStats {
                used_tokens: tokens::estimate_messages(&messages),
            });

            let stream = self
                .provider
                .stream_chat(ChatRequest {
                    messages,
                    tools: self.tools.specs(),
                    temperature: self.config.temperature,
                })
                .await?;
            let completion = CompletionBuilder::collect(stream, |event| match event {
                StreamEvent::TextDelta(t) => self.emit(EventKind::AssistantDelta(t.clone())),
                StreamEvent::ReasoningDelta(t) => self.emit(EventKind::ThinkingDelta(t.clone())),
                _ => {}
            })
            .await?;

            let streamed_text = !completion.text.is_empty();
            let (text, calls) = if completion.tool_calls.is_empty() {
                toolcall::extract_text_calls(&completion.text)
            } else {
                (completion.text, completion.tool_calls)
            };

            // Sent even when empty after tool-call extraction, so frontends can drop the
            // raw streamed text.
            if streamed_text {
                self.emit(EventKind::AssistantMessage(text.clone()));
            }
            history.push(Message::assistant(text.clone(), calls.clone()));

            if calls.is_empty() {
                self.emit(EventKind::Finished { steps: step });
                return Ok(text);
            }
            for call in calls {
                let (output, is_error) = self.execute(&call).await;
                self.emit(EventKind::ToolResult {
                    call_id: call.id.clone(),
                    name: call.name.clone(),
                    output: output.clone(),
                    is_error,
                });
                history.push(Message::tool_result(call.id, output));
            }
        }
        Err(AgentError::MaxSteps(self.config.max_steps))
    }

    /// Failures become tool results so the model can see them and retry.
    async fn execute(&self, call: &ToolCall) -> (String, bool) {
        self.emit(EventKind::ToolCall {
            call_id: call.id.clone(),
            name: call.name.clone(),
            arguments: call.arguments.clone(),
        });
        let Some(tool) = self.tools.get(&call.name) else {
            return (format!("unknown tool `{}`", call.name), true);
        };
        let args = match toolcall::parse_arguments(&call.arguments) {
            Ok(v) => v,
            Err(e) => {
                return (
                    format!("invalid arguments JSON: {e}. Send a valid JSON object."),
                    true,
                );
            }
        };
        match tool.call(args).await {
            Ok(out) => (out, false),
            Err(e) => (e.to_string(), true),
        }
    }
}

#[cfg(test)]
mod tests {
    use kotaro_llm::{Completion, ReplayProvider, Role};
    use kotaro_tools::MockTool;
    use serde_json::json;
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    use super::*;

    fn call(id: &str, name: &str, args: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: args.into(),
        }
    }

    fn text(t: &str) -> Completion {
        Completion {
            text: t.into(),
            ..Default::default()
        }
    }

    fn calls(c: Vec<ToolCall>) -> Completion {
        Completion {
            tool_calls: c,
            ..Default::default()
        }
    }

    fn setup(
        script: Vec<Completion>,
        tool: &MockTool,
        max_steps: usize,
    ) -> (Agent, Arc<ReplayProvider>, UnboundedReceiver<AgentEvent>) {
        let provider = Arc::new(ReplayProvider::new(script));
        let mut tools = Registry::new();
        tools.register(tool.clone());
        let (tx, rx) = unbounded_channel();
        let config = AgentConfig {
            max_steps,
            ..Default::default()
        };
        (
            Agent::new(provider.clone(), tools, config, tx),
            provider,
            rx,
        )
    }

    fn drain(mut rx: UnboundedReceiver<AgentEvent>) -> Vec<EventKind> {
        let mut out = Vec::new();
        while let Ok(e) = rx.try_recv() {
            out.push(e.kind);
        }
        out
    }

    #[tokio::test]
    async fn runs_tool_then_answers() {
        let tool = MockTool::new("echo", "pong");
        let script = vec![calls(vec![call("c1", "echo", r#"{"x":1}"#)]), text("done")];
        let (agent, provider, rx) = setup(script, &tool, 5);
        let mut history = Vec::new();

        let answer = agent.run(&mut history, "go").await.unwrap();

        assert_eq!(answer, "done");
        assert_eq!(tool.calls(), vec![json!({"x":1})]);
        // user, assistant(tool call), tool result, assistant(final)
        assert_eq!(history.len(), 4);
        assert_eq!(history[2].role, Role::Tool);
        assert_eq!(history[2].content, "pong");
        let second = &provider.requests()[1];
        assert_eq!(second.messages.last().unwrap().content, "pong");
        assert!(matches!(
            drain(rx).last(),
            Some(EventKind::Finished { steps: 2 })
        ));
    }

    #[tokio::test]
    async fn invalid_json_is_reported_to_the_model_without_calling_the_tool() {
        let tool = MockTool::new("echo", "pong");
        let script = vec![calls(vec![call("c1", "echo", r#"{"x":"#)]), text("sorry")];
        let (agent, provider, rx) = setup(script, &tool, 5);
        let mut history = Vec::new();

        agent.run(&mut history, "go").await.unwrap();

        assert!(tool.calls().is_empty());
        assert!(
            provider.requests()[1]
                .messages
                .last()
                .unwrap()
                .content
                .contains("invalid arguments")
        );
        assert!(
            drain(rx)
                .iter()
                .any(|k| matches!(k, EventKind::ToolResult { is_error: true, .. }))
        );
    }

    #[tokio::test]
    async fn repairable_json_still_runs_the_tool() {
        let tool = MockTool::new("echo", "pong");
        let script = vec![calls(vec![call("c1", "echo", r#"{"x":1,}"#)]), text("ok")];
        let (agent, _, _rx) = setup(script, &tool, 5);

        agent.run(&mut Vec::new(), "go").await.unwrap();

        assert_eq!(tool.calls(), vec![json!({"x":1})]);
    }

    #[tokio::test]
    async fn unknown_tool_and_tool_failure_become_error_results() {
        let tool = MockTool::failing("echo", "boom");
        let script = vec![
            calls(vec![call("c1", "nope", "{}"), call("c2", "echo", "{}")]),
            text("ok"),
        ];
        let (agent, _, rx) = setup(script, &tool, 5);
        let mut history = Vec::new();

        agent.run(&mut history, "go").await.unwrap();

        assert_eq!(history[2].content, "unknown tool `nope`");
        assert_eq!(history[3].content, "boom");
        let errors = drain(rx)
            .into_iter()
            .filter(|k| matches!(k, EventKind::ToolResult { is_error: true, .. }))
            .count();
        assert_eq!(errors, 2);
    }

    #[tokio::test]
    async fn falls_back_to_tool_calls_embedded_in_text() {
        let tool = MockTool::new("echo", "pong");
        let script = vec![
            text(
                "Let me check.\n<tool_call>{\"name\":\"echo\",\"arguments\":{\"a\":2}}</tool_call>",
            ),
            text("done"),
        ];
        let (agent, _, _rx) = setup(script, &tool, 5);
        let mut history = Vec::new();

        let answer = agent.run(&mut history, "go").await.unwrap();

        assert_eq!(answer, "done");
        assert_eq!(tool.calls(), vec![json!({"a":2})]);
        assert_eq!(history[1].content, "Let me check.");
        assert_eq!(history[1].tool_calls.len(), 1);
    }

    #[tokio::test]
    async fn stops_after_max_steps() {
        let tool = MockTool::new("echo", "pong");
        let script = vec![
            calls(vec![call("c1", "echo", "{}")]),
            calls(vec![call("c2", "echo", "{}")]),
            calls(vec![call("c3", "echo", "{}")]),
        ];
        let (agent, _, _rx) = setup(script, &tool, 2);

        let err = agent.run(&mut Vec::new(), "go").await.unwrap_err();

        assert!(matches!(err, AgentError::MaxSteps(2)));
        assert_eq!(tool.calls().len(), 2);
    }

    #[tokio::test]
    async fn exhausted_script_surfaces_as_llm_error() {
        let tool = MockTool::new("echo", "pong");
        let (agent, _, _rx) = setup(vec![], &tool, 2);
        let err = agent.run(&mut Vec::new(), "go").await.unwrap_err();
        assert!(matches!(err, AgentError::Llm(LlmError::ReplayExhausted)));
    }

    #[tokio::test]
    async fn system_prompt_is_prepended_but_not_stored_in_history() {
        let tool = MockTool::new("echo", "pong");
        let provider = Arc::new(ReplayProvider::new([text("hi")]));
        let (tx, _rx) = unbounded_channel();
        let config = AgentConfig {
            system_prompt: "be brief".into(),
            ..Default::default()
        };
        let agent = Agent::new(provider.clone(), Registry::new(), config, tx);
        let mut history = Vec::new();

        agent.run(&mut history, "yo").await.unwrap();

        let sent = &provider.requests()[0].messages;
        assert_eq!(sent[0].role, Role::System);
        assert_eq!(history[0].role, Role::User);
        drop(tool);
    }
}
