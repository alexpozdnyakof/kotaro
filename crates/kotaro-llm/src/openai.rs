use async_trait::async_trait;
use futures::StreamExt;
use serde_json::{Value, json};

use crate::{ChatRequest, EventStream, LlmError, LlmProvider, Message, Role, StreamEvent, Usage};

#[derive(Debug, Clone)]
pub struct OpenAiConfig {
    /// Base URL including the version prefix, e.g. `http://127.0.0.1:8080/v1`.
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
}

/// Client for any OpenAI-compatible server (llama-server, Ollama, llama-swap).
pub struct OpenAiCompat {
    config: OpenAiConfig,
    http: reqwest::Client,
}

impl OpenAiCompat {
    pub fn new(config: OpenAiConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    fn body(&self, req: &ChatRequest) -> Value {
        let mut body = json!({
            "model": self.config.model,
            "messages": req.messages.iter().map(wire_message).collect::<Vec<_>>(),
            "stream": true,
            "stream_options": { "include_usage": true },
        });
        if !req.tools.is_empty() {
            body["tools"] = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                    })
                })
                .collect();
        }
        if let Some(t) = req.temperature {
            body["temperature"] = json!(t);
        }
        body
    }
}

fn wire_message(m: &Message) -> Value {
    match m.role {
        Role::Tool => json!({
            "role": "tool",
            "tool_call_id": m.tool_call_id,
            "content": m.content,
        }),
        Role::Assistant if !m.tool_calls.is_empty() => json!({
            "role": "assistant",
            "content": if m.content.is_empty() { Value::Null } else { json!(m.content) },
            "tool_calls": m.tool_calls.iter().map(|c| json!({
                "id": c.id,
                "type": "function",
                "function": { "name": c.name, "arguments": c.arguments },
            })).collect::<Vec<_>>(),
        }),
        role => json!({ "role": role, "content": m.content }),
    }
}

#[derive(Default, Debug, PartialEq)]
pub(crate) struct ParsedChunk {
    pub events: Vec<StreamEvent>,
    pub finish_reason: Option<String>,
    pub usage: Option<Usage>,
}

pub(crate) fn parse_chunk(data: &str) -> Result<ParsedChunk, LlmError> {
    let v: Value = serde_json::from_str(data).map_err(|e| LlmError::Decode(e.to_string()))?;
    let mut out = ParsedChunk::default();

    if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
        out.usage = Some(Usage {
            prompt_tokens: u["prompt_tokens"].as_u64().unwrap_or(0),
            completion_tokens: u["completion_tokens"].as_u64().unwrap_or(0),
        });
    }

    let Some(choice) = v["choices"].get(0) else {
        return Ok(out);
    };
    out.finish_reason = choice["finish_reason"].as_str().map(String::from);

    let delta = &choice["delta"];
    // llama-server / DeepSeek use `reasoning_content`, Ollama uses `reasoning`.
    let reasoning = ["reasoning_content", "reasoning"]
        .iter()
        .find_map(|k| delta[*k].as_str().filter(|t| !t.is_empty()));
    if let Some(text) = reasoning {
        out.events
            .push(StreamEvent::ReasoningDelta(text.to_string()));
    }
    if let Some(text) = delta["content"].as_str().filter(|t| !t.is_empty()) {
        out.events.push(StreamEvent::TextDelta(text.to_string()));
    }
    if let Some(calls) = delta["tool_calls"].as_array() {
        for call in calls {
            out.events.push(StreamEvent::ToolCallDelta {
                index: call["index"].as_u64().unwrap_or(0) as usize,
                id: call["id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                name: call["function"]["name"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                arguments: call["function"]["arguments"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    Ok(out)
}

#[async_trait]
impl LlmProvider for OpenAiCompat {
    async fn stream_chat(&self, req: ChatRequest) -> Result<EventStream, LlmError> {
        let url = format!(
            "{}/chat/completions",
            self.config.base_url.trim_end_matches('/')
        );
        let mut request = self.http.post(url).json(&self.body(&req));
        if let Some(key) = &self.config.api_key {
            request = request.bearer_auth(key);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(LlmError::Status {
                status: status.as_u16(),
                body,
            });
        }

        let mut bytes = response.bytes_stream();
        let stream = async_stream::try_stream! {
            let mut buf: Vec<u8> = Vec::new();
            let mut usage = None;
            let mut finish_reason = None;
            'outer: while let Some(chunk) = bytes.next().await {
                buf.extend_from_slice(&chunk?);
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line);
                    let Some(data) = line.trim().strip_prefix("data:") else { continue };
                    let data = data.trim();
                    if data == "[DONE]" {
                        break 'outer;
                    }
                    if data.is_empty() {
                        continue;
                    }
                    let parsed = parse_chunk(data)?;
                    usage = parsed.usage.or(usage);
                    finish_reason = parsed.finish_reason.or(finish_reason);
                    for event in parsed.events {
                        yield event;
                    }
                }
            }
            yield StreamEvent::Done { usage, finish_reason };
        };
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolCall;

    #[test]
    fn parses_text_delta() {
        let p = parse_chunk(r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":null}]}"#)
            .unwrap();
        assert_eq!(p.events, vec![StreamEvent::TextDelta("hi".into())]);
        assert_eq!(p.finish_reason, None);
    }

    #[test]
    fn parses_reasoning_from_both_field_names() {
        for field in ["reasoning_content", "reasoning"] {
            let data =
                format!(r#"{{"choices":[{{"delta":{{"{field}":"hmm"}},"finish_reason":null}}]}}"#);
            let p = parse_chunk(&data).unwrap();
            assert_eq!(
                p.events,
                vec![StreamEvent::ReasoningDelta("hmm".into())],
                "{field}"
            );
        }
    }

    #[test]
    fn parses_tool_call_delta_and_finish() {
        let p = parse_chunk(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"ls","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#,
        )
        .unwrap();
        assert_eq!(
            p.events,
            vec![StreamEvent::ToolCallDelta {
                index: 0,
                id: Some("c1".into()),
                name: Some("ls".into()),
                arguments: "{}".into()
            }]
        );
        assert_eq!(p.finish_reason.as_deref(), Some("tool_calls"));
    }

    #[test]
    fn parses_trailing_usage_chunk_without_choices() {
        let p = parse_chunk(r#"{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":3}}"#)
            .unwrap();
        assert_eq!(
            p.usage,
            Some(Usage {
                prompt_tokens: 10,
                completion_tokens: 3
            })
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(parse_chunk("not json"), Err(LlmError::Decode(_))));
    }

    #[test]
    fn serializes_assistant_tool_calls_and_tool_results() {
        let call = ToolCall {
            id: "c1".into(),
            name: "ls".into(),
            arguments: "{}".into(),
        };
        let a = wire_message(&Message::assistant("", vec![call]));
        assert_eq!(a["content"], Value::Null);
        assert_eq!(a["tool_calls"][0]["function"]["name"], "ls");
        let t = wire_message(&Message::tool_result("c1", "out"));
        assert_eq!(t["role"], "tool");
        assert_eq!(t["tool_call_id"], "c1");
    }
}
