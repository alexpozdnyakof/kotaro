use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use crate::{McpError, PROTOCOL_VERSION, unwrap_response};

/// Streamable HTTP: every message is a POST; the reply is JSON or an SSE stream that carries it.
pub(crate) struct HttpTransport {
    http: reqwest::Client,
    url: String,
    headers: HeaderMap,
    session: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl HttpTransport {
    pub(crate) fn new(url: &str, headers: &[(String, String)]) -> Result<Self, McpError> {
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| McpError::Spawn(format!("header {k}: {e}")))?;
            let value = HeaderValue::from_str(v)
                .map_err(|e| McpError::Spawn(format!("header {k}: {e}")))?;
            map.insert(name, value);
        }
        Ok(Self {
            http: reqwest::Client::new(),
            url: url.to_string(),
            headers: map,
            session: Mutex::new(None),
            next_id: AtomicU64::new(1),
        })
    }

    async fn post(&self, body: &Value) -> Result<reqwest::Response, McpError> {
        let mut req = self
            .http
            .post(&self.url)
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", PROTOCOL_VERSION)
            .json(body);
        if let Some(s) = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            req = req.header("Mcp-Session-Id", s);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| McpError::Transport(e.to_string()))?;
        if let Some(s) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(s.to_string());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(McpError::Transport(format!(
                "HTTP {status}: {}",
                text.chars().take(200).collect::<String>()
            )));
        }
        Ok(resp)
    }

    pub(crate) async fn request(&self, method: &str, params: Value) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .post(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/event-stream"));
        let text = resp
            .text()
            .await
            .map_err(|e| McpError::Transport(e.to_string()))?;
        let msg = if is_sse {
            find_in_sse(&text, id)?
        } else {
            serde_json::from_str(&text).map_err(|e| McpError::Protocol(e.to_string()))?
        };
        unwrap_response(&msg)
    }

    pub(crate) async fn notify(&self, method: &str, params: Value) -> Result<(), McpError> {
        self.post(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
            .map(|_| ())
    }
}

/// Finds the JSON-RPC response with `id` among the `data:` events of an SSE body.
pub(crate) fn find_in_sse(body: &str, id: u64) -> Result<Value, McpError> {
    let mut data = String::new();
    let mut events: Vec<String> = Vec::new();
    for line in body.lines() {
        if let Some(d) = line.strip_prefix("data:") {
            data.push_str(d.trim_start());
        } else if line.trim().is_empty() && !data.is_empty() {
            events.push(std::mem::take(&mut data));
        }
    }
    if !data.is_empty() {
        events.push(data);
    }
    events
        .iter()
        .filter_map(|e| serde_json::from_str::<Value>(e).ok())
        .find(|m| m["id"].as_u64() == Some(id) && m.get("method").is_none())
        .ok_or_else(|| McpError::Protocol("no matching response in the event stream".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_matching_response_out_of_an_event_stream() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n\
                    event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n";
        let msg = find_in_sse(body, 7).unwrap();
        assert_eq!(msg["result"]["ok"], true);
        assert!(find_in_sse(body, 8).is_err());
    }

    #[test]
    fn handles_a_final_event_without_a_trailing_blank_line() {
        let body = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
        assert!(find_in_sse(body, 1).is_ok());
    }
}
