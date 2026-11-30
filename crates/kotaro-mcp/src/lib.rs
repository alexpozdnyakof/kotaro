//! A small MCP (Model Context Protocol) client: stdio and streamable-HTTP transports,
//! `tools/list` and `tools/call`. That is all an agent needs from a server.

mod http;
mod stdio;

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("could not start the server: {0}")]
    Spawn(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("server error {code}: {message}")]
    Server { code: i64, message: String },
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    #[error("the server closed the connection")]
    Closed,
    #[error("unexpected response: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub text: String,
    pub is_error: bool,
}

pub(crate) const PROTOCOL_VERSION: &str = "2025-03-26";

enum Transport {
    Stdio(stdio::StdioTransport),
    Http(http::HttpTransport),
}

impl std::fmt::Debug for McpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("McpClient")
    }
}

pub struct McpClient {
    transport: Transport,
    timeout: Duration,
}

impl McpClient {
    pub async fn connect_stdio(
        command: &[String],
        env: &[(String, String)],
        timeout: Duration,
    ) -> Result<Self, McpError> {
        let transport = Transport::Stdio(stdio::StdioTransport::spawn(command, env)?);
        Self::initialize(transport, timeout).await
    }

    pub async fn connect_http(
        url: &str,
        headers: &[(String, String)],
        timeout: Duration,
    ) -> Result<Self, McpError> {
        let transport = Transport::Http(http::HttpTransport::new(url, headers)?);
        Self::initialize(transport, timeout).await
    }

    async fn initialize(transport: Transport, timeout: Duration) -> Result<Self, McpError> {
        let client = Self { transport, timeout };
        client
            .request(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "kotaro", "version": env!("CARGO_PKG_VERSION")}
                }),
            )
            .await?;
        client
            .notify("notifications/initialized", json!({}))
            .await?;
        Ok(client)
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value, McpError> {
        let call = async {
            match &self.transport {
                Transport::Stdio(t) => t.request(method, params).await,
                Transport::Http(t) => t.request(method, params).await,
            }
        };
        tokio::time::timeout(self.timeout, call)
            .await
            .map_err(|_| McpError::Timeout(self.timeout))?
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), McpError> {
        match &self.transport {
            Transport::Stdio(t) => t.notify(method, params).await,
            Transport::Http(t) => t.notify(method, params).await,
        }
    }

    pub async fn list_tools(&self) -> Result<Vec<McpTool>, McpError> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let params = cursor
                .as_ref()
                .map_or_else(|| json!({}), |c| json!({"cursor": c}));
            let result = self.request("tools/list", params).await?;
            let page: Vec<McpTool> = serde_json::from_value(result["tools"].clone())
                .map_err(|e| McpError::Protocol(format!("tools/list: {e}")))?;
            tools.extend(page);
            match result["nextCursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => break,
            }
        }
        Ok(tools)
    }

    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<ToolOutput, McpError> {
        let result = self
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await?;
        let text = result["content"]
            .as_array()
            .map(|parts| {
                parts
                    .iter()
                    .map(|p| match p["type"].as_str() {
                        Some("text") => p["text"].as_str().unwrap_or("").to_string(),
                        Some(other) => format!("[{other} content omitted]"),
                        None => String::new(),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        Ok(ToolOutput {
            text,
            is_error: result["isError"].as_bool().unwrap_or(false),
        })
    }
}

/// Extracts the JSON-RPC result or error from a response message.
pub(crate) fn unwrap_response(msg: &Value) -> Result<Value, McpError> {
    if let Some(err) = msg.get("error") {
        return Err(McpError::Server {
            code: err["code"].as_i64().unwrap_or(-1),
            message: err["message"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string(),
        });
    }
    msg.get("result")
        .cloned()
        .ok_or_else(|| McpError::Protocol(format!("no result in {msg}")))
}
