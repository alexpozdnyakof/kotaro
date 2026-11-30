use std::sync::{Arc, Mutex};
use std::time::Duration;

use kotaro_mcp::McpClient;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A minimal streamable-HTTP MCP server. Replies with JSON for most calls and with an SSE
/// stream for tools/call, and records the session header of every request it sees.
async fn serve() -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let sessions: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let seen = sessions.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head, body) = loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let head = text[..i].to_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if text.len() >= i + 4 + len {
                            break (head, text[i + 4..i + 4 + len].to_string());
                        }
                    }
                };
                let session = head
                    .lines()
                    .find_map(|l| l.strip_prefix("mcp-session-id: "))
                    .map(|s| s.trim().to_string());
                seen.lock().unwrap().push(session);

                let msg: Value = serde_json::from_str(&body).unwrap();
                let id = msg["id"].clone();
                let (ctype, payload, extra) = match msg["method"].as_str().unwrap() {
                    "initialize" => (
                        "application/json",
                        json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"h","version":"1"}}}).to_string(),
                        "Mcp-Session-Id: sess-42\r\n",
                    ),
                    "tools/list" => (
                        "application/json",
                        json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"ping","description":"d","inputSchema":{"type":"object"}}]}}).to_string(),
                        "",
                    ),
                    "tools/call" => (
                        "text/event-stream",
                        format!(
                            "event: message\ndata: {}\n\n",
                            json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"pong"}]}})
                        ),
                        "",
                    ),
                    _ => ("application/json", String::new(), ""), // notifications
                };
                let status = if id.is_null() {
                    "202 Accepted"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            });
        }
    });
    (url, sessions)
}

#[tokio::test]
async fn http_transport_handles_json_sse_and_sessions() {
    let (url, sessions) = serve().await;
    let client = McpClient::connect_http(
        &url,
        &[("X-Test".into(), "1".into())],
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools[0].name, "ping");
    let out = client.call_tool("ping", json!({})).await.unwrap();
    assert_eq!(out.text, "pong");

    // initialize carries no session; everything after it must echo the one the server issued.
    let seen = sessions.lock().unwrap().clone();
    assert_eq!(seen[0], None);
    assert!(
        seen[1..].iter().all(|s| s.as_deref() == Some("sess-42")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn http_errors_are_reported() {
    let err = McpClient::connect_http("http://127.0.0.1:1/mcp", &[], Duration::from_secs(2)).await;
    assert!(err.is_err());
}
