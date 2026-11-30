use std::time::Duration;

use kotaro_mcp::{McpClient, McpError};
use serde_json::json;

fn server() -> Vec<String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mock_server.py");
    vec!["python3".into(), path.into()]
}

async fn client() -> McpClient {
    McpClient::connect_stdio(&server(), &[], Duration::from_secs(10))
        .await
        .unwrap()
}

#[tokio::test]
async fn lists_tools_across_pages() {
    let tools = client().await.list_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["echo", "fail", "lookup_address"]);
    assert!(tools[2].input_schema["required"][0] == "address");
}

#[tokio::test]
async fn calls_tools_and_reports_tool_errors() {
    let c = client().await;
    let out = c.call_tool("echo", json!({"text": "hi"})).await.unwrap();
    assert_eq!((out.text.as_str(), out.is_error), ("hi", false));
    let out = c.call_tool("fail", json!({})).await.unwrap();
    assert_eq!((out.text.as_str(), out.is_error), ("boom", true));
}

#[tokio::test]
async fn protocol_errors_surface_as_server_errors() {
    let err = client()
        .await
        .call_tool("nope", json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, McpError::Server { code: -32602, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn concurrent_requests_get_their_own_answers() {
    let c = client().await;
    let (a, b) = tokio::join!(
        c.call_tool("echo", json!({"text": "one"})),
        c.call_tool("echo", json!({"text": "two"})),
    );
    assert_eq!(a.unwrap().text, "one");
    assert_eq!(b.unwrap().text, "two");
}

#[tokio::test]
async fn a_missing_server_is_a_clear_error() {
    let err = McpClient::connect_stdio(
        &["/definitely/not/here".into()],
        &[],
        Duration::from_secs(2),
    )
    .await;
    assert!(matches!(err, Err(McpError::Spawn(_))));
    let err = McpClient::connect_stdio(&[], &[], Duration::from_secs(2)).await;
    assert!(matches!(err, Err(McpError::Spawn(_))));
}

#[tokio::test]
async fn a_server_that_exits_closes_the_connection() {
    // `true` exits immediately without answering initialize.
    let err = McpClient::connect_stdio(&["true".into()], &[], Duration::from_secs(5)).await;
    assert!(
        matches!(err, Err(McpError::Closed) | Err(McpError::Transport(_))),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let err = McpClient::connect_stdio(
        &["sleep".into(), "30".into()],
        &[],
        Duration::from_millis(300),
    )
    .await;
    assert!(matches!(err, Err(McpError::Timeout(_))), "{err:?}");
}
