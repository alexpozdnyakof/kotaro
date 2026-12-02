//! The client against a scripted HTTP server: transient failures are retried, auth errors are not.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::StreamExt;
use kotaro_llm::{
    ChatRequest, LlmError, LlmProvider, Message, OpenAiCompat, OpenAiConfig, RetryPolicy,
    StreamEvent,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const OK_BODY: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n\
data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";

type Reply = (&'static str, &'static str, &'static str);

/// Answers each connection with the next scripted `(status line, extra headers, body)`.
async fn server(script: Vec<Reply>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        for (status, headers, body) in script {
            let (mut sock, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0u8; 65536];
            let _ = sock.read(&mut buf).await;
            let reply = format!(
                "HTTP/1.1 {status}\r\n{headers}content-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    (url, hits)
}

fn client(url: String) -> OpenAiCompat {
    OpenAiCompat::new(OpenAiConfig {
        base_url: url,
        model: "m".into(),
        api_key: Some("k".into()),
    })
    .with_retry(RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(200),
    })
}

fn request() -> ChatRequest {
    ChatRequest {
        messages: vec![Message::user("hi")],
        tools: vec![],
        temperature: None,
    }
}

#[tokio::test]
async fn retries_rate_limits_and_server_errors_then_succeeds() {
    let (url, hits) = server(vec![
        ("429 Too Many Requests", "retry-after: 0\r\n", "slow down"),
        ("503 Service Unavailable", "", "busy"),
        ("200 OK", "", OK_BODY),
    ])
    .await;
    let mut stream = client(url).stream_chat(request()).await.unwrap();
    let mut text = String::new();
    while let Some(event) = stream.next().await {
        if let StreamEvent::TextDelta(t) = event.unwrap() {
            text.push_str(&t);
        }
    }
    assert_eq!(text, "hi");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn gives_up_after_the_retry_budget() {
    let (url, hits) = server(vec![("500 Internal Server Error", "", "boom"); 4]).await;
    let Err(err) = client(url).stream_chat(request()).await else {
        panic!("expected an error");
    };
    assert!(matches!(err, LlmError::Status { status: 500, .. }), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 4, "one try plus three retries");
}

#[tokio::test]
async fn auth_errors_are_not_retried_and_say_what_to_check() {
    let (url, hits) = server(vec![("401 Unauthorized", "", "bad key")]).await;
    let Err(err) = client(url).stream_chat(request()).await else {
        panic!("expected an error");
    };
    match err {
        LlmError::Status { status: 401, body } => assert!(body.contains("check the API key")),
        other => panic!("{other}"),
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn client_errors_are_not_retried() {
    let (url, hits) = server(vec![("400 Bad Request", "", "nope")]).await;
    assert!(client(url).stream_chat(request()).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
