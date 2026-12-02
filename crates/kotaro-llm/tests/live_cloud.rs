//! Smoke test against a real hosted API. Ignored by default because it needs a key and sends
//! one tiny request to a third party.
//!
//! ```text
//! KOTARO_LIVE_BASE_URL=https://api.x.ai/v1 KOTARO_LIVE_MODEL=grok-4 KOTARO_LIVE_API_KEY=... \
//!   cargo test -p kotaro-llm --test live_cloud -- --ignored --nocapture
//! ```

use futures::StreamExt;
use kotaro_llm::{
    ChatRequest, CompletionBuilder, LlmProvider, Message, OpenAiCompat, OpenAiConfig,
};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

#[tokio::test]
#[ignore = "needs KOTARO_LIVE_BASE_URL, KOTARO_LIVE_MODEL and KOTARO_LIVE_API_KEY"]
async fn hosted_api_streams_an_answer_with_usage() {
    let client = OpenAiCompat::new(OpenAiConfig {
        base_url: env("KOTARO_LIVE_BASE_URL"),
        model: env("KOTARO_LIVE_MODEL"),
        api_key: Some(env("KOTARO_LIVE_API_KEY")),
    });
    let mut stream = client
        .stream_chat(ChatRequest {
            messages: vec![Message::user("Reply with the single word: pong")],
            tools: vec![],
            temperature: Some(0.0),
        })
        .await
        .expect("request failed; check the key, model name and base URL");
    let mut builder = CompletionBuilder::default();
    while let Some(event) = stream.next().await {
        builder.push(event.expect("stream error"));
    }
    let done = builder.finish();
    println!("answer: {:?}, usage: {:?}", done.text, done.usage);
    assert!(done.text.to_lowercase().contains("pong"), "{:?}", done.text);
    assert!(done.usage.is_some(), "the API reports token usage");
}
