//! LLM layer: provider trait, OpenAI-compatible client, replay provider,
//! tolerant tool-call parsing and token estimation.

mod error;
mod openai;
mod provider;
mod replay;
pub mod tokens;
pub mod toolcall;
mod types;

pub use error::LlmError;
pub use openai::{OpenAiCompat, OpenAiConfig, RetryPolicy};
pub use provider::{EventStream, LlmProvider};
pub use replay::ReplayProvider;
pub use types::{
    ChatRequest, Completion, CompletionBuilder, Message, Role, StreamEvent, ToolCall, ToolSpec,
    Usage,
};
