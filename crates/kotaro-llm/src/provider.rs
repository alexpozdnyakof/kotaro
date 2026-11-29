use std::pin::Pin;

use async_trait::async_trait;
use futures::Stream;

use crate::{ChatRequest, LlmError, StreamEvent};

pub type EventStream = Pin<Box<dyn Stream<Item = Result<StreamEvent, LlmError>> + Send>>;

/// A chat backend. One instance is bound to one model (a role such as Main or Aux).
#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn stream_chat(&self, req: ChatRequest) -> Result<EventStream, LlmError>;
}
