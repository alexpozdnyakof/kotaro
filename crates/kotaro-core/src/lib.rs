//! Agent core: the agent loop and the events it emits.

mod agent;
mod events;

pub use agent::{Agent, AgentConfig, AgentError};
pub use events::{AgentEvent, EventKind};
