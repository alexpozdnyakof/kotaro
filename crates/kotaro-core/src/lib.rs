//! Agent core: the agent loop and the events it emits.

mod agent;
mod context;
mod events;
mod gate;
pub mod session;
pub mod subagent;

pub use agent::{Agent, AgentConfig, AgentError};
pub use context::ContextConfig;
pub use events::{AgentEvent, EventKind};
pub use gate::{AllowAll, ApprovalRequest, Approver, DenyAll, Gate};
