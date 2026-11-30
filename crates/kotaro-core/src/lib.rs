//! Agent core: the agent loop and the events it emits.

mod agent;
mod events;
mod gate;

pub use agent::{Agent, AgentConfig, AgentError};
pub use events::{AgentEvent, EventKind};
pub use gate::{AllowAll, ApprovalRequest, Approver, DenyAll, Gate};
