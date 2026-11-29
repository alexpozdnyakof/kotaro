//! Tool trait, registry and mock tools. Built-in tools, the command classifier
//! and scope-guard arrive in milestone 3.

mod mock;
mod registry;

pub use mock::MockTool;
pub use registry::{Registry, Tool, ToolError};
