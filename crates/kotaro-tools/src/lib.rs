//! Tool trait, registry, built-in tools and mock tools.

pub mod builtin;
mod mock;
mod registry;

pub use mock::MockTool;
pub use registry::{Registry, Tool, ToolError};
