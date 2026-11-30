//! Project memory: a SQLite database with the plan, structured findings and full-text search.

mod plan;
mod store;

pub use plan::{NewTask, PlanTask, Status};
pub use store::{Finding, Hit, Memory, MemoryError, NewFinding};
