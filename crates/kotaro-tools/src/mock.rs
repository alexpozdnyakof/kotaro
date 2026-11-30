use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_security::{Assessment, Class};
use serde_json::{Value, json};

use crate::{Tool, ToolError};

/// A tool that returns a fixed response and records every call it gets.
#[derive(Clone)]
pub struct MockTool {
    name: String,
    response: Result<String, String>,
    calls: Arc<Mutex<Vec<Value>>>,
    class: Class,
    untrusted: bool,
}

impl MockTool {
    pub fn new(name: impl Into<String>, response: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            response: Ok(response.into()),
            calls: Arc::default(),
            class: Class::Read,
            untrusted: false,
        }
    }

    pub fn failing(name: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            response: Err(error.into()),
            calls: Arc::default(),
            class: Class::Read,
            untrusted: false,
        }
    }

    /// The class the tool reports for every call (default `read`).
    pub fn with_class(mut self, class: Class) -> Self {
        self.class = class;
        self
    }

    /// Marks the output as coming from outside, so it is wrapped and scanned for injections.
    pub fn untrusted(mut self) -> Self {
        self.untrusted = true;
        self
    }

    pub fn calls(&self) -> Vec<Value> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Tool for MockTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.name.clone(),
            description: format!("mock tool {}", self.name),
            parameters: json!({ "type": "object" }),
        }
    }

    fn untrusted(&self) -> bool {
        self.untrusted
    }

    fn assess(&self, _args: &Value) -> Assessment {
        Assessment::new(self.class, format!("mock {}", self.name))
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        self.calls.lock().unwrap().push(args);
        self.response.clone().map_err(ToolError::Failed)
    }
}
