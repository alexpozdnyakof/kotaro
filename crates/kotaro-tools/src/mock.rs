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
}

impl MockTool {
    pub fn new(name: impl Into<String>, response: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            response: Ok(response.into()),
            calls: Arc::default(),
            class: Class::Read,
        }
    }

    pub fn failing(name: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            response: Err(error.into()),
            calls: Arc::default(),
            class: Class::Read,
        }
    }

    /// The class the tool reports for every call (default `read`).
    pub fn with_class(mut self, class: Class) -> Self {
        self.class = class;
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

    fn assess(&self, _args: &Value) -> Assessment {
        Assessment::new(self.class, format!("mock {}", self.name))
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        self.calls.lock().unwrap().push(args);
        self.response.clone().map_err(ToolError::Failed)
    }
}
