use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_security::{Assessment, Class};
use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("{0}")]
    Failed(String),
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;

    /// True when the output carries content from outside (files, network, command output),
    /// which must be treated as data and checked for prompt injection.
    fn untrusted(&self) -> bool {
        true
    }

    /// Judges what a call would do before it runs. Anything a tool does not classify itself
    /// is `active`: unknown means ask.
    fn assess(&self, args: &Value) -> Assessment {
        Assessment::new(Class::Active, format!("{} {}", self.spec().name, args))
    }

    /// True when several calls of this tool in one model turn may run at the same time.
    fn concurrent(&self) -> bool {
        false
    }

    async fn call(&self, args: Value) -> Result<String, ToolError>;
}

#[derive(Default, Clone)]
pub struct Registry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, tool: impl Tool + 'static) {
        self.tools.insert(tool.spec().name, Arc::new(tool));
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools.get(name).cloned()
    }

    /// A registry holding only the tools for which `keep` returns true.
    pub fn filtered(&self, keep: impl Fn(&str) -> bool) -> Registry {
        Registry {
            tools: self
                .tools
                .iter()
                .filter(|(name, _)| keep(name))
                .map(|(name, tool)| (name.clone(), tool.clone()))
                .collect(),
        }
    }

    pub fn names(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    pub fn specs(&self) -> Vec<ToolSpec> {
        self.tools.values().map(|t| t.spec()).collect()
    }
}
