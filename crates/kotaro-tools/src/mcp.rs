//! MCP servers as agent tools. Instead of registering every remote tool (which would put all
//! their schemas into every prompt), two meta tools are exposed: `mcp_tools` shows the schemas
//! of one server on demand and `mcp_call` calls a tool. The prompt only lists names.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_mcp::{McpClient, McpTool};
use kotaro_security::{Assessment, Class, ConfigError, read_yaml};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Registry, Tool, ToolError};

/// Replaces `${NAME}` with the value of that environment variable, so that tokens can stay out
/// of config files. An unset variable is an error rather than an empty string.
pub fn expand_env(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("unterminated `${{` in `{text}`"))?;
        let name = &after[..end];
        let value = env(name)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("environment variable {name} is not set"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Stdio server: program and arguments.
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Streamable-HTTP server.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Class of this server's tools unless overridden below. Unspecified means `active`
    /// (ask first), like any unknown action.
    #[serde(default)]
    pub class: Option<Class>,
    #[serde(default)]
    pub tools: BTreeMap<String, Class>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
}

/// Loads `mcp.yaml` from the global and project directories; the project wins per server.
pub fn load_config(
    global: Option<&Path>,
    project: Option<&Path>,
) -> Result<McpConfig, ConfigError> {
    let mut merged = McpConfig::default();
    for dir in [global, project].into_iter().flatten() {
        if let Some(layer) = read_yaml::<McpConfig>(&dir.join("mcp.yaml"))? {
            merged.servers.extend(layer.servers);
        }
    }
    Ok(merged)
}

struct Server {
    client: McpClient,
    tools: Vec<McpTool>,
    config: ServerConfig,
}

impl Server {
    fn class_of(&self, tool: &str) -> Class {
        self.config
            .tools
            .get(tool)
            .copied()
            .or(self.config.class)
            .unwrap_or(Class::Active)
    }
}

#[derive(Default)]
pub struct McpServers {
    servers: BTreeMap<String, Server>,
}

impl McpServers {
    /// Connects to every configured server. Servers that fail are reported, not fatal.
    pub async fn connect(config: &McpConfig) -> (Arc<Self>, Vec<String>) {
        let mut servers = BTreeMap::new();
        let mut problems = Vec::new();
        for (name, cfg) in &config.servers {
            let timeout = Duration::from_secs(cfg.timeout_secs.unwrap_or(30));
            let client = match (&cfg.url, cfg.command.is_empty()) {
                (Some(url), _) => {
                    let headers: Result<Vec<_>, String> = cfg
                        .headers
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), expand_env(v, &|n| std::env::var(n).ok())?)))
                        .collect();
                    match headers {
                        Ok(headers) => McpClient::connect_http(url, &headers, timeout).await,
                        Err(e) => {
                            problems.push(format!("mcp server `{name}`: {e}"));
                            continue;
                        }
                    }
                }
                (None, false) => {
                    let env: Result<Vec<_>, String> = cfg
                        .env
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), expand_env(v, &|n| std::env::var(n).ok())?)))
                        .collect();
                    match env {
                        Ok(env) => McpClient::connect_stdio(&cfg.command, &env, timeout).await,
                        Err(e) => {
                            problems.push(format!("mcp server `{name}`: {e}"));
                            continue;
                        }
                    }
                }
                (None, true) => {
                    problems.push(format!(
                        "mcp server `{name}`: set either `command` or `url`"
                    ));
                    continue;
                }
            };
            let tools = match client {
                Ok(c) => c.list_tools().await.map(|t| (c, t)),
                Err(e) => Err(e),
            };
            match tools {
                Ok((client, tools)) => {
                    servers.insert(
                        name.clone(),
                        Server {
                            client,
                            tools,
                            config: cfg.clone(),
                        },
                    );
                }
                Err(e) => problems.push(format!("mcp server `{name}`: {e}")),
            }
        }
        (Arc::new(Self { servers }), problems)
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    /// One short line per server for the system prompt: names only, schemas stay lazy.
    pub fn prompt_section(&self) -> String {
        if self.servers.is_empty() {
            return String::new();
        }
        let mut out = String::from(
            "# MCP servers\nExternal knowledge and tools. Use mcp_tools to see a server's tool schemas, then mcp_call to use one.\n",
        );
        for (name, s) in &self.servers {
            let names: Vec<&str> = s.tools.iter().map(|t| t.name.as_str()).collect();
            out.push_str(&format!("- {name}: {}\n", names.join(", ")));
        }
        out
    }

    pub fn register(self: &Arc<Self>, registry: &mut Registry) {
        if self.servers.is_empty() {
            return;
        }
        registry.register(McpToolsTool(self.clone()));
        registry.register(McpCall(self.clone()));
    }
}

fn fail(msg: impl Into<String>) -> ToolError {
    ToolError::Failed(msg.into())
}

struct McpToolsTool(Arc<McpServers>);

#[async_trait]
impl Tool for McpToolsTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "mcp_tools".into(),
            description: "Show the tools of an MCP server with descriptions and argument schemas."
                .into(),
            parameters: json!({"type":"object","properties":{"server":{"type":"string"}},"required":["server"]}),
        }
    }

    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, _: &Value) -> Assessment {
        Assessment::new(Class::Read, "mcp_tools")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let name = args["server"]
            .as_str()
            .ok_or_else(|| fail("missing `server`"))?;
        let server = self.0.servers.get(name).ok_or_else(|| {
            fail(format!(
                "no server `{name}`. Available: {}",
                self.0
                    .servers
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        Ok(server
            .tools
            .iter()
            .map(|t| format!("{}: {}\nschema: {}", t.name, t.description, t.input_schema))
            .collect::<Vec<_>>()
            .join("\n\n"))
    }
}

struct McpCall(Arc<McpServers>);

#[async_trait]
impl Tool for McpCall {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "mcp_call".into(),
            description:
                "Call a tool of an MCP server. Check its schema with mcp_tools first if unsure."
                    .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "server": {"type": "string"},
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"}
                },
                "required": ["server", "tool"]
            }),
        }
    }

    fn assess(&self, args: &Value) -> Assessment {
        let (server, tool) = (
            args["server"].as_str().unwrap_or(""),
            args["tool"].as_str().unwrap_or(""),
        );
        let class = self
            .0
            .servers
            .get(server)
            .map_or(Class::Active, |s| s.class_of(tool));
        Assessment::new(class, format!("mcp {server}.{tool} {}", args["arguments"]))
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let (server, tool) = (
            args["server"]
                .as_str()
                .ok_or_else(|| fail("missing `server`"))?,
            args["tool"]
                .as_str()
                .ok_or_else(|| fail("missing `tool`"))?,
        );
        let s = self
            .0
            .servers
            .get(server)
            .ok_or_else(|| fail(format!("no server `{server}`")))?;
        if !s.tools.iter().any(|t| t.name == tool) {
            let known: Vec<&str> = s.tools.iter().map(|t| t.name.as_str()).collect();
            return Err(fail(format!(
                "`{server}` has no tool `{tool}`. It has: {}",
                known.join(", ")
            )));
        }
        let arguments = if args["arguments"].is_null() {
            json!({})
        } else {
            args["arguments"].clone()
        };
        let out = s
            .client
            .call_tool(tool, arguments)
            .await
            .map_err(|e| fail(e.to_string()))?;
        if out.is_error {
            Err(ToolError::Failed(out.text))
        } else {
            Ok(out.text)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn env_references_are_expanded_and_unset_ones_are_errors() {
        let env = |n: &str| (n == "TOKEN").then(|| "s3cret".to_string());
        assert_eq!(expand_env("plain", &env).unwrap(), "plain");
        assert_eq!(
            expand_env("Bearer ${TOKEN}!", &env).unwrap(),
            "Bearer s3cret!"
        );
        assert!(
            expand_env("${NOPE}", &env)
                .unwrap_err()
                .contains("NOPE is not set")
        );
        assert!(expand_env("${TOKEN", &env).is_err());
    }

    use kotaro_security::{Decision, PermissionsFile, Policy};

    use super::*;

    fn mock_config(class: Option<Class>) -> McpConfig {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../kotaro-mcp/tests/fixtures/mock_server.py"
        );
        let mut cfg = ServerConfig {
            command: vec!["python3".into(), script.into()],
            class,
            ..Default::default()
        };
        cfg.tools.insert("echo".into(), Class::Read);
        McpConfig {
            servers: [("threat-intel".to_string(), cfg)].into(),
        }
    }

    async fn connect(class: Option<Class>) -> Arc<McpServers> {
        let (servers, problems) = McpServers::connect(&mock_config(class)).await;
        assert!(problems.is_empty(), "{problems:?}");
        servers
    }

    fn registry(servers: &Arc<McpServers>) -> Registry {
        let mut r = Registry::new();
        servers.register(&mut r);
        r
    }

    #[tokio::test]
    async fn the_prompt_lists_names_only_and_schemas_are_lazy() {
        let servers = connect(None).await;
        let section = servers.prompt_section();
        assert!(
            section.contains("- threat-intel: echo, fail, lookup_address"),
            "{section}"
        );
        assert!(!section.contains("inputSchema") && !section.contains("scam database"));

        let tools = registry(&servers).get("mcp_tools").unwrap();
        let out = tools.call(json!({"server": "threat-intel"})).await.unwrap();
        assert!(
            out.contains("lookup_address: Look up an address in the scam database")
                && out.contains("\"required\""),
            "{out}"
        );
        assert!(
            tools
                .call(json!({"server": "nope"}))
                .await
                .unwrap_err()
                .to_string()
                .contains("threat-intel")
        );
    }

    #[tokio::test]
    async fn calls_go_through_and_failures_become_errors() {
        let servers = connect(Some(Class::Read)).await;
        let call = registry(&servers).get("mcp_call").unwrap();
        let out = call.call(json!({"server": "threat-intel", "tool": "lookup_address", "arguments": {"address": "0xDEAD"}})).await.unwrap();
        assert!(out.contains("KNOWN DRAINER"), "{out}");
        assert_eq!(
            call.call(json!({"server": "threat-intel", "tool": "fail"}))
                .await
                .unwrap_err()
                .to_string(),
            "boom"
        );
        let err = call
            .call(json!({"server": "threat-intel", "tool": "ghost"}))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("no tool `ghost`") && err.contains("echo"),
            "{err}"
        );
        assert!(
            call.call(json!({"server": "x", "tool": "y"}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn classes_come_from_config_and_default_to_active() {
        let policy = Policy::new(PermissionsFile::default(), None);
        let decide = |servers: &Arc<McpServers>, tool: &str| {
            let call = registry(servers).get("mcp_call").unwrap();
            policy.decide(&call.assess(&json!({"server": "threat-intel", "tool": tool})))
        };
        let unconfigured = connect(None).await;
        assert!(
            matches!(
                decide(&unconfigured, "lookup_address"),
                Decision::Ask { .. }
            ),
            "unknown means ask"
        );
        assert_eq!(
            decide(&unconfigured, "echo"),
            Decision::Allow,
            "per-tool override"
        );
        let trusted = connect(Some(Class::Read)).await;
        assert_eq!(decide(&trusted, "lookup_address"), Decision::Allow);
    }

    #[tokio::test]
    async fn broken_servers_are_reported_not_fatal() {
        let mut cfg = mock_config(None);
        cfg.servers.insert(
            "broken".into(),
            ServerConfig {
                command: vec!["/no/such/binary".into()],
                ..Default::default()
            },
        );
        cfg.servers.insert("empty".into(), ServerConfig::default());
        let (servers, problems) = McpServers::connect(&cfg).await;
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(!servers.is_empty(), "the healthy server still works");
    }

    #[test]
    fn no_servers_means_no_tools_and_no_prompt() {
        let servers = Arc::new(McpServers::default());
        assert!(servers.prompt_section().is_empty());
        assert!(registry(&servers).specs().is_empty());
    }

    #[test]
    fn config_layers_merge_by_server_name_and_reject_typos() {
        let g = tempfile::tempdir().unwrap();
        let p = tempfile::tempdir().unwrap();
        std::fs::write(
            g.path().join("mcp.yaml"),
            "servers:\n  a: {command: [x]}\n  b: {command: [y]}\n",
        )
        .unwrap();
        std::fs::write(
            p.path().join("mcp.yaml"),
            "servers:\n  b: {command: [z], class: read}\n",
        )
        .unwrap();
        let cfg = load_config(Some(g.path()), Some(p.path())).unwrap();
        assert_eq!(cfg.servers.len(), 2);
        assert_eq!(cfg.servers["b"].command, vec!["z"]);
        assert_eq!(cfg.servers["b"].class, Some(Class::Read));

        std::fs::write(p.path().join("mcp.yaml"), "servers:\n  b: {comand: [z]}\n").unwrap();
        assert!(load_config(None, Some(p.path())).is_err());
    }
}
