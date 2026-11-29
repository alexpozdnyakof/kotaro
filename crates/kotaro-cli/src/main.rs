use std::io::Write;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use kotaro_core::{Agent, AgentConfig, EventKind};
use kotaro_llm::{OpenAiCompat, OpenAiConfig};
use kotaro_tools::Registry;
use tokio::sync::mpsc::unbounded_channel;

#[derive(Parser)]
#[command(name = "kotaro", version, about = "Local AI agent for security research")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a task headlessly and print the result.
    Run {
        task: String,
        /// OpenAI-compatible endpoint, including the /v1 prefix.
        #[arg(long, env = "KOTARO_BASE_URL", default_value = "http://127.0.0.1:11434/v1")]
        base_url: String,
        #[arg(long, env = "KOTARO_MODEL")]
        model: String,
        #[arg(long, env = "KOTARO_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value_t = 20)]
        max_steps: usize,
        #[arg(long)]
        system: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Run { task, base_url, model, api_key, max_steps, system } => {
            let provider = Arc::new(OpenAiCompat::new(OpenAiConfig { base_url, model, api_key }));
            let (tx, mut rx) = unbounded_channel();
            let config = AgentConfig {
                system_prompt: system.unwrap_or_default(),
                max_steps,
                ..Default::default()
            };
            let agent = Agent::new(provider, Registry::new(), config, tx);

            let printer = tokio::spawn(async move {
                while let Some(event) = rx.recv().await {
                    match event.kind {
                        EventKind::AssistantDelta(t) => {
                            print!("{t}");
                            let _ = std::io::stdout().flush();
                        }
                        EventKind::ToolCall { name, arguments, .. } => {
                            eprintln!("\n[tool] {name} {arguments}")
                        }
                        EventKind::ToolResult { name, is_error, .. } => {
                            eprintln!("[tool result] {name}{}", if is_error { " (error)" } else { "" })
                        }
                        EventKind::Finished { .. } => println!(),
                        _ => {}
                    }
                }
            });

            let result = agent.run(&mut Vec::new(), &task).await;
            drop(agent);
            printer.await?;
            result?;
        }
    }
    Ok(())
}
