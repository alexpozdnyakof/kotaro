use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use kotaro_egress::Egress;
use kotaro_security::{Journal, Redactor, Scope, read_yaml};
use tokio::net::TcpListener;

/// Scope-enforcing egress proxy (HTTP CONNECT, plain HTTP and SOCKS5 on one port).
#[derive(Parser)]
#[command(name = "kotaro-egress", version)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:3128")]
    listen: String,
    /// Path to scope.yaml. Without scope entries everything is refused.
    #[arg(long)]
    scope: PathBuf,
    /// Journal file for every allow/deny decision.
    #[arg(long)]
    journal: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let scope: Scope = read_yaml(&args.scope)
        .with_context(|| format!("reading {}", args.scope.display()))?
        .unwrap_or_default();
    let journal = match &args.journal {
        Some(p) => Some(Arc::new(
            Journal::open(p, Redactor::default()).context("opening the journal")?,
        )),
        None => None,
    };
    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    eprintln!(
        "kotaro-egress listening on {} ({} scope entries)",
        args.listen,
        scope.domains.len() + scope.ips.len()
    );
    Arc::new(Egress::new(scope, journal)).serve(listener).await;
    Ok(())
}
