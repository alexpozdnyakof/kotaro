//! Live checks against a real container runtime. Ignored by default.
//!
//! Prerequisites: a running Docker-compatible runtime, `kotaro sandbox build`, and the proxy up
//! for a project whose scope contains `example.com`. Run with:
//!   KOTARO_SANDBOX_PROJECT=$HOME/some/project cargo test -p kotaro-tools --test sandbox_live -- --ignored --nocapture
//! The project must live under a directory the runtime can mount (for Colima, under $HOME).

use std::path::PathBuf;
use std::sync::Arc;

use kotaro_security::{PermissionsFile, Policy};
use kotaro_tools::Tool;
use kotaro_tools::builtin::{Run, Workspace};
use kotaro_tools::sandbox::{Profile, SandboxConfig};
use serde_json::json;

fn project() -> PathBuf {
    PathBuf::from(std::env::var("KOTARO_SANDBOX_PROJECT").expect("set KOTARO_SANDBOX_PROJECT"))
}

fn run_tool(profile: Profile) -> Run {
    let cfg = SandboxConfig {
        enabled: true,
        profile,
        ..Default::default()
    };
    let ws = Workspace::new(
        project(),
        Arc::new(Policy::new(PermissionsFile::default(), None)),
    )
    .with_sandbox(cfg);
    Run::new(ws)
}

async fn sh(tool: &Run, cmd: &str) -> Result<String, String> {
    tool.call(json!({"command": cmd, "timeout_secs": 60}))
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
#[ignore = "needs a running container runtime"]
async fn the_sandbox_enforces_isolation() {
    let tool = run_tool(Profile::Workspace);

    // The project is mounted and runs as an unprivileged user.
    assert!(
        sh(&tool, "cat f.txt")
            .await
            .unwrap()
            .contains("hello from project")
    );
    assert_eq!(sh(&tool, "id -u").await.unwrap().trim(), "1000");

    // The rootfs is read-only, but the project and /tmp are writable.
    assert!(sh(&tool, "touch /etc/pwned").await.is_err());
    assert!(
        sh(&tool, "touch written-by-sandbox && rm written-by-sandbox")
            .await
            .is_ok()
    );
    assert!(sh(&tool, "touch /tmp/x").await.is_ok());

    // The agent's configuration is masked and cannot be written.
    let listing = sh(&tool, "ls -A .kotaro | wc -l").await.unwrap();
    assert_eq!(
        listing.trim(),
        "0",
        "scope.yaml must not be visible: {listing}"
    );
    assert!(
        sh(&tool, "echo x > .kotaro/permissions.yaml")
            .await
            .is_err()
    );

    // No capabilities.
    let caps = sh(&tool, "grep CapEff /proc/self/status").await.unwrap();
    assert!(caps.contains("0000000000000000"), "{caps}");

    // Network: nothing leaves except through the proxy.
    let direct = sh(
        &tool,
        "curl -sS --noproxy '*' -m 8 https://example.com -o /dev/null",
    )
    .await;
    assert!(direct.is_err(), "direct connections must fail: {direct:?}");
    let denied = sh(
        &tool,
        "curl -sS -m 15 -o /dev/null -w '%{http_code}' https://evil.org",
    )
    .await;
    assert!(
        denied.is_err(),
        "out-of-scope host must be refused by the proxy: {denied:?}"
    );
    // Plain HTTP to the cloud metadata address: the proxy answers 403 and never connects.
    let metadata = sh(
        &tool,
        "curl -sS -m 8 -o /dev/null -w '%{http_code}' http://169.254.169.254/",
    )
    .await;
    assert_eq!(
        metadata.as_deref(),
        Ok("403"),
        "cloud metadata must be refused: {metadata:?}"
    );
    let allowed = sh(
        &tool,
        "curl -sS -m 30 -o /dev/null -w '%{http_code}' https://example.com",
    )
    .await;
    assert_eq!(
        allowed.as_deref(),
        Ok("200"),
        "in-scope host must work: {allowed:?}"
    );

    // SOCKS5 with a real client. `ALL_PROXY` is socks5h://, so curl hands the name to the proxy.
    let socks_allowed = sh(
        &tool,
        "curl -sS -m 30 --noproxy '' -x \"$ALL_PROXY\" -o /dev/null -w '%{http_code}' https://example.com",
    )
    .await;
    assert_eq!(
        socks_allowed.as_deref(),
        Ok("200"),
        "in-scope host over SOCKS5: {socks_allowed:?}"
    );
    let socks_denied = sh(
        &tool,
        "curl -sS -m 15 -x \"$ALL_PROXY\" -o /dev/null https://evil.org",
    )
    .await;
    assert!(
        socks_denied.is_err(),
        "out-of-scope host over SOCKS5 must be refused: {socks_denied:?}"
    );
    let socks_metadata = sh(
        &tool,
        "curl -sS -m 8 -x \"$ALL_PROXY\" -o /dev/null http://169.254.169.254/",
    )
    .await;
    assert!(
        socks_metadata.is_err(),
        "cloud metadata over SOCKS5 must be refused: {socks_metadata:?}"
    );
}

#[tokio::test]
#[ignore = "needs a running container runtime"]
async fn read_only_and_strict_profiles() {
    let ro = run_tool(Profile::ReadOnly);
    assert!(sh(&ro, "cat f.txt").await.is_ok());
    assert!(sh(&ro, "touch nope").await.is_err(), "project is read-only");

    let strict = run_tool(Profile::Strict);
    assert!(sh(&strict, "cat f.txt").await.is_ok());
    let net = sh(&strict, "curl -sS -m 8 https://example.com -o /dev/null").await;
    assert!(net.is_err(), "strict has no network at all");
}
