use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_security::{Assessment, Class};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{Workspace, limit_output};
use crate::sandbox::{SandboxConfig, container_name};
use crate::{Tool, ToolError};

const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 600;
/// Per-stream capture limit, so a runaway command cannot fill memory.
/// Largest output `run` returns; the agent shrinks it further for the model.
const RUN_MAX_BYTES: usize = 256 * 1024;
const CAPTURE_BYTES: u64 = 4 * 1024 * 1024;

/// Runs a shell command in the project directory.
///
/// NOTE: this executes on the host. Isolation of untrusted code (drainers, downloaded
/// scripts) is the job of the sandbox, which is a separate step; until it exists, the
/// classifier, the scope-guard and the approval prompt are the only barriers.
pub struct Run(Workspace);

impl Run {
    pub fn new(ws: Workspace) -> Self {
        Self(ws)
    }

    /// The sandbox config if this call should run in the container.
    fn sandboxed(&self, args: &Value) -> Option<&SandboxConfig> {
        let on_host = args["on_host"].as_bool().unwrap_or(false);
        self.0.sandbox.as_deref().filter(|c| c.enabled && !on_host)
    }
}

#[async_trait]
impl Tool for Run {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "run".into(),
            description: "Run a shell command (sh -c) in the project directory and return its output and exit code. Commands are classified; risky ones need the user's approval and out-of-scope targets are refused.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout_secs": {"type": "integer", "description": "Default 120, maximum 600."},
                    "on_host": {"type": "boolean", "description": "Run on the host instead of in the sandbox. Needs approval; use only for tools that cannot work in the sandbox (raw sockets)."}
                },
                "required": ["command"]
            }),
        }
    }

    fn assess(&self, args: &Value) -> Assessment {
        let mut a = self
            .0
            .policy
            .assess_command(args["command"].as_str().unwrap_or(""));
        if self.sandboxed(args).is_none() && self.0.sandbox.as_ref().is_some_and(|s| s.enabled) {
            // The caller asked to leave the sandbox: that is never silent.
            a.class = a.class.max(Class::Active);
            a.note = Some("runs on the host, outside the sandbox".into());
        }
        a
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let command = args["command"]
            .as_str()
            .ok_or_else(|| ToolError::Failed("missing string argument `command`".into()))?;
        let timeout = Duration::from_secs(
            args["timeout_secs"]
                .as_u64()
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS),
        );

        let sandbox = self.sandboxed(&args);
        let container = sandbox.map(|_| container_name());
        let mut cmd = match (sandbox, &container) {
            (Some(cfg), Some(name)) => {
                let mut c = Command::new(&cfg.docker);
                c.args(cfg.run_args(&self.0.root, name, command));
                c
            }
            _ => {
                let mut c = Command::new("sh");
                c.arg("-c").arg(command).current_dir(&self.0.root);
                c
            }
        };
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0)
            .spawn()
            .map_err(|e| match sandbox {
                Some(cfg) => ToolError::Failed(format!(
                    "the sandbox is enabled but `{}` could not start: {e}. Install a Docker-compatible runtime or set `enabled: false` in sandbox.yaml.",
                    cfg.docker
                )),
                None => ToolError::Failed(format!("failed to start: {e}")),
            })?;

        let pgid = child.id();
        let stdout = child.stdout.take().expect("piped");
        let stderr = child.stderr.take().expect("piped");
        let read = async {
            let (a, b) = tokio::join!(read_capped(stdout), read_capped(stderr));
            Ok::<_, std::io::Error>((a?, b?))
        };

        let outcome = tokio::time::timeout(timeout, async {
            let io = read.await;
            let status = child.wait().await;
            (io, status)
        })
        .await;

        let ((out, err), status) = match outcome {
            Ok((Ok(streams), Ok(status))) => (streams, status),
            Ok((Err(e), _)) | Ok((_, Err(e))) => {
                return Err(ToolError::Failed(format!("I/O error: {e}")));
            }
            Err(_) => {
                // The container outlives the docker client, so stop it by name.
                if let (Some(cfg), Some(name)) = (sandbox, &container) {
                    let _ = std::process::Command::new(&cfg.docker)
                        .args(cfg.kill_args(name))
                        .output();
                }
                // Kill the whole process group, not just `sh`, or its children outlive us.
                if let Some(pgid) = pgid {
                    // SAFETY: plain syscall with integer arguments.
                    unsafe { libc::kill(-(pgid as i32), libc::SIGKILL) };
                }
                return Err(ToolError::Failed(format!(
                    "timed out after {}s and was killed",
                    timeout.as_secs()
                )));
            }
        };

        let mut text = String::from_utf8_lossy(&out).into_owned();
        let err = String::from_utf8_lossy(&err);
        if !err.trim().is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str("[stderr]\n");
            text.push_str(&err);
        }
        let mut text = limit_output(&text, RUN_MAX_BYTES);
        if sandbox.is_some() && !status.success() {
            if err.contains("Cannot connect to the Docker daemon") {
                text.push_str("\n[the container runtime is not running; start it, then run `kotaro sandbox up`]");
            }
            if err.contains("Unable to find image") {
                text.push_str("\n[the sandbox image is missing; run `kotaro sandbox build`]");
            }
        }
        if status.success() {
            if text.is_empty() {
                text.push_str("[no output]");
            }
            Ok(text)
        } else {
            let code = status
                .code()
                .map_or("signal".to_string(), |c| c.to_string());
            Err(ToolError::Failed(format!("{text}\n[exit code: {code}]")))
        }
    }
}

/// Reads a stream to the end but keeps only the first `CAPTURE_BYTES`. The rest is drained and
/// dropped so the child never blocks on a full pipe.
async fn read_capped(mut reader: impl AsyncReadExt + Unpin) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(kept);
        }
        let room = (CAPTURE_BYTES as usize).saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..n.min(room)]);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::sandbox::SandboxConfig;
    use kotaro_security::{Class, Decision, PermissionsFile, Policy};

    use super::*;

    fn run(dir: &std::path::Path) -> Run {
        Run::new(Workspace::new(
            dir,
            Arc::new(Policy::new(PermissionsFile::default(), None)),
        ))
    }

    #[tokio::test]
    async fn captures_stdout_and_runs_in_the_project_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("marker.txt"), "x").unwrap();
        let out = run(dir.path())
            .call(json!({"command": "ls; echo done"}))
            .await
            .unwrap();
        assert!(out.contains("marker.txt") && out.contains("done"), "{out}");
    }

    #[tokio::test]
    async fn stderr_is_labelled_and_nonzero_exit_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = run(dir.path())
            .call(json!({"command": "echo out; echo oops >&2; exit 3"}))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("out") && err.contains("[stderr]\noops") && err.contains("[exit code: 3]"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn timeouts_kill_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let started = std::time::Instant::now();
        let err = run(dir.path())
            .call(json!({"command": "sleep 30", "timeout_secs": 1}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn timeouts_also_kill_grandchildren() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("alive");
        let cmd = format!("(sleep 2; touch {}) & wait", marker.display());
        let err = run(dir.path())
            .call(json!({"command": cmd, "timeout_secs": 1}))
            .await;
        assert!(err.is_err());
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(!marker.exists(), "background child survived the timeout");
    }

    #[tokio::test]
    async fn huge_output_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let out = run(dir.path())
            .call(json!({"command": "yes line | head -c 2000000"}))
            .await
            .unwrap();
        assert!(out.len() < RUN_MAX_BYTES + 100);
        assert!(out.contains("bytes omitted"));
    }

    #[test]
    fn assess_goes_through_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let r = run(dir.path());
        let a = r.assess(&json!({"command": "rm -rf build"}));
        assert_eq!(a.class, Class::Destructive);
        assert!(matches!(r.0.policy.decide(&a), Decision::Ask { .. }));
        assert_eq!(
            r.0.policy.decide(&r.assess(&json!({"command": "ls"}))),
            Decision::Allow
        );
    }

    /// A stand-in for `docker`: logs its arguments and, for `run`, executes the final
    /// argument (the command) locally, as the container's `sh -c` would.
    fn fake_docker(dir: &std::path::Path) -> (String, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let log = dir.join("docker.log");
        let script = dir.join("fake-docker");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> {log}\ncase \"$1\" in run) for a; do last=\"$a\"; done; exec sh -c \"$last\";; *) exit 0;; esac\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        (script.display().to_string(), log)
    }

    fn sandboxed_run(dir: &std::path::Path, docker: &str, enabled: bool) -> Run {
        let cfg = SandboxConfig {
            enabled,
            docker: docker.into(),
            ..Default::default()
        };
        Run::new(
            Workspace::new(dir, Arc::new(Policy::new(PermissionsFile::default(), None)))
                .with_sandbox(cfg),
        )
    }

    #[tokio::test]
    async fn sandboxed_commands_go_through_docker_with_the_lockdown_flags() {
        let dir = tempfile::tempdir().unwrap();
        let (docker, log) = fake_docker(dir.path());
        let out = sandboxed_run(dir.path(), &docker, true)
            .call(json!({"command": "echo inside"}))
            .await
            .unwrap();
        assert_eq!(out.trim(), "inside");
        let logged = std::fs::read_to_string(log).unwrap();
        for flag in [
            "--cap-drop=ALL",
            "--read-only",
            "--network=kotaro-internal",
            "HTTPS_PROXY=http://kotaro-egress:3128",
            "echo inside",
        ] {
            assert!(logged.contains(flag), "missing {flag}: {logged}");
        }
    }

    #[tokio::test]
    async fn a_disabled_sandbox_runs_on_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let (docker, log) = fake_docker(dir.path());
        sandboxed_run(dir.path(), &docker, false)
            .call(json!({"command": "echo hi"}))
            .await
            .unwrap();
        assert!(
            !log.exists(),
            "docker must not be called when the sandbox is off"
        );
    }

    #[tokio::test]
    async fn a_missing_runtime_is_an_error_not_a_silent_host_run() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran-on-host");
        let cmd = format!("touch {}", marker.display());
        let err = sandboxed_run(dir.path(), "/no/such/docker", true)
            .call(json!({"command": cmd}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("sandbox is enabled"), "{err}");
        assert!(
            !marker.exists(),
            "must not fall back to running on the host"
        );
    }

    #[tokio::test]
    async fn timeouts_kill_the_container_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let (docker, log) = fake_docker(dir.path());
        let err = sandboxed_run(dir.path(), &docker, true)
            .call(json!({"command": "sleep 30", "timeout_secs": 1}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"));
        let logged = std::fs::read_to_string(log).unwrap();
        assert!(
            logged.lines().any(|l| l.starts_with("kill kotaro-run-")),
            "{logged}"
        );
    }

    #[test]
    fn leaving_the_sandbox_needs_approval() {
        let dir = tempfile::tempdir().unwrap();
        let r = sandboxed_run(dir.path(), "docker", true);
        let policy = r.0.policy.clone();
        assert_eq!(
            policy.decide(&r.assess(&json!({"command": "ls"}))),
            Decision::Allow
        );
        let host = r.assess(&json!({"command": "ls", "on_host": true}));
        assert!(matches!(policy.decide(&host), Decision::Ask { .. }));
        assert!(host.note.unwrap().contains("outside the sandbox"));
        // With the sandbox off, on_host changes nothing.
        let off = sandboxed_run(dir.path(), "docker", false);
        assert_eq!(
            policy.decide(&off.assess(&json!({"command": "ls", "on_host": true}))),
            Decision::Allow
        );
    }
}
