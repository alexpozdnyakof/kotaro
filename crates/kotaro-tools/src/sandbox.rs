//! Container sandbox for untrusted work. The container sits on an `--internal` Docker network
//! whose only other member is the `kotaro-egress` proxy, so scope is enforced outside the code
//! that runs inside.

use std::path::{Path, PathBuf};

use kotaro_security::{ConfigError, read_yaml};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Project mounted read-write, network through the proxy.
    #[default]
    Workspace,
    /// Project mounted read-only, network through the proxy.
    ReadOnly,
    /// Project mounted read-only, no network at all.
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    pub enabled: bool,
    pub profile: Profile,
    pub image: String,
    pub network: String,
    pub proxy_container: String,
    pub proxy_port: u16,
    pub memory: String,
    pub cpus: String,
    pub pids_limit: u32,
    /// The container runtime CLI. Anything Docker-compatible works (Colima, OrbStack, Podman).
    pub docker: String,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            profile: Profile::Workspace,
            image: "kotaro-sandbox:latest".into(),
            network: "kotaro-internal".into(),
            proxy_container: "kotaro-egress".into(),
            proxy_port: 3128,
            memory: "2g".into(),
            cpus: "2".into(),
            pids_limit: 256,
            docker: "docker".into(),
        }
    }
}

/// Loads `sandbox.yaml`; the project layer replaces the global one as a whole, because a
/// half-merged isolation setup is worse than either.
pub fn load_config(
    global: Option<&Path>,
    project: Option<&Path>,
) -> Result<SandboxConfig, ConfigError> {
    let mut cfg = SandboxConfig::default();
    for dir in [global, project].into_iter().flatten() {
        if let Some(layer) = read_yaml::<SandboxConfig>(&dir.join("sandbox.yaml"))? {
            cfg = layer;
        }
    }
    Ok(cfg)
}

impl SandboxConfig {
    fn proxy_url(&self) -> String {
        format!("http://{}:{}", self.proxy_container, self.proxy_port)
    }

    /// Arguments for `docker run` that execute `command` in a throwaway container.
    /// `name` lets the caller kill the container on timeout.
    pub fn run_args(&self, root: &Path, name: &str, command: &str) -> Vec<String> {
        let s = |x: &str| x.to_string();
        let mut a = vec![
            s("run"),
            s("--rm"),
            s("--name"),
            name.to_string(),
            s("--cap-drop=ALL"),
            s("--security-opt=no-new-privileges"),
            format!("--pids-limit={}", self.pids_limit),
            format!("--memory={}", self.memory),
            format!("--cpus={}", self.cpus),
            s("--read-only"),
            s("--tmpfs=/tmp:rw,size=256m"),
            s("--user=1000:1000"),
            s("-w"),
            s("/work"),
        ];
        let read_only_project = self.profile != Profile::Workspace;
        a.push(s("-v"));
        a.push(format!(
            "{}:/work{}",
            root.display(),
            if read_only_project { ":ro" } else { "" }
        ));
        // The agent's own configuration must stay out of reach, even in a writable project.
        a.push(s("--tmpfs=/work/.kotaro:ro,size=1k"));
        if self.profile == Profile::Strict {
            a.push(s("--network=none"));
        } else {
            a.push(format!("--network={}", self.network));
            let url = self.proxy_url();
            for (k, v) in [
                ("HTTP_PROXY", url.clone()),
                ("HTTPS_PROXY", url.clone()),
                ("http_proxy", url.clone()),
                ("https_proxy", url),
                (
                    "ALL_PROXY",
                    format!("socks5h://{}:{}", self.proxy_container, self.proxy_port),
                ),
                ("NO_PROXY", String::new()),
            ] {
                a.push(s("-e"));
                a.push(format!("{k}={v}"));
            }
        }
        a.extend([self.image.clone(), s("sh"), s("-c"), command.to_string()]);
        a
    }

    pub fn network_create_args(&self) -> Vec<String> {
        vec![
            "network".into(),
            "create".into(),
            "--internal".into(),
            self.network.clone(),
        ]
    }

    /// The proxy sidecar: on the internal network, then also on the default bridge so that it
    /// (and only it) can reach the outside.
    pub fn proxy_run_args(&self, scope_file: &Path, state_dir: &Path) -> Vec<String> {
        let s = |x: &str| x.to_string();
        vec![
            s("run"),
            s("-d"),
            s("--name"),
            self.proxy_container.clone(),
            format!("--network={}", self.network),
            s("--restart=unless-stopped"),
            s("--cap-drop=ALL"),
            s("--security-opt=no-new-privileges"),
            s("--read-only"),
            s("--user=1000:1000"),
            s("-v"),
            format!("{}:/etc/kotaro/scope.yaml:ro", scope_file.display()),
            s("-v"),
            format!("{}:/var/kotaro", state_dir.display()),
            self.image.clone(),
            s("kotaro-egress"),
            s("--listen"),
            format!("0.0.0.0:{}", self.proxy_port),
            s("--scope"),
            s("/etc/kotaro/scope.yaml"),
            s("--journal"),
            s("/var/kotaro/egress.jsonl"),
        ]
    }

    pub fn proxy_connect_bridge_args(&self) -> Vec<String> {
        vec![
            "network".into(),
            "connect".into(),
            "bridge".into(),
            self.proxy_container.clone(),
        ]
    }

    pub fn build_args(&self, context: &Path) -> Vec<String> {
        vec![
            "build".into(),
            "-t".into(),
            self.image.clone(),
            "-f".into(),
            context
                .join("docker/sandbox.Dockerfile")
                .display()
                .to_string(),
            context.display().to_string(),
        ]
    }

    pub fn kill_args(&self, name: &str) -> Vec<String> {
        vec!["kill".into(), name.into()]
    }
}

/// The result of one runtime command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub ok: bool,
    pub text: String,
}

/// Runs `docker <args>`; injected so the lifecycle can be tested without a runtime.
pub type Exec<'a> = &'a mut dyn FnMut(&[String]) -> std::io::Result<CmdOutput>;

pub fn exec_docker(docker: &str, args: &[String]) -> std::io::Result<CmdOutput> {
    let out = std::process::Command::new(docker).args(args).output()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(CmdOutput {
        ok: out.status.success(),
        text: text.trim().to_string(),
    })
}

impl SandboxConfig {
    /// Creates the internal network and starts the proxy sidecar. Safe to run repeatedly.
    pub fn up(&self, scope_file: &Path, state_dir: &Path, exec: Exec<'_>) -> Result<(), String> {
        if !scope_file.exists() {
            return Err(format!(
                "{} does not exist. The proxy refuses everything without a scope, so write one first.",
                scope_file.display()
            ));
        }
        std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
        let net = exec(&self.network_create_args()).map_err(|e| format!("{}: {e}", self.docker))?;
        if !net.ok && !net.text.contains("already exists") {
            return Err(format!("creating the network failed: {}", net.text));
        }
        // Replace an old sidecar so a changed scope or image takes effect.
        let _ = exec(&["rm".into(), "-f".into(), self.proxy_container.clone()]);
        let run = exec(&self.proxy_run_args(scope_file, state_dir)).map_err(|e| e.to_string())?;
        if !run.ok {
            return Err(format!("starting the proxy failed: {}", run.text));
        }
        let bridge = exec(&self.proxy_connect_bridge_args()).map_err(|e| e.to_string())?;
        if !bridge.ok && !bridge.text.contains("already exists") {
            return Err(format!(
                "giving the proxy internet access failed: {}",
                bridge.text
            ));
        }
        Ok(())
    }

    pub fn down(&self, exec: Exec<'_>) -> Result<(), String> {
        let _ = exec(&["rm".into(), "-f".into(), self.proxy_container.clone()]);
        let net = exec(&["network".into(), "rm".into(), self.network.clone()])
            .map_err(|e| e.to_string())?;
        if !net.ok && !net.text.contains("No such network") && !net.text.contains("not found") {
            return Err(format!("removing the network failed: {}", net.text));
        }
        Ok(())
    }

    /// `running`, `stopped` or `missing` for the proxy sidecar.
    pub fn status(&self, exec: Exec<'_>) -> Result<&'static str, String> {
        let out = exec(&[
            "inspect".into(),
            "-f".into(),
            "{{.State.Running}}".into(),
            self.proxy_container.clone(),
        ])
        .map_err(|e| format!("{}: {e}", self.docker))?;
        Ok(match (out.ok, out.text.as_str()) {
            (true, "true") => "running",
            (true, _) => "stopped",
            (false, _) => "missing",
        })
    }
}

/// A unique container name for one command.
pub fn container_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!(
        "kotaro-run-{t}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    )
}

/// Where the sandbox image's Dockerfile lives relative to a kotaro checkout.
pub fn default_context() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cfg: &SandboxConfig) -> Vec<String> {
        cfg.run_args(Path::new("/proj"), "kotaro-run-1", "ls -la")
    }

    fn has(a: &[String], x: &str) -> bool {
        a.iter().any(|v| v == x)
    }

    #[test]
    fn the_container_is_locked_down() {
        let a = args(&SandboxConfig::default());
        for flag in [
            "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--user=1000:1000",
        ] {
            assert!(has(&a, flag), "missing {flag}: {a:?}");
        }
        assert!(
            a.iter().any(|v| v.starts_with("--pids-limit="))
                && a.iter().any(|v| v.starts_with("--memory="))
        );
        // Never privileged, never host networking, never the docker socket.
        assert!(!a.iter().any(|v| v.contains("privileged")
            || v == "--network=host"
            || v.contains("docker.sock")));
        // The command is passed as a single argument, never interpolated into another string.
        assert_eq!(&a[a.len() - 3..], &["sh", "-c", "ls -la"]);
    }

    #[test]
    fn workspace_profile_mounts_rw_and_routes_through_the_proxy() {
        let a = args(&SandboxConfig::default());
        assert!(has(&a, "/proj:/work"));
        assert!(has(&a, "--network=kotaro-internal"));
        assert!(has(&a, "HTTPS_PROXY=http://kotaro-egress:3128"));
        assert!(has(&a, "ALL_PROXY=socks5h://kotaro-egress:3128"));
        assert!(has(&a, "NO_PROXY="), "nothing may bypass the proxy");
    }

    #[test]
    fn read_only_profile_mounts_ro_and_strict_has_no_network() {
        let ro = args(&SandboxConfig {
            profile: Profile::ReadOnly,
            ..Default::default()
        });
        assert!(has(&ro, "/proj:/work:ro"));
        assert!(has(&ro, "--network=kotaro-internal"));
        let strict = args(&SandboxConfig {
            profile: Profile::Strict,
            ..Default::default()
        });
        assert!(has(&strict, "/proj:/work:ro"));
        assert!(has(&strict, "--network=none"));
        assert!(!strict.iter().any(|v| v.contains("PROXY")));
    }

    #[test]
    fn the_agents_config_directory_is_masked_in_every_profile() {
        for profile in [Profile::Workspace, Profile::ReadOnly, Profile::Strict] {
            let a = args(&SandboxConfig {
                profile,
                ..Default::default()
            });
            assert!(has(&a, "--tmpfs=/work/.kotaro:ro,size=1k"), "{profile:?}");
        }
    }

    #[test]
    fn the_mask_comes_after_the_project_mount() {
        // Docker applies mounts by path depth, but keeping the order explicit documents intent.
        let a = args(&SandboxConfig::default());
        let mount = a.iter().position(|v| v == "/proj:/work").unwrap();
        let mask = a
            .iter()
            .position(|v| v.starts_with("--tmpfs=/work/.kotaro"))
            .unwrap();
        assert!(mount < mask);
    }

    #[test]
    fn the_proxy_sidecar_gets_the_scope_read_only_and_starts_on_the_internal_network() {
        let cfg = SandboxConfig::default();
        let a = cfg.proxy_run_args(
            Path::new("/p/.kotaro/scope.yaml"),
            Path::new("/p/.kotaro/egress"),
        );
        assert!(has(&a, "/p/.kotaro/scope.yaml:/etc/kotaro/scope.yaml:ro"));
        assert!(has(&a, "--network=kotaro-internal"));
        assert!(has(&a, "--read-only") && has(&a, "--cap-drop=ALL"));
        assert_eq!(
            cfg.network_create_args(),
            vec!["network", "create", "--internal", "kotaro-internal"]
        );
        assert_eq!(
            cfg.proxy_connect_bridge_args(),
            vec!["network", "connect", "bridge", "kotaro-egress"]
        );
    }

    #[test]
    fn container_names_are_unique() {
        assert_ne!(container_name(), container_name());
    }

    type Log = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    #[allow(clippy::type_complexity)]
    fn recorder(
        failures: &'static [(&'static str, &'static str)],
    ) -> (
        std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        impl FnMut(&[String]) -> std::io::Result<CmdOutput>,
    ) {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let l = log.clone();
        (log, move |args: &[String]| {
            let line = args.join(" ");
            l.borrow_mut().push(line.clone());
            for (prefix, text) in failures {
                if line.starts_with(prefix) {
                    return Ok(CmdOutput {
                        ok: false,
                        text: (*text).into(),
                    });
                }
            }
            Ok(CmdOutput {
                ok: true,
                text: "true".into(),
            })
        })
    }

    #[test]
    fn up_creates_the_network_then_the_proxy_then_the_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let scope = dir.path().join("scope.yaml");
        std::fs::write(&scope, "domains: [example.com]\n").unwrap();
        let (log, mut exec) = recorder(&[]);
        SandboxConfig::default()
            .up(&scope, &dir.path().join("state"), &mut exec)
            .unwrap();
        let log = log.borrow();
        let order: Vec<String> = log
            .iter()
            .map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(
            order,
            vec!["network create", "rm -f", "run -d", "network connect"],
            "{log:?}"
        );
    }

    #[test]
    fn up_refuses_to_start_without_a_scope_file() {
        let dir = tempfile::tempdir().unwrap();
        let (log, mut exec) = recorder(&[]);
        let err = SandboxConfig::default()
            .up(&dir.path().join("none.yaml"), dir.path(), &mut exec)
            .unwrap_err();
        assert!(err.contains("scope"), "{err}");
        assert!(
            log.borrow().is_empty(),
            "nothing may be started without a scope"
        );
    }

    #[test]
    fn up_is_repeatable_and_reports_real_failures() {
        let dir = tempfile::tempdir().unwrap();
        let scope = dir.path().join("scope.yaml");
        std::fs::write(&scope, "domains: [a.com]\n").unwrap();
        let (_l, mut exec) = recorder(&[(
            "network create",
            "Error: network with name kotaro-internal already exists",
        )]);
        assert!(
            SandboxConfig::default()
                .up(&scope, dir.path(), &mut exec)
                .is_ok()
        );
        let (_l, mut exec) =
            recorder(&[("run -d", "Unable to find image 'kotaro-sandbox:latest'")]);
        let err = SandboxConfig::default()
            .up(&scope, dir.path(), &mut exec)
            .unwrap_err();
        assert!(err.contains("Unable to find image"), "{err}");
        let (_l, mut exec) = recorder(&[("network create", "Cannot connect to the Docker daemon")]);
        assert!(
            SandboxConfig::default()
                .up(&scope, dir.path(), &mut exec)
                .unwrap_err()
                .contains("Docker daemon")
        );
    }

    #[test]
    fn down_and_status() {
        let (log, mut exec) = recorder(&[]);
        SandboxConfig::default().down(&mut exec).unwrap();
        assert_eq!(log.borrow().len(), 2);
        let (_l, mut exec) = recorder(&[("network rm", "Error: No such network: kotaro-internal")]);
        assert!(SandboxConfig::default().down(&mut exec).is_ok());

        let (_l, mut exec) = recorder(&[]);
        assert_eq!(
            SandboxConfig::default().status(&mut exec).unwrap(),
            "running"
        );
        let (_l, mut exec) = recorder(&[("inspect", "No such object")]);
        assert_eq!(
            SandboxConfig::default().status(&mut exec).unwrap(),
            "missing"
        );
    }

    #[test]
    fn config_defaults_are_off_and_typos_are_rejected() {
        assert!(!SandboxConfig::default().enabled);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("sandbox.yaml"),
            "enabled: true\nprofile: read-only\nmemory: 1g\n",
        )
        .unwrap();
        let cfg = load_config(None, Some(dir.path())).unwrap();
        assert!(cfg.enabled);
        assert_eq!(
            (cfg.profile, cfg.memory.as_str(), cfg.image.as_str()),
            (Profile::ReadOnly, "1g", "kotaro-sandbox:latest")
        );
        std::fs::write(dir.path().join("sandbox.yaml"), "enable: true\n").unwrap();
        assert!(load_config(None, Some(dir.path())).is_err());
    }
}
