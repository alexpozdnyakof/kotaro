//! Built-in tools: files and shell. They classify their own calls through the shared policy.

mod fs;
mod run;

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use kotaro_security::Policy;

pub use fs::{ListDir, ReadFile, WriteFile};
pub use run::Run;

use crate::Registry;
use crate::sandbox::SandboxConfig;

/// Largest tool output handed back to the model. Bigger output is cut in the middle for now;
/// milestone 5 replaces this with file artifacts and summaries.
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct Workspace {
    pub root: PathBuf,
    pub policy: Arc<Policy>,
    /// When enabled, `run` executes inside the container sandbox.
    pub sandbox: Option<Arc<SandboxConfig>>,
}

impl Workspace {
    pub fn new(root: impl Into<PathBuf>, policy: Arc<Policy>) -> Self {
        Self {
            root: root.into(),
            policy,
            sandbox: None,
        }
    }

    pub fn with_sandbox(mut self, config: SandboxConfig) -> Self {
        self.sandbox = Some(Arc::new(config));
        self
    }

    /// Resolves a model-supplied path against the project root without touching the disk.
    pub fn resolve(&self, path: &str) -> PathBuf {
        let expanded = match path.strip_prefix("~/") {
            Some(rest) => std::env::var_os("HOME")
                .map_or_else(|| PathBuf::from(path), |h| Path::new(&h).join(rest)),
            None => PathBuf::from(path),
        };
        normalize(&self.root.join(expanded))
    }

    pub fn is_inside(&self, resolved: &Path) -> bool {
        resolved.starts_with(normalize(&self.root))
    }
}

/// Collapses `.` and `..` lexically, so `root/../x` is not mistaken for a path inside root.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Keeps the head and the tail of long output and says how much was dropped.
pub fn limit_output(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let head_len = max_bytes * 3 / 4;
    let tail_len = max_bytes - head_len;
    let mut head_end = head_len;
    while !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len() - tail_len;
    while !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{}\n… [{} bytes omitted] …\n{}",
        &text[..head_end],
        tail_start - head_end,
        &text[tail_start..]
    )
}

/// Registers every built-in tool.
pub fn register_all(registry: &mut Registry, ws: &Workspace) {
    registry.register(ReadFile::new(ws.clone()));
    registry.register(ListDir::new(ws.clone()));
    registry.register(WriteFile::new(ws.clone()));
    registry.register(Run::new(ws.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotaro_security::PermissionsFile;

    fn ws() -> Workspace {
        Workspace::new(
            "/proj",
            Arc::new(Policy::new(PermissionsFile::default(), None)),
        )
    }

    #[test]
    fn resolves_relative_paths_and_blocks_traversal() {
        let w = ws();
        assert_eq!(w.resolve("src/a.rs"), PathBuf::from("/proj/src/a.rs"));
        assert!(w.is_inside(&w.resolve("src/../b")));
        assert!(!w.is_inside(&w.resolve("../etc/passwd")));
        assert!(!w.is_inside(&w.resolve("/etc/passwd")));
        assert!(
            !w.is_inside(&w.resolve("/proj-evil/x")),
            "prefix match must be per component"
        );
    }

    #[test]
    fn limit_output_keeps_both_ends() {
        let text = format!("{}{}", "a".repeat(100), "z".repeat(100));
        let out = limit_output(&text, 40);
        assert!(out.starts_with("aaa") && out.ends_with("zzz"));
        assert!(out.contains("bytes omitted"));
        assert_eq!(limit_output("short", 40), "short");
    }

    #[test]
    fn limit_output_respects_char_boundaries() {
        let text = "ж".repeat(100);
        let out = limit_output(&text, 41);
        assert!(out.contains("omitted"));
    }
}
