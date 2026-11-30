//! Layered YAML loading: global (`~/.config/kotaro/`) under project (`./.kotaro/`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::policy::{PermissionsFile, Policy};
use crate::scope::Scope;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{path}: {message}")]
    Invalid { path: PathBuf, message: String },
}

/// Reads one YAML file; a missing file is not an error.
pub fn read_yaml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ConfigError::Invalid {
                path: path.into(),
                message: e.to_string(),
            });
        }
    };
    // An empty file (or only comments) means "no settings".
    if text
        .lines()
        .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
    {
        return Ok(None);
    }
    serde_yaml_ng::from_str(&text)
        .map(Some)
        .map_err(|e| ConfigError::Invalid {
            path: path.into(),
            message: e.to_string(),
        })
}

/// Loads `permissions.yaml` and `scope.yaml` from the given directories, most general first.
/// For scope, the nearest file wins entirely: a project scope must never inherit extra targets
/// from a global one.
pub fn load_policy(global: Option<&Path>, project: Option<&Path>) -> Result<Policy, ConfigError> {
    let mut perms = PermissionsFile::default();
    for dir in [global, project].into_iter().flatten() {
        if let Some(layer) = read_yaml::<PermissionsFile>(&dir.join("permissions.yaml"))? {
            perms = layer.over(perms);
        }
    }
    let mut scope = None;
    for dir in [global, project].into_iter().flatten() {
        if let Some(s) = read_yaml::<Scope>(&dir.join("scope.yaml"))? {
            scope = Some(s);
        }
    }
    Ok(Policy::new(perms, scope))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class, Decision};

    fn write(dir: &Path, name: &str, text: &str) {
        fs::write(dir.join(name), text).unwrap();
    }

    #[test]
    fn missing_and_empty_files_mean_defaults() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "scope.yaml", "# nothing yet\n");
        let p = load_policy(Some(dir.path()), Some(&dir.path().join("nope"))).unwrap();
        assert!(!p.has_scope());
    }

    #[test]
    fn project_layer_overrides_global_permissions() {
        let g = tempfile::tempdir().unwrap();
        let p = tempfile::tempdir().unwrap();
        write(g.path(), "permissions.yaml", "mode: guided\nread: [make]\n");
        write(p.path(), "permissions.yaml", "mode: auto\n");
        let policy = load_policy(Some(g.path()), Some(p.path())).unwrap();
        assert_eq!(policy.mode(), crate::Mode::Auto);
        assert_eq!(
            policy.assess_command("make all").class,
            Class::Read,
            "lists still merge"
        );
    }

    #[test]
    fn project_scope_replaces_global_scope() {
        let g = tempfile::tempdir().unwrap();
        let p = tempfile::tempdir().unwrap();
        write(g.path(), "scope.yaml", "domains: [global.com]\n");
        write(p.path(), "scope.yaml", "domains: [project.com]\n");
        let policy = load_policy(Some(g.path()), Some(p.path())).unwrap();
        assert!(matches!(
            policy.decide(&policy.assess_command("dig global.com")),
            Decision::Deny { .. }
        ));
        assert_eq!(
            policy.decide(&policy.assess_command("dig project.com")),
            Decision::Allow
        );
    }

    #[test]
    fn errors_name_the_file() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "permissions.yaml", "mdoe: auto\n");
        let err = load_policy(Some(dir.path()), None).unwrap_err().to_string();
        assert!(err.contains("permissions.yaml"), "{err}");
    }
}
