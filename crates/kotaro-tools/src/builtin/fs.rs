use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_security::{Assessment, Class};
use serde_json::{Value, json};

use super::{MAX_OUTPUT_BYTES, Workspace, limit_output};
use crate::{Tool, ToolError};

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    args[key]
        .as_str()
        .ok_or_else(|| ToolError::Failed(format!("missing string argument `{key}`")))
}

/// Shared by every file tool: path-based classification.
fn assess_path(ws: &Workspace, tool: &str, path: &str, writes: bool) -> Assessment {
    let resolved = ws.resolve(path);
    let shown = resolved.display().to_string();
    let mut a = Assessment::new(Class::Read, format!("{tool} {shown}"));
    if writes {
        if ws.policy.is_protected_path(&shown) {
            a.class = Class::Destructive;
            a.denied = Some("the agent may not modify its own configuration".into());
        } else if ws.is_inside(&resolved) {
            a.class = Class::Active;
            a.workspace_write = true;
            if resolved.components().any(|c| c.as_os_str() == ".git") {
                a.class = Class::Destructive;
                a.workspace_write = false;
                a.note = Some("writes inside .git".into());
            }
        } else {
            a.class = Class::Active;
            a.note = Some("writes outside the project".into());
        }
    } else if ws.policy.is_sensitive_path(&shown) {
        a.class = Class::Active;
        a.note = Some("may hold credentials".into());
    }
    a
}

pub struct ReadFile(Workspace);

impl ReadFile {
    pub fn new(ws: Workspace) -> Self {
        Self(ws)
    }
}

#[async_trait]
impl Tool for ReadFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "read_file".into(),
            description: "Read a text file. Returns numbered lines. Use offset and limit to page through large files.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer", "description": "First line to return, 1-based. Default 1."},
                    "limit": {"type": "integer", "description": "Maximum lines to return. Default 300."}
                },
                "required": ["path"]
            }),
        }
    }

    fn assess(&self, args: &Value) -> Assessment {
        assess_path(
            &self.0,
            "read_file",
            args["path"].as_str().unwrap_or(""),
            false,
        )
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let path = self.0.resolve(str_arg(&args, "path")?);
        let offset = args["offset"].as_u64().unwrap_or(1).max(1) as usize;
        let limit = args["limit"].as_u64().unwrap_or(300).clamp(1, 2000) as usize;
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| ToolError::Failed(format!("{}: {e}", path.display())))?;
        let text = String::from_utf8(bytes).map_err(|_| {
            ToolError::Failed(format!("{} is not a UTF-8 text file", path.display()))
        })?;
        let total = text.lines().count();
        let body: String = text
            .lines()
            .enumerate()
            .skip(offset - 1)
            .take(limit)
            .map(|(i, l)| format!("{:>5}  {l}\n", i + 1))
            .collect();
        let shown_to = (offset - 1 + limit).min(total);
        let mut out = limit_output(&body, MAX_OUTPUT_BYTES);
        if shown_to < total {
            out.push_str(&format!(
                "[showing lines {offset}-{shown_to} of {total}; use offset to continue]\n"
            ));
        } else if total == 0 {
            out.push_str("[empty file]\n");
        }
        Ok(out)
    }
}

pub struct ListDir(Workspace);

impl ListDir {
    pub fn new(ws: Workspace) -> Self {
        Self(ws)
    }
}

#[async_trait]
impl Tool for ListDir {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "list_dir".into(),
            description: "List the entries of a directory. Directories end with `/`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {"path": {"type": "string", "description": "Default: project root."}},
            }),
        }
    }

    fn assess(&self, args: &Value) -> Assessment {
        assess_path(
            &self.0,
            "list_dir",
            args["path"].as_str().unwrap_or("."),
            false,
        )
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        const MAX_ENTRIES: usize = 200;
        let path = self.0.resolve(args["path"].as_str().unwrap_or("."));
        let mut rd = tokio::fs::read_dir(&path)
            .await
            .map_err(|e| ToolError::Failed(format!("{}: {e}", path.display())))?;
        let mut names = Vec::new();
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| ToolError::Failed(e.to_string()))?
        {
            let is_dir = entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
            let mut name = entry.file_name().to_string_lossy().into_owned();
            if is_dir {
                name.push('/');
            }
            names.push(name);
        }
        names.sort();
        let total = names.len();
        names.truncate(MAX_ENTRIES);
        let mut out = names.join("\n");
        if total > MAX_ENTRIES {
            out.push_str(&format!(
                "\n[{} more entries not shown]",
                total - MAX_ENTRIES
            ));
        }
        if total == 0 {
            out.push_str("[empty directory]");
        }
        Ok(out)
    }
}

pub struct WriteFile(Workspace);

impl WriteFile {
    pub fn new(ws: Workspace) -> Self {
        Self(ws)
    }
}

#[async_trait]
impl Tool for WriteFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "write_file".into(),
            description: "Create or overwrite a text file with the given content. Parent directories are created.".into(),
            parameters: json!({
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path", "content"]
            }),
        }
    }

    fn assess(&self, args: &Value) -> Assessment {
        let path = args["path"].as_str().unwrap_or("");
        let mut a = assess_path(&self.0, "write_file", path, true);
        if self.0.resolve(path).exists() && a.class < Class::Destructive {
            a.note = Some("overwrites an existing file".into());
        }
        a
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let path = self.0.resolve(str_arg(&args, "path")?);
        let content = str_arg(&args, "content")?;
        if let Some(dir) = path.parent() {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| ToolError::Failed(format!("{}: {e}", dir.display())))?;
        }
        tokio::fs::write(&path, content)
            .await
            .map_err(|e| ToolError::Failed(format!("{}: {e}", path.display())))?;
        Ok(format!(
            "wrote {} bytes to {}",
            content.len(),
            path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kotaro_security::{Decision, PermissionsFile, Policy};

    use super::*;

    fn ws(dir: &std::path::Path) -> Workspace {
        Workspace::new(dir, Arc::new(Policy::new(PermissionsFile::default(), None)))
    }

    #[tokio::test]
    async fn write_then_read_with_line_numbers_and_paging() {
        let dir = tempfile::tempdir().unwrap();
        let w = ws(dir.path());
        let content: String = (1..=10).map(|i| format!("line{i}\n")).collect();
        WriteFile::new(w.clone())
            .call(json!({"path": "sub/a.txt", "content": content}))
            .await
            .unwrap();

        let out = ReadFile::new(w.clone())
            .call(json!({"path": "sub/a.txt", "offset": 3, "limit": 2}))
            .await
            .unwrap();
        assert!(
            out.contains("    3  line3") && out.contains("    4  line4"),
            "{out}"
        );
        assert!(!out.contains("line5"));
        assert!(out.contains("showing lines 3-4 of 10"), "{out}");
    }

    #[tokio::test]
    async fn read_reports_binary_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b.bin"), [0xff, 0xfe, 0x00]).unwrap();
        let r = ReadFile::new(ws(dir.path()));
        assert!(
            r.call(json!({"path": "b.bin"}))
                .await
                .unwrap_err()
                .to_string()
                .contains("UTF-8")
        );
        assert!(r.call(json!({"path": "missing"})).await.is_err());
        assert!(
            r.call(json!({}))
                .await
                .unwrap_err()
                .to_string()
                .contains("path")
        );
    }

    #[tokio::test]
    async fn list_dir_marks_directories() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("f.txt"), "x").unwrap();
        let out = ListDir::new(ws(dir.path())).call(json!({})).await.unwrap();
        assert_eq!(out, "d/\nf.txt");
    }

    #[test]
    fn classification_of_file_operations() {
        let dir = tempfile::tempdir().unwrap();
        let w = ws(dir.path());
        let read = ReadFile::new(w.clone());
        let write = WriteFile::new(w.clone());
        let policy = w.policy.clone();

        assert_eq!(
            policy.decide(&read.assess(&json!({"path": "src/a.rs"}))),
            Decision::Allow
        );
        assert_eq!(
            policy.decide(&read.assess(&json!({"path": "/etc/hosts"}))),
            Decision::Allow
        );
        assert!(matches!(
            policy.decide(&read.assess(&json!({"path": ".env"}))),
            Decision::Ask { .. }
        ));
        assert!(matches!(
            policy.decide(&read.assess(&json!({"path": "~/.ssh/id_rsa"}))),
            Decision::Ask { .. }
        ));

        assert_eq!(
            policy.decide(&write.assess(&json!({"path": "notes/a.md"}))),
            Decision::Allow
        );
        assert!(matches!(
            policy.decide(&write.assess(&json!({"path": "/tmp/x"}))),
            Decision::Ask { .. }
        ));
        assert!(matches!(
            policy.decide(&write.assess(&json!({"path": "../escape"}))),
            Decision::Ask { .. }
        ));
        assert!(matches!(
            policy.decide(&write.assess(&json!({"path": ".git/config"}))),
            Decision::Ask { .. }
        ));
        assert!(matches!(
            policy.decide(&write.assess(&json!({"path": ".kotaro/permissions.yaml"}))),
            Decision::Deny { .. }
        ));
    }
}
