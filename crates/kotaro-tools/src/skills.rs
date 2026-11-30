//! Skills in the Claude Code format: a directory with a `SKILL.md` whose YAML frontmatter has a
//! `name` and a `description`. Only name and description go into the prompt; the body is loaded
//! when the model asks for it (progressive disclosure).

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use kotaro_llm::ToolSpec;
use kotaro_security::{Assessment, Class};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Tool, ToolError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub dir: PathBuf,
    pub body: String,
}

#[derive(Deserialize)]
struct Frontmatter {
    name: Option<String>,
    description: Option<String>,
}

/// Splits `---\nyaml\n---\nbody`. Returns None when there is no frontmatter.
fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let rest = text
        .strip_prefix("---")?
        .strip_prefix('\n')
        .or_else(|| text.strip_prefix("---\r\n"))?;
    let end = rest.find("\n---")?;
    let yaml = &rest[..end];
    let after = &rest[end + 4..];
    Some((yaml, after.trim_start_matches(['\r', '\n'])))
}

fn parse_skill(dir: &Path, text: &str) -> Result<Skill, String> {
    let (yaml, body) = split_frontmatter(text).ok_or("missing `---` frontmatter")?;
    let fm: Frontmatter =
        serde_yaml_ng::from_str(yaml).map_err(|e| format!("bad frontmatter: {e}"))?;
    let fallback = dir.file_name().map(|n| n.to_string_lossy().into_owned());
    let name = fm
        .name
        .or(fallback)
        .filter(|n| !n.trim().is_empty())
        .ok_or("missing `name`")?;
    let description = fm
        .description
        .filter(|d| !d.trim().is_empty())
        .ok_or("missing `description`")?;
    Ok(Skill {
        name: name.trim().to_string(),
        description: description.trim().to_string(),
        dir: dir.to_path_buf(),
        body: body.to_string(),
    })
}

#[derive(Debug, Default, Clone)]
pub struct SkillSet {
    skills: Vec<Skill>,
    /// Problems found while loading, for the user (a broken skill must not stop the agent).
    pub problems: Vec<String>,
}

impl SkillSet {
    /// Scans `<root>/*/SKILL.md` for each root. Earlier roots win on name clashes, so pass the
    /// project directories before the global ones.
    pub fn load(roots: &[PathBuf]) -> Self {
        let mut set = Self::default();
        for root in roots {
            let Ok(entries) = std::fs::read_dir(root) else {
                continue;
            };
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            for dir in dirs {
                let file = dir.join("SKILL.md");
                let Ok(text) = std::fs::read_to_string(&file) else {
                    continue;
                };
                match parse_skill(&dir, &text) {
                    Ok(skill) if set.get(&skill.name).is_some() => {
                        set.problems.push(format!(
                            "{}: skill `{}` is shadowed by an earlier one",
                            file.display(),
                            skill.name
                        ));
                    }
                    Ok(skill) => set.skills.push(skill),
                    Err(e) => set.problems.push(format!("{}: {e}", file.display())),
                }
            }
        }
        set
    }

    pub fn get(&self, name: &str) -> Option<&Skill> {
        self.skills.iter().find(|s| s.name == name)
    }

    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    pub fn names(&self) -> Vec<&str> {
        self.skills.iter().map(|s| s.name.as_str()).collect()
    }

    /// Name and description of every skill, one line each.
    pub fn prompt_section(&self) -> String {
        if self.skills.is_empty() {
            return String::new();
        }
        let mut out = String::from(
            "# Skills\nReusable playbooks. When a task matches one, load it with the `skill` tool before starting, and follow it. Plan tasks can name a skill.\n",
        );
        for s in &self.skills {
            let desc: String = s
                .description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let desc: String = desc.chars().take(240).collect();
            out.push_str(&format!("- {}: {desc}\n", s.name));
        }
        out
    }
}

pub struct SkillTool(pub std::sync::Arc<SkillSet>);

#[async_trait]
impl Tool for SkillTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "skill".into(),
            description: "Load the full instructions of a skill by name.".into(),
            parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}),
        }
    }

    // Skills are the user's own files, so they count as instructions, not as outside data.
    fn untrusted(&self) -> bool {
        false
    }

    fn assess(&self, _: &Value) -> Assessment {
        Assessment::new(Class::Read, "skill")
    }

    async fn call(&self, args: Value) -> Result<String, ToolError> {
        let name = args["name"]
            .as_str()
            .ok_or_else(|| ToolError::Failed("missing `name`".into()))?;
        let Some(skill) = self.0.get(name) else {
            return Err(ToolError::Failed(format!(
                "no skill `{name}`. Available: {}",
                self.0.names().join(", ")
            )));
        };
        let mut out = format!("# Skill: {}\n\n{}", skill.name, skill.body.trim_end());
        // Mention bundled files so the model can read them on demand with read_file.
        let mut extras: Vec<String> = std::fs::read_dir(&skill.dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "SKILL.md")
            .collect();
        extras.sort();
        if !extras.is_empty() {
            out.push_str(&format!(
                "\n\n[Files in {}: {}]",
                skill.dir.display(),
                extras.join(", ")
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn write_skill(root: &Path, dir: &str, content: &str) {
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("SKILL.md"), content).unwrap();
    }

    const DRAINER: &str = "---\nname: drainer-analysis\ndescription: Analyze a crypto drainer sample\n---\n# Steps\n1. Identify the contract.\n";

    #[test]
    fn loads_name_description_and_body() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(dir.path(), "drainer-analysis", DRAINER);
        let set = SkillSet::load(&[dir.path().to_path_buf()]);
        let s = set.get("drainer-analysis").unwrap();
        assert_eq!(s.description, "Analyze a crypto drainer sample");
        assert!(s.body.starts_with("# Steps"));
        assert!(set.problems.is_empty());
    }

    #[test]
    fn the_prompt_has_descriptions_but_not_bodies() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(dir.path(), "a", DRAINER);
        let section = SkillSet::load(&[dir.path().to_path_buf()]).prompt_section();
        assert!(section.contains("- drainer-analysis: Analyze a crypto drainer sample"));
        assert!(!section.contains("Identify the contract"));
        assert!(SkillSet::default().prompt_section().is_empty());
    }

    #[test]
    fn name_falls_back_to_the_directory_and_multiline_descriptions_collapse() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(
            dir.path(),
            "recon",
            "---\ndescription: >\n  Map the attack\n  surface.\n---\nbody\n",
        );
        let set = SkillSet::load(&[dir.path().to_path_buf()]);
        assert_eq!(set.names(), vec!["recon"]);
        assert!(
            set.prompt_section()
                .contains("- recon: Map the attack surface.")
        );
    }

    #[test]
    fn broken_skills_are_reported_and_do_not_stop_loading() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(dir.path(), "no-frontmatter", "just text");
        write_skill(dir.path(), "no-description", "---\nname: x\n---\nbody");
        write_skill(dir.path(), "bad-yaml", "---\nname: [unclosed\n---\nbody");
        write_skill(dir.path(), "good", DRAINER);
        let set = SkillSet::load(&[dir.path().to_path_buf()]);
        assert_eq!(set.names(), vec!["drainer-analysis"]);
        assert_eq!(set.problems.len(), 3, "{:?}", set.problems);
    }

    #[test]
    fn earlier_roots_win_on_name_clashes() {
        let project = tempfile::tempdir().unwrap();
        let global = tempfile::tempdir().unwrap();
        write_skill(
            project.path(),
            "x",
            "---\nname: same\ndescription: project version\n---\nP",
        );
        write_skill(
            global.path(),
            "y",
            "---\nname: same\ndescription: global version\n---\nG",
        );
        let set = SkillSet::load(&[project.path().to_path_buf(), global.path().to_path_buf()]);
        assert_eq!(set.get("same").unwrap().body, "P");
        assert_eq!(set.problems.len(), 1);
        assert!(set.problems[0].contains("shadowed"));
    }

    #[test]
    fn missing_roots_are_fine() {
        assert!(SkillSet::load(&[PathBuf::from("/no/such/dir")]).is_empty());
    }

    #[tokio::test]
    async fn the_skill_tool_loads_the_body_and_lists_bundled_files() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(dir.path(), "d", DRAINER);
        std::fs::write(dir.path().join("d/checklist.md"), "x").unwrap();
        let tool = SkillTool(Arc::new(SkillSet::load(&[dir.path().to_path_buf()])));
        let out = tool
            .call(json!({"name": "drainer-analysis"}))
            .await
            .unwrap();
        assert!(
            out.contains("1. Identify the contract.") && out.contains("checklist.md"),
            "{out}"
        );
        let err = tool
            .call(json!({"name": "ghost"}))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("drainer-analysis"), "{err}");
    }
}
