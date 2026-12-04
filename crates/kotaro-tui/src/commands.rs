//! Slash commands typed into the input line. They are handled by the interface itself and
//! never reach the model, so they cost no tokens and work while nothing else is going on.

use kotaro_core::session::SessionInfo;

pub struct Command {
    pub name: &'static str,
    pub about: &'static str,
}

/// Every command, in the order `/help` lists them.
pub const COMMANDS: &[Command] = &[
    Command {
        name: "sessions",
        about: "list the recorded sessions of this project",
    },
    Command {
        name: "help",
        about: "list the commands",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Sessions,
    Help,
    Unknown(String),
}

/// `Some` when the input is a slash command: a `/` followed by letters only, so a path such
/// as `/etc/hosts` or an ordinary sentence is still sent to the model. Arguments after the
/// command word are ignored for now.
pub fn parse(input: &str) -> Option<Parsed> {
    let word = input.split_whitespace().next()?;
    let name = word.strip_prefix('/')?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(match name.to_ascii_lowercase().as_str() {
        "sessions" => Parsed::Sessions,
        "help" => Parsed::Help,
        other => Parsed::Unknown(other.to_string()),
    })
}

pub fn help() -> String {
    let mut out = String::from("commands (a line starting with ! runs a shell command):");
    for c in COMMANDS {
        out.push_str(&format!("\n  /{:<10} {}", c.name, c.about));
    }
    out
}

pub fn unknown(name: &str) -> String {
    format!("unknown command /{name}. Type /help for the list.")
}

/// Keeps the tail of a long label (model names put the useful part last) within `max` chars.
fn short(label: &str, max: usize) -> String {
    let n = label.chars().count();
    if n <= max {
        return label.to_string();
    }
    let tail: String = label.chars().skip(n - (max - 1)).collect();
    format!("…{tail}")
}

/// The session list, newest first; `*` marks the session running now.
pub fn sessions_listing(sessions: &[SessionInfo], current: &str) -> String {
    if sessions.is_empty() {
        return "no sessions yet".into();
    }
    let mut out = String::from("sessions (newest first; continue one with `kotaro --resume <id>`):");
    for s in sessions {
        let mark = if s.id == current { '*' } else { ' ' };
        out.push_str(&format!(
            "\n {mark} {}  {:>3} turns  {}  {}",
            s.id,
            s.turns,
            short(&s.model, 22),
            s.title
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn info(id: &str, turns: usize) -> SessionInfo {
        SessionInfo {
            id: id.into(),
            path: PathBuf::new(),
            started_ms: 0,
            model: "qwen".into(),
            title: "first question".into(),
            turns,
        }
    }

    #[test]
    fn commands_are_recognised_and_plain_text_is_not() {
        assert_eq!(parse("/sessions"), Some(Parsed::Sessions));
        assert_eq!(parse("  /Sessions extra args "), Some(Parsed::Sessions));
        assert_eq!(parse("/help"), Some(Parsed::Help));
        assert_eq!(parse("/nope"), Some(Parsed::Unknown("nope".into())));
        assert_eq!(parse("hello /sessions"), None);
        assert_eq!(parse("/etc/hosts has a bad entry"), None);
        assert_eq!(parse("/"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn the_listing_marks_the_current_session() {
        let text = sessions_listing(&[info("b", 3), info("a", 1)], "a");
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[1].starts_with("   b "), "{}", lines[1]);
        assert!(lines[2].starts_with(" * a "), "{}", lines[2]);
        assert_eq!(sessions_listing(&[], "x"), "no sessions yet");
    }

    #[test]
    fn long_model_names_keep_their_tail() {
        assert_eq!(short("qwen", 22), "qwen");
        let s = short("qwen/hf.co/mradermacher/Qwen3.5-9B:Q4_K_M", 22);
        assert_eq!(s.chars().count(), 22);
        assert!(s.starts_with('…') && s.ends_with("Q4_K_M"));
    }

    #[test]
    fn help_lists_every_command() {
        let text = help();
        for c in COMMANDS {
            assert!(text.contains(&format!("/{}", c.name)));
        }
    }
}
