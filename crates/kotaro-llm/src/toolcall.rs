//! Tolerant handling of tool calls from models that don't follow the API cleanly:
//! repairing broken JSON arguments and extracting `<tool_call>` blocks from plain text.

use serde_json::Value;

use crate::ToolCall;

/// Parses tool-call arguments, repairing common model mistakes
/// (code fences, trailing commas, empty string). Returns the parse error on failure.
pub fn parse_arguments(raw: &str) -> Result<Value, String> {
    let direct = serde_json::from_str::<Value>(raw);
    if let Ok(v) = direct {
        return Ok(v);
    }
    let cleaned = strip_fences(raw.trim());
    if cleaned.is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_str::<Value>(&remove_trailing_commas(cleaned)).map_err(|e| e.to_string())
}

fn strip_fences(s: &str) -> &str {
    let Some(rest) = s.strip_prefix("```") else {
        return s;
    };
    let rest = rest.strip_prefix("json").unwrap_or(rest);
    rest.trim().strip_suffix("```").unwrap_or(rest).trim()
}

fn remove_trailing_commas(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let (mut in_string, mut escaped) = (false, false);
    for (i, &c) in chars.iter().enumerate() {
        if in_string {
            out.push(c);
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
            continue;
        }
        if c == '"' {
            in_string = true;
        } else if c == ',' {
            let next = chars[i + 1..].iter().find(|c| !c.is_whitespace());
            if matches!(next, Some('}') | Some(']')) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

const OPEN: &str = "<tool_call>";
const CLOSE: &str = "</tool_call>";

/// Extracts Qwen-style `<tool_call>{"name":..,"arguments":{..}}</tool_call>` blocks
/// from text. Returns the text with the blocks removed and the calls found.
/// Blocks whose body isn't a valid call are left in the text.
pub fn extract_text_calls(text: &str) -> (String, Vec<ToolCall>) {
    let mut rest = text;
    let mut cleaned = String::new();
    let mut calls = Vec::new();

    while let Some(start) = rest.find(OPEN) {
        let after = &rest[start + OPEN.len()..];
        let Some(end) = after.find(CLOSE) else { break };
        let body = &after[..end];
        let consumed = start + OPEN.len() + end + CLOSE.len();

        match parse_text_call(body, calls.len()) {
            Some(call) => {
                cleaned.push_str(&rest[..start]);
                calls.push(call);
            }
            None => cleaned.push_str(&rest[..consumed]),
        }
        rest = &rest[consumed..];
    }
    cleaned.push_str(rest);
    (cleaned.trim().to_string(), calls)
}

fn parse_text_call(body: &str, n: usize) -> Option<ToolCall> {
    let v = parse_arguments(body.trim()).ok()?;
    let name = v.get("name")?.as_str()?.to_string();
    let args = match v.get("arguments") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => "{}".to_string(),
    };
    Some(ToolCall {
        id: format!("text_call_{n}"),
        name,
        arguments: args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn valid_json_passes_through() {
        assert_eq!(parse_arguments(r#"{"a":1}"#).unwrap(), json!({"a":1}));
    }

    #[test]
    fn repairs_fences_and_trailing_commas() {
        let raw = "```json\n{\"a\": [1, 2,], \"b\": \"x,}\",}\n```";
        assert_eq!(parse_arguments(raw).unwrap(), json!({"a":[1,2],"b":"x,}"}));
    }

    #[test]
    fn empty_arguments_become_empty_object() {
        assert_eq!(parse_arguments("  ").unwrap(), json!({}));
    }

    #[test]
    fn truncated_json_is_an_error() {
        assert!(parse_arguments(r#"{"a":"#).is_err());
    }

    #[test]
    fn extracts_text_call_and_keeps_surrounding_text() {
        let t = "Checking.\n<tool_call>\n{\"name\":\"ls\",\"arguments\":{\"path\":\".\"}}\n</tool_call>";
        let (text, calls) = extract_text_calls(t);
        assert_eq!(text, "Checking.");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "ls");
        assert_eq!(
            parse_arguments(&calls[0].arguments).unwrap(),
            json!({"path":"."})
        );
    }

    #[test]
    fn extracts_multiple_calls() {
        let t = "<tool_call>{\"name\":\"a\"}</tool_call><tool_call>{\"name\":\"b\"}</tool_call>";
        let (text, calls) = extract_text_calls(t);
        assert!(text.is_empty());
        assert_eq!(
            calls.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_ne!(calls[0].id, calls[1].id);
    }

    #[test]
    fn invalid_block_stays_in_text() {
        let t = "x <tool_call>not json</tool_call> y";
        let (text, calls) = extract_text_calls(t);
        assert!(calls.is_empty());
        assert_eq!(text, t);
    }

    #[test]
    fn unterminated_block_is_ignored() {
        let (text, calls) = extract_text_calls("<tool_call>{\"name\":\"a\"}");
        assert!(calls.is_empty());
        assert!(text.contains("<tool_call>"));
    }
}
