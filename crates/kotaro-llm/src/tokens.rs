use crate::Message;

/// Bytes per token under the rough character heuristic (same one Grok Build uses).
pub const BYTES_PER_TOKEN: u64 = 4;

pub fn estimate_tokens(s: &str) -> u64 {
    s.len() as u64 / BYTES_PER_TOKEN
}

pub fn estimate_messages(messages: &[Message]) -> u64 {
    messages
        .iter()
        .map(|m| {
            let calls: u64 = m
                .tool_calls
                .iter()
                .map(|c| estimate_tokens(&c.name) + estimate_tokens(&c.arguments))
                .sum();
            estimate_tokens(&m.content) + calls
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_by_bytes() {
        assert_eq!(estimate_tokens("abcdefgh"), 2);
        assert_eq!(estimate_messages(&[Message::user("abcdefgh")]), 2);
    }
}
