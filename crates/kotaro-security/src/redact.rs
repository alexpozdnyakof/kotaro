//! Secret redaction for logs and the journal.

use regex::Regex;

pub struct Redactor {
    patterns: Vec<(Regex, String)>,
    literals: Vec<String>,
}

const MASK: &str = "[REDACTED]";

impl Default for Redactor {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl Redactor {
    /// `literals` are exact secret values (from config) that must never appear in a log.
    pub fn new(literals: Vec<String>) -> Self {
        // Keep the key name, replace only the value, so logs stay readable.
        let keyed = |re: &str| {
            (
                Regex::new(re).expect("static regex"),
                format!("${{1}}{MASK}"),
            )
        };
        let whole = |re: &str| (Regex::new(re).expect("static regex"), MASK.to_string());
        let patterns = vec![
            whole(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
            // Private keys and seeds, but not tx hashes: require the keyword in front.
            keyed(
                r"(?i)((?:private[_ -]?key|priv[_ -]?key|secret[_ -]?key|mnemonic|seed[_ -]?phrase)\W{0,8})(?:0x)?[0-9a-f]{64}",
            ),
            keyed(
                r#"(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|authorization)["']?\s*[:=]\s*["']?(?:bearer\s+)?)[A-Za-z0-9._\-+/=]{8,}"#,
            ),
            keyed(r"(?i)(authorization:\s*(?:bearer|basic)\s+)[A-Za-z0-9._\-+/=]{8,}"),
            whole(r"\bsk-[A-Za-z0-9_\-]{20,}"),
            whole(r"\bAKIA[0-9A-Z]{16}\b"),
            whole(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
            keyed(r"(?i)(--(?:private-key|mnemonic|password|api-key|token)[= ])\S+"),
        ];
        let literals = literals.into_iter().filter(|l| l.len() >= 4).collect();
        Self { patterns, literals }
    }

    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for lit in &self.literals {
            out = out.replace(lit.as_str(), MASK);
        }
        for (re, replacement) in &self.patterns {
            out = re.replace_all(&out, replacement.as_str()).into_owned();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

    #[test]
    fn redacts_private_keys_but_not_tx_hashes() {
        let r = Redactor::default();
        let out = r.redact(&format!("cast send --private-key {KEY} 0xabc"));
        assert!(!out.contains("4c0883"), "{out}");
        assert!(out.contains("--private-key [REDACTED]"));
        let out = r.redact(&format!("PRIVATE_KEY={KEY}"));
        assert!(!out.contains("4c0883"), "{out}");
        let tx = format!("tx hash: {KEY}");
        assert_eq!(r.redact(&tx), tx, "a bare 32-byte hex is usually a tx hash");
    }

    #[test]
    fn redacts_pem_blocks() {
        let r = Redactor::default();
        let out = r.redact(
            "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----\nb",
        );
        assert_eq!(out, "a\n[REDACTED]\nb");
    }

    #[test]
    fn redacts_tokens_and_headers_keeping_the_name() {
        let r = Redactor::default();
        assert_eq!(
            r.redact("Authorization: Bearer abcdefghijklmnop"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            r.redact(r#"{"api_key": "abcdefgh12345"}"#),
            r#"{"api_key": "[REDACTED]"}"#
        );
        assert!(
            !r.redact("key sk-abcdefghijklmnopqrstuvwx")
                .contains("sk-abc")
        );
        assert!(!r.redact("AKIAABCDEFGHIJKLMNOP").contains("AKIA"));
    }

    #[test]
    fn redacts_configured_literals() {
        let r = Redactor::new(vec!["hunter2-secret".into(), "x".into()]);
        assert_eq!(
            r.redact("pw is hunter2-secret ok x"),
            "pw is [REDACTED] ok x"
        );
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let r = Redactor::default();
        let s = "ls -la /tmp && cat main.rs # token count is 5";
        assert_eq!(r.redact(s), s);
    }
}
