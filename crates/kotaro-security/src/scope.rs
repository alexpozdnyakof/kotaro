//! `scope.yaml`: what the agent is allowed to touch.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// `example.com` matches exactly that host, `*.example.com` matches its subdomains.
    #[serde(default)]
    pub domains: Vec<String>,
    /// IPv4 addresses or CIDR ranges (`10.0.0.0/24`), or exact IPv6 addresses.
    #[serde(default)]
    pub ips: Vec<String>,
    /// On-chain addresses (contracts, wallets), compared case-insensitively.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Always out of scope, even when an allow rule matches.
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    InScope,
    OutOfScope,
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.ips.is_empty() && self.addresses.is_empty()
    }

    /// Checks a host name or IP address.
    pub fn check_host(&self, host: &str) -> Verdict {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if is_loopback(&host) {
            return Verdict::InScope;
        }
        if self.exclude.iter().any(|p| self.matches(p, &host)) {
            return Verdict::OutOfScope;
        }
        let allowed = self
            .domains
            .iter()
            .chain(&self.ips)
            .any(|p| self.matches(p, &host));
        if allowed {
            Verdict::InScope
        } else {
            Verdict::OutOfScope
        }
    }

    /// Like [`check_host`](Self::check_host) but without the loopback exemption: a host or IP
    /// is in scope only if the scope names it. Used where "this machine" is not the target,
    /// such as the egress proxy.
    pub fn check_host_explicit(&self, host: &str) -> Verdict {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.exclude.iter().any(|p| self.matches(p, &host)) {
            return Verdict::OutOfScope;
        }
        let allowed = self
            .domains
            .iter()
            .chain(&self.ips)
            .any(|p| self.matches(p, &host));
        if allowed {
            Verdict::InScope
        } else {
            Verdict::OutOfScope
        }
    }

    pub fn check_address(&self, address: &str) -> Verdict {
        let a = address.trim();
        let hit = |list: &[String]| list.iter().any(|x| x.trim().eq_ignore_ascii_case(a));
        if hit(&self.exclude) || !hit(&self.addresses) {
            Verdict::OutOfScope
        } else {
            Verdict::InScope
        }
    }

    fn matches(&self, pattern: &str, host: &str) -> bool {
        let pattern = pattern.trim().to_ascii_lowercase();
        if let Some(suffix) = pattern.strip_prefix("*.") {
            return host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
        }
        if let Some((net, bits)) = pattern.split_once('/') {
            return match (
                net.parse::<Ipv4Addr>(),
                bits.parse::<u32>(),
                host.parse::<Ipv4Addr>(),
            ) {
                (Ok(net), Ok(bits), Ok(ip)) if bits <= 32 => {
                    let mask = if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    };
                    u32::from(net) & mask == u32::from(ip) & mask
                }
                _ => false,
            };
        }
        pattern == host
    }
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host == "::1"
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// Pulls hosts and IPs out of a command-line argument, if it looks like one.
/// Handles `https://user@host:8080/path`, `host:port`, `--url=...` and bare IPs/CIDRs.
pub fn host_in_arg(arg: &str) -> Option<String> {
    let arg = arg
        .split_once('=')
        .filter(|(k, _)| k.starts_with('-'))
        .map_or(arg, |(_, v)| v);
    if arg.starts_with('-') {
        return None;
    }
    let rest = arg.split_once("://").map_or(arg, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return None;
    }
    let is_ip = host
        .split('/')
        .next()
        .is_some_and(|h| h.parse::<std::net::IpAddr>().is_ok());
    let has_scheme = arg.contains("://");
    // Without a scheme, `main.rs` or `targets.txt` are far more likely files than hosts. The few
    // real TLDs that collide (.rs, .py, .sh, .md) are covered by the egress proxy instead.
    let is_domain = looks_like_domain(host) && (has_scheme || !has_file_extension(host));
    (is_ip || is_domain || has_scheme && host == "localhost").then(|| host.to_string())
}

const FILE_EXTENSIONS: &[&str] = &[
    "rs", "py", "sh", "js", "ts", "md", "txt", "json", "yaml", "yml", "toml", "sol", "go", "rb",
    "php", "log", "lock", "conf", "cfg", "ini", "out", "bin", "zip", "tar", "gz", "pdf", "png",
    "jpg", "csv", "xml", "html", "css", "db", "sql", "pem", "key", "env", "lst", "list",
];

fn has_file_extension(host: &str) -> bool {
    host.rsplit('.')
        .next()
        .is_some_and(|ext| FILE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn looks_like_domain(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            domains: vec!["example.com".into(), "*.api.example.com".into()],
            ips: vec!["10.1.0.0/16".into(), "203.0.113.7".into()],
            addresses: vec!["0xAbC".into()],
            exclude: vec!["admin.api.example.com".into(), "10.1.9.9".into()],
        }
    }

    #[test]
    fn domains_exact_and_wildcard() {
        let s = scope();
        assert_eq!(s.check_host("example.com"), Verdict::InScope);
        assert_eq!(s.check_host("EXAMPLE.com."), Verdict::InScope);
        assert_eq!(s.check_host("www.example.com"), Verdict::OutOfScope);
        assert_eq!(s.check_host("v1.api.example.com"), Verdict::InScope);
        assert_eq!(s.check_host("api.example.com"), Verdict::OutOfScope);
        assert_eq!(s.check_host("evilapi.example.com"), Verdict::OutOfScope);
        assert_eq!(s.check_host("notexample.com"), Verdict::OutOfScope);
    }

    #[test]
    fn exclude_beats_allow() {
        let s = scope();
        assert_eq!(s.check_host("admin.api.example.com"), Verdict::OutOfScope);
        assert_eq!(s.check_host("10.1.9.9"), Verdict::OutOfScope);
    }

    #[test]
    fn cidr_and_exact_ip() {
        let s = scope();
        assert_eq!(s.check_host("10.1.200.3"), Verdict::InScope);
        assert_eq!(s.check_host("10.2.0.1"), Verdict::OutOfScope);
        assert_eq!(s.check_host("203.0.113.7"), Verdict::InScope);
        assert_eq!(s.check_host("203.0.113.8"), Verdict::OutOfScope);
    }

    #[test]
    fn loopback_is_always_in_scope() {
        let s = Scope::default();
        assert_eq!(s.check_host("localhost"), Verdict::InScope);
        assert_eq!(s.check_host("127.0.0.1"), Verdict::InScope);
        assert_eq!(s.check_host("8.8.8.8"), Verdict::OutOfScope);
    }

    #[test]
    fn explicit_check_has_no_loopback_exemption() {
        let s = scope();
        assert_eq!(s.check_host_explicit("127.0.0.1"), Verdict::OutOfScope);
        assert_eq!(s.check_host_explicit("localhost"), Verdict::OutOfScope);
        assert_eq!(s.check_host_explicit("10.1.2.3"), Verdict::InScope);
        assert_eq!(s.check_host_explicit("example.com"), Verdict::InScope);
        assert_eq!(
            s.check_host_explicit("10.1.9.9"),
            Verdict::OutOfScope,
            "exclude still wins"
        );
    }

    #[test]
    fn addresses_are_case_insensitive() {
        let s = scope();
        assert_eq!(s.check_address("0xabc"), Verdict::InScope);
        assert_eq!(s.check_address("0xdef"), Verdict::OutOfScope);
    }

    #[test]
    fn extracts_hosts_from_arguments() {
        let cases = [
            (
                "https://user:pw@Example.com:8443/a?b=c",
                Some("Example.com"),
            ),
            ("http://[::1]:8545", Some("::1")),
            ("example.com/path", Some("example.com")),
            ("--url=https://api.example.com/x", Some("api.example.com")),
            ("10.1.2.3", Some("10.1.2.3")),
            ("10.0.0.0/24", Some("10.0.0.0")),
            ("main.rs", None),
            ("-v", None),
            ("--rpc-url", None),
            ("Cargo.toml", None),
            ("targets.txt", None),
            ("http://app.sh/x", Some("app.sh")),
            ("1.2.3", None),
        ];
        for (arg, want) in cases {
            assert_eq!(host_in_arg(arg).as_deref(), want, "{arg}");
        }
    }

    #[test]
    fn yaml_round_trip_and_unknown_keys() {
        let s: Scope = serde_yaml_ng::from_str("domains: [a.com]\nips: ['1.2.3.4']\n").unwrap();
        assert_eq!(s.domains, vec!["a.com"]);
        assert!(serde_yaml_ng::from_str::<Scope>("domian: [a.com]").is_err());
    }
}
