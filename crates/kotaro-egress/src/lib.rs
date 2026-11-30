//! The egress proxy: the only way out of the sandbox. It speaks HTTP (CONNECT and plain
//! proxying) and SOCKS5, resolves names itself, and connects only to targets that `scope.yaml`
//! allows. Every decision goes to the journal.

mod http;
mod socks;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use kotaro_security::{Journal, JournalRecord, Scope, Verdict};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    OutOfScope(String),
    /// The name resolved only to addresses that are not allowed (private, loopback, metadata).
    ForbiddenAddress(String),
    Unresolvable(String),
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Denied::OutOfScope(h) => write!(f, "`{h}` is out of scope"),
            Denied::ForbiddenAddress(h) => {
                write!(f, "`{h}` resolves only to private or local addresses")
            }
            Denied::Unresolvable(h) => write!(f, "cannot resolve `{h}`"),
        }
    }
}

pub struct Egress {
    scope: Scope,
    journal: Option<Arc<Journal>>,
}

/// Addresses a public target should never resolve to. Reaching them from the sandbox would
/// turn a scoped domain into a way to attack the host's network or cloud metadata service.
fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])) // CGNAT
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link local
                || v6.to_ipv4_mapped().is_some_and(|v4| is_internal(IpAddr::V4(v4)))
        }
    }
}

impl Egress {
    pub fn new(scope: Scope, journal: Option<Arc<Journal>>) -> Self {
        Self { scope, journal }
    }

    /// Decides where a connection to `host:port` may go, and returns the address to dial.
    /// The address is resolved once here and then used directly, so a second DNS answer cannot
    /// redirect the connection (DNS rebinding).
    pub async fn authorize(&self, host: &str, port: u16) -> Result<SocketAddr, Denied> {
        let is_ip = host.parse::<IpAddr>().ok();
        if self.scope.check_host_explicit(host) == Verdict::OutOfScope {
            return Err(Denied::OutOfScope(host.to_string()));
        }
        if let Some(ip) = is_ip {
            // An IP literal that the scope names explicitly (even a private one) is the user's call.
            return Ok(SocketAddr::new(ip, port));
        }
        let addrs: Vec<SocketAddr> = lookup_host((host, port))
            .await
            .map_err(|_| Denied::Unresolvable(host.to_string()))?
            .collect();
        if addrs.is_empty() {
            return Err(Denied::Unresolvable(host.to_string()));
        }
        addrs
            .into_iter()
            .find(|a| {
                !is_internal(a.ip())
                    || self.scope.check_host_explicit(&a.ip().to_string()) == Verdict::InScope
            })
            .ok_or_else(|| Denied::ForbiddenAddress(host.to_string()))
    }

    fn log(&self, target: &str, decision: &str, detail: &str) {
        if let Some(j) = &self.journal {
            let _ = j.append(JournalRecord {
                agent_id: "egress".into(),
                task_id: String::new(),
                kind: "egress".into(),
                tool: "proxy".into(),
                summary: target.to_string(),
                class: "recon".into(),
                decision: decision.to_string(),
                result: (!detail.is_empty()).then(|| detail.to_string()),
            });
        }
    }

    /// Authorizes, journals and connects.
    pub(crate) async fn open(&self, host: &str, port: u16) -> Result<TcpStream, Denied> {
        let target = format!("{host}:{port}");
        let addr = match self.authorize(host, port).await {
            Ok(a) => a,
            Err(d) => {
                self.log(&target, "denied", &d.to_string());
                return Err(d);
            }
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                self.log(&target, "allowed", &addr.to_string());
                Ok(s)
            }
            _ => {
                self.log(&target, "allowed", "connect failed");
                Err(Denied::Unresolvable(target))
            }
        }
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let this = self.clone();
            tokio::spawn(async move {
                let _ = this.handle(stream).await;
            });
        }
    }

    async fn handle(&self, mut client: TcpStream) -> std::io::Result<()> {
        let mut first = [0u8; 1];
        if client.peek(&mut first).await? == 0 {
            return Ok(());
        }
        if first[0] == 0x05 {
            socks::handle(self, client).await
        } else {
            http::handle(self, client).await
        }
    }
}

/// Copies both directions until either side closes.
pub(crate) async fn tunnel<A, B>(a: &mut A, b: &mut B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(a, b).await;
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;
}

/// Reads one byte-line (up to CRLF) with a cap, for the HTTP request head.
pub(crate) async fn read_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        if stream.read(&mut byte).await? == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "bad request head",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn egress(domains: &[&str], ips: &[&str]) -> Egress {
        Egress::new(
            Scope {
                domains: domains.iter().map(|s| s.to_string()).collect(),
                ips: ips.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
            None,
        )
    }

    #[test]
    fn internal_address_detection() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "93.184.216.34", "2606:4700::1111", "100.63.0.1"] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn out_of_scope_targets_are_denied_without_resolving() {
        let e = egress(&["example.com"], &[]);
        assert_eq!(
            e.authorize("evil.org", 443).await,
            Err(Denied::OutOfScope("evil.org".into()))
        );
        assert!(
            matches!(
                e.authorize("127.0.0.1", 80).await,
                Err(Denied::OutOfScope(_))
            ),
            "loopback is not exempt"
        );
        assert!(matches!(
            e.authorize("169.254.169.254", 80).await,
            Err(Denied::OutOfScope(_))
        ));
    }

    #[tokio::test]
    async fn explicit_ips_are_allowed_even_when_private() {
        let e = egress(&[], &["10.1.0.0/16"]);
        assert_eq!(
            e.authorize("10.1.2.3", 8080).await.unwrap(),
            "10.1.2.3:8080".parse().unwrap()
        );
        assert!(e.authorize("10.2.0.1", 80).await.is_err());
    }

    #[tokio::test]
    async fn a_scoped_name_that_points_inside_is_refused() {
        // `localhost` resolves to loopback. Naming it in the scope must not open the host's
        // own services to the sandbox through the back door.
        let e = egress(&["localhost"], &[]);
        assert_eq!(
            e.authorize("localhost", 80).await,
            Err(Denied::ForbiddenAddress("localhost".into()))
        );
    }

    #[tokio::test]
    async fn unresolvable_names_are_reported() {
        let e = egress(&["no-such-host.invalid"], &[]);
        assert!(matches!(
            e.authorize("no-such-host.invalid", 80).await,
            Err(Denied::Unresolvable(_))
        ));
    }
}
