use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kotaro_egress::Egress;
use kotaro_security::{Journal, Redactor, Scope, verify_journal};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A target that echoes what it receives and counts connections.
async fn echo_server() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, hits)
}

async fn proxy(scope: Scope, journal: Option<Arc<Journal>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(Arc::new(Egress::new(scope, journal)).serve(listener));
    port
}

fn scope_with_ip(ip: &str) -> Scope {
    Scope {
        ips: vec![ip.into()],
        ..Default::default()
    }
}

async fn read_all_timeout(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn connect_tunnels_to_an_allowed_target() {
    let (target, hits) = echo_server().await;
    let p = proxy(scope_with_ip("127.0.0.1"), None).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = c.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    c.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    c.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn connect_to_an_out_of_scope_target_is_forbidden_and_never_dialled() {
    let (target, hits) = echo_server().await;
    let p = proxy(scope_with_ip("203.0.113.9"), None).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_all_timeout(&mut c).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.contains("out of scope"), "{resp}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the target must never see the connection"
    );
}

#[tokio::test]
async fn an_empty_scope_refuses_everything() {
    let (target, hits) = echo_server().await;
    let p = proxy(Scope::default(), None).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_all_timeout(&mut c).await.starts_with("HTTP/1.1 403"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn plain_http_is_forwarded_in_origin_form_without_proxy_headers() {
    let target_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = target_l.local_addr().unwrap().port();
    let seen = tokio::spawn(async move {
        let (mut s, _) = target_l.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = s.read(&mut buf).await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
            .await
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });
    let p = proxy(scope_with_ip("127.0.0.1"), None).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(
        format!("GET http://127.0.0.1:{target}/a?b=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let resp = read_all_timeout(&mut c).await;
    assert!(
        resp.starts_with("HTTP/1.1 200") && resp.ends_with("hi"),
        "{resp}"
    );
    let request = seen.await.unwrap();
    assert!(request.starts_with("GET /a?b=1 HTTP/1.1\r\n"), "{request}");
    assert!(
        !request.to_lowercase().contains("proxy-connection"),
        "{request}"
    );
    assert!(request.contains("Connection: close"));
}

async fn socks_connect(proxy_port: u16, atyp_addr: &[u8], port: u16) -> (TcpStream, u8) {
    let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    c.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(atyp_addr);
    req.extend_from_slice(&port.to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    (c, rep[1])
}

#[tokio::test]
async fn socks5_allows_in_scope_and_refuses_the_rest() {
    let (target, hits) = echo_server().await;
    let p = proxy(scope_with_ip("127.0.0.1"), None).await;

    let (mut c, code) = socks_connect(p, &[1, 127, 0, 0, 1], target).await;
    assert_eq!(code, 0);
    c.write_all(b"yo").await.unwrap();
    let mut echo = [0u8; 2];
    c.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"yo");

    let (_c, code) = socks_connect(p, &[1, 203, 0, 113, 5], 80).await;
    assert_eq!(code, 2, "ipv4 outside scope");
    let name = b"evil.example.org";
    let mut addr = vec![3, name.len() as u8];
    addr.extend_from_slice(name);
    let (_c, code) = socks_connect(p, &addr, 80).await;
    assert_eq!(code, 2, "domain outside scope");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn socks5_rejects_unsupported_commands() {
    let p = proxy(scope_with_ip("127.0.0.1"), None).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    c.read_exact(&mut g).await.unwrap();
    // BIND (0x02) is not supported.
    c.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 7);
}

#[tokio::test]
async fn garbage_does_not_crash_the_proxy() {
    let (target, _) = echo_server().await;
    let p = proxy(scope_with_ip("127.0.0.1"), None).await;
    for junk in [
        &b"\x00\x01\x02"[..],
        b"GET\r\n\r\n",
        b"CONNECT\r\n\r\n",
        b"CONNECT a:b HTTP/1.1\r\n\r\n",
    ] {
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        c.write_all(junk).await.unwrap();
        let _ = read_all_timeout(&mut c).await;
    }
    // Still serving.
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let n = c.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn every_decision_is_journaled_with_an_intact_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("egress.jsonl");
    let journal = Arc::new(Journal::open(&path, Redactor::default()).unwrap());
    let (target, _) = echo_server().await;
    let p = proxy(scope_with_ip("127.0.0.1"), Some(journal)).await;

    let mut ok = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    ok.write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let _ = ok.read(&mut buf).await.unwrap();
    let mut bad = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    bad.write_all(b"CONNECT 203.0.113.9:80 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let _ = read_all_timeout(&mut bad).await;

    assert_eq!(verify_journal(&path).unwrap(), 2);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("\"decision\":\"allowed\"") && text.contains("\"decision\":\"denied\""),
        "{text}"
    );
    assert!(text.contains("203.0.113.9:80"));
}
