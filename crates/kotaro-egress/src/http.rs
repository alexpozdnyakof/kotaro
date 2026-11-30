//! HTTP proxying: `CONNECT host:port` for TLS, and absolute-form requests for plain HTTP.

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::{Egress, read_head, tunnel};

fn parse_authority(s: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .map_or(Some(default_port), |p| p.parse().ok())?;
        return Some((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => Some((h.to_string(), p.parse().ok()?)),
        _ => (!s.is_empty()).then(|| (s.to_string(), default_port)),
    }
}

async fn reject(client: &mut TcpStream, status: &str, why: &str) -> std::io::Result<()> {
    let body = format!("kotaro-egress: {why}\n");
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(resp.as_bytes()).await
}

pub(crate) async fn handle(egress: &Egress, mut client: TcpStream) -> std::io::Result<()> {
    let head = read_head(&mut client).await?;
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return reject(&mut client, "400 Bad Request", "malformed request").await;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority(target, 443) else {
            return reject(&mut client, "400 Bad Request", "bad CONNECT target").await;
        };
        return match egress.open(&host, port).await {
            Ok(mut upstream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                tunnel(&mut client, &mut upstream).await;
                Ok(())
            }
            Err(d) => reject(&mut client, "403 Forbidden", &d.to_string()).await,
        };
    }

    // Plain HTTP: the target is an absolute URI.
    let Some(rest) = target.strip_prefix("http://") else {
        return reject(
            &mut client,
            "400 Bad Request",
            "only absolute http:// targets and CONNECT are supported",
        )
        .await;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let Some((host, port)) = parse_authority(authority, 80) else {
        return reject(&mut client, "400 Bad Request", "bad target").await;
    };
    let mut upstream = match egress.open(&host, port).await {
        Ok(u) => u,
        Err(d) => return reject(&mut client, "403 Forbidden", &d.to_string()).await,
    };
    // Forward the request in origin form and close after one exchange, so the proxy never has
    // to parse bodies or keep-alive state.
    let mut forwarded = format!("{method} {path} {version}\r\n");
    for line in lines.filter(|l| !l.is_empty()) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-") || lower.starts_with("connection:") {
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    upstream.write_all(forwarded.as_bytes()).await?;
    tunnel(&mut client, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_authorities() {
        assert_eq!(
            parse_authority("example.com:8443", 443),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(
            parse_authority("example.com", 80),
            Some(("example.com".into(), 80))
        );
        assert_eq!(parse_authority("[::1]:9", 80), Some(("::1".into(), 9)));
        assert_eq!(parse_authority("[::1]", 80), Some(("::1".into(), 80)));
        assert_eq!(parse_authority("host:notaport", 80), None);
        assert_eq!(parse_authority("", 80), None);
    }
}
