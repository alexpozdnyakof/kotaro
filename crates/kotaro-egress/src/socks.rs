//! SOCKS5 (RFC 1928), no authentication, CONNECT only.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Denied, Egress, tunnel};

const REP_OK: u8 = 0x00;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ATYP_UNSUPPORTED: u8 = 0x08;

async fn reply(client: &mut TcpStream, code: u8) -> std::io::Result<()> {
    client
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}

pub(crate) async fn handle(egress: &Egress, mut client: TcpStream) -> std::io::Result<()> {
    // Greeting: VER NMETHODS METHODS...
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        return client.write_all(&[0x05, 0xff]).await;
    }
    client.write_all(&[0x05, 0x00]).await?;

    // Request: VER CMD RSV ATYP ADDR PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    if req[1] != 0x01 {
        return reply(&mut client, REP_CMD_UNSUPPORTED).await;
    }
    let host = match req[3] {
        0x01 => {
            let mut a = [0u8; 4];
            client.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        0x04 => {
            let mut a = [0u8; 16];
            client.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return reply(&mut client, REP_ATYP_UNSUPPORTED).await,
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);

    match egress.open(&host, port).await {
        Ok(mut upstream) => {
            reply(&mut client, REP_OK).await?;
            tunnel(&mut client, &mut upstream).await;
            Ok(())
        }
        Err(Denied::OutOfScope(_) | Denied::ForbiddenAddress(_)) => {
            reply(&mut client, REP_NOT_ALLOWED).await
        }
        Err(Denied::Unresolvable(_)) => reply(&mut client, REP_HOST_UNREACHABLE).await,
    }
}
