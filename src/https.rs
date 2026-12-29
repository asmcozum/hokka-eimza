// SPDX-License-Identifier: GPL-3.0-or-later
//! İzin verilen sunuculara tek istek. PIN hiçbir zaman gönderilmez.
use crate::tls::Stream;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// `who`: hata iletilerindeki sunucu adı. Yalnızca 200 yanıtının gövdesi döner, en çok `limit` bayt.
pub fn post(who: &str, host: &str, path: &str, kind: &str, body: &[u8], wait: u64, limit: u64) -> Result<Vec<u8>, String> {
    let head = format!("POST {path} HTTP/1.0\r\nHost: {host}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n", body.len());
    send(who, host, head, body, wait, limit)
}

pub fn get(who: &str, host: &str, path: &str, limit: u64) -> Result<Vec<u8>, String> {
    send(who, host, format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n"), &[], 15, limit)
}

/// Sunucunun adresleri sırayla denenir: IPv6 adresi olan sunucuya IPv6'sı çalışmayan ağdan da ulaşılır.
fn connect(addresses: impl Iterator<Item = SocketAddr>) -> std::io::Result<TcpStream> {
    let mut last = std::io::ErrorKind::NotFound.into();
    for address in addresses.take(4) {
        match TcpStream::connect_timeout(&address, Duration::from_secs(8)) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// HTTP/1.0: yanıt parçalı (chunked) gelmez, bağlantı kapanınca biter.
fn send(who: &str, host: &str, head: String, body: &[u8], wait: u64, limit: u64) -> Result<Vec<u8>, String> {
    let network = |e: std::io::Error| format!("{who} sunucusuna ulaşılamadı: {}", e.kind());
    let tcp = connect((host, 443).to_socket_addrs().map_err(network)?).map_err(network)?;
    let _ = tcp.set_nodelay(true);
    tcp.set_read_timeout(Some(Duration::from_secs(wait))).map_err(network)?;
    tcp.set_write_timeout(Some(Duration::from_secs(8))).map_err(network)?;
    let mut tls = Stream::connect(host, tcp).map_err(|_| format!("{who} sunucusuyla güvenli bağlantı kurulamadı."))?;
    let head = format!("{head}User-Agent: Hokka/{}\r\n\r\n", env!("CARGO_PKG_VERSION"));
    tls.write_all(head.as_bytes()).and_then(|_| tls.write_all(body)).and_then(|_| tls.flush()).map_err(network)?;
    let mut reply = Vec::new();
    let read = (&mut tls).take(limit).read_to_end(&mut reply);
    let Some(split) = reply.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(read.err().map_or(format!("{who} sunucusu boş yanıt verdi."), network));
    };
    let status = String::from_utf8_lossy(&reply[..split]).lines().next().unwrap_or("").to_string();
    if status.split(' ').nth(1) != Some("200") {
        return Err(format!("{who} sunucusu hata verdi: {}", crate::http::clean(&status)));
    }
    Ok(reply.split_off(split + 4))
}

#[cfg(test)]
mod tests {
    #[test]
    fn next_address_is_tried() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        let closed = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        assert_eq!(super::connect([closed, open].into_iter()).unwrap().peer_addr().unwrap(), open);
        assert!(super::connect([closed].into_iter()).is_err() && super::connect(std::iter::empty()).is_err());
    }
}
