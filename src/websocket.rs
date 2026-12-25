// SPDX-License-Identifier: GPL-3.0-or-later
//! GİB ve TOBB sayfalarının kullandığı WebSocket (RFC 6455): el sıkışma ve çerçeveler.
use crate::http::{Head, respond};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::io::{BufReader, ErrorKind, Read, Result, Write};
use zeroize::Zeroizing;

/// Bağlantıyı kurar ve sayfanın adresini verir; istek uygun değilse 403 döner ve None verir.
pub(crate) fn accept<S: Read + Write>(
    reader: &mut BufReader<S>,
    who: &str,
    request: &str,
    port: u16,
    allowed: impl Fn(&str) -> bool,
) -> Result<Option<String>> {
    let Some(head) = Head::read(reader)? else { return Ok(None) };
    let key = head.get("sec-websocket-key");
    let valid = head.is_local(port)
        && head.line.starts_with(request)
        && !key.is_empty()
        && head.get("upgrade").eq_ignore_ascii_case("websocket");
    match head.origin(who, allowed).filter(|_| valid) {
        Some(origin) => accept_key(reader.get_mut(), key).map(|_| Some(origin)),
        None => respond(reader.get_mut(), "403 Forbidden", "text/plain", "", None).map(|_| None),
    }
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..80 {
            w[i] = if i < 16 {
                u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]])
            } else {
                (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1)
            };
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (s, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0; 20];
    for (chunk, v) in out.chunks_mut(4).zip(h) {
        chunk.copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// WebSocket el sıkışmasının yanıtı.
fn accept_key<W: Write>(w: &mut W, key: &str) -> Result<()> {
    let accept = STANDARD.encode(sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()));
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                            Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    w.write_all(response.as_bytes())?;
    w.flush()
}

pub(crate) fn send<W: Write>(w: &mut W, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut frame = vec![0x80 | opcode];
    match payload.len() {
        n if n < 126 => frame.push(n as u8),
        n if n <= 0xFFFF => {
            frame.push(126);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            frame.push(127);
            frame.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    w.write_all(&frame)?;
    w.flush()
}

/// (son parça mı, işlem kodu, maskesi çözülmüş veri). Maskesiz veya aşırı büyük çerçeve bağlantıyı bitirir.
pub(crate) fn read<R: Read>(r: &mut R, max: usize) -> Result<(bool, u8, Zeroizing<Vec<u8>>)> {
    let bad = || std::io::Error::from(ErrorKind::InvalidData);
    let mut head = [0; 2];
    r.read_exact(&mut head)?;
    if head[0] & 0x70 != 0 || head[1] & 0x80 == 0 {
        return Err(bad());
    }
    let length = match head[1] & 0x7F {
        126 => {
            let mut b = [0; 2];
            r.read_exact(&mut b)?;
            u16::from_be_bytes(b) as u64
        }
        127 => {
            let mut b = [0; 8];
            r.read_exact(&mut b)?;
            u64::from_be_bytes(b)
        }
        n => n as u64,
    };
    if length > max as u64 {
        return Err(bad());
    }
    let mut mask = [0; 4];
    r.read_exact(&mut mask)?;
    let mut data = Zeroizing::new(vec![0; length as usize]);
    r.read_exact(&mut data)?;
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok((head[0] & 0x80 != 0, head[0] & 0x0F, data))
}
