// SPDX-License-Identifier: GPL-3.0-or-later
//! Site arayüzlerinin ortak katmanı: HTTP isteğini okuma, sayfa ve adres denetimi, yanıt, JSON alanları.
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::io::{BufRead, ErrorKind, Read, Result, Write};
use zeroize::Zeroizing;

/// "https://ad[:kapı]" adresindeki küçük harfli sunucu adı; başka her biçim için None.
pub(crate) fn host_name(origin: &str) -> Option<String> {
    let host = origin.strip_prefix("https://")?.to_ascii_lowercase();
    let (name, port) = host.split_once(':').unwrap_or((&host, ""));
    (port.bytes().all(|b| b.is_ascii_digit()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        .then(|| name.to_string())
}

/// Karta erişmek için izin isteyebilecek sayfa: https ve düzgün bir sunucu adı. Son söz kullanıcınındır (`onay`).
pub fn is_site(origin: &str) -> bool {
    host_name(origin).is_some_and(|n| n.contains('.') && !n.starts_with('.') && !n.ends_with('.'))
}

/// Sayfanın sunucusu `names` içindeki adlardan biri veya onun alt adı mı.
pub(crate) fn is_under(origin: &str, names: &[&str]) -> bool {
    host_name(origin)
        .is_some_and(|n| names.iter().any(|d| n.strip_suffix(d).is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))))
}

/// Dışarıdan gelen metin günlüğe satır uyduramasın.
pub(crate) fn clean(s: &str) -> String {
    s.chars().take(80).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Gövdesi boş, uzunluğu yazılmamış veya sınırı aşan istek.
pub(crate) const TOO_LARGE: &str = "413 Content Too Large";

fn read_line<R: BufRead>(r: &mut R) -> Result<String> {
    let mut line = Vec::new();
    r.take(8192).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

/// İstek satırı ve başlıklar.
pub(crate) struct Head {
    pub line: String,
    headers: HashMap<String, String>,
}

impl Head {
    /// Aşırı uzun başlık listesi için None.
    pub fn read<R: BufRead>(reader: &mut R) -> Result<Option<Head>> {
        let line = read_line(reader)?;
        let mut headers = HashMap::new();
        for _ in 0..=100 {
            let header = read_line(reader)?;
            if header.is_empty() {
                return Ok(Some(Head { line, headers }));
            }
            if let Some((k, v)) = header.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        Ok(None)
    }

    /// Başlığın değeri; yoksa boş.
    pub fn get(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    /// İstek bu bilgisayarın yerel adına mı yapılmış (DNS rebinding'e karşı).
    pub fn is_local(&self, port: u16) -> bool {
        ["localhost", "127.0.0.1", "[::1]"].iter().any(|n| self.get("host").eq_ignore_ascii_case(&format!("{n}:{port}")))
    }

    /// İsteği yapan sayfa izinliyse adresi; değilse günlüğe yazılır.
    pub fn origin(&self, who: &str, allowed: impl Fn(&str) -> bool) -> Option<String> {
        let origin = self.get("origin");
        if allowed(origin) {
            return Some(origin.to_string());
        }
        println!("Reddedilen origin ({who}): {}", if origin.is_empty() { "(yok)".into() } else { clean(origin) });
        None
    }

    /// İstek gövdesi; uzunluğu yazılmamış, boş veya `max` baytı aşıyorsa None.
    pub fn body<R: Read>(&self, reader: &mut R, max: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let length = self.get("content-length").parse().unwrap_or(0);
        if length == 0 || length > max {
            return Ok(None);
        }
        let mut body = Zeroizing::new(vec![0; length]);
        reader.read_exact(&mut body)?;
        Ok(Some(body))
    }
}

/// `origin`: yanıtın verildiği sayfa; reddedilen istekte None.
pub(crate) fn respond<W: Write>(w: &mut W, status: &str, kind: &str, body: &str, origin: Option<&str>) -> Result<()> {
    let allow = origin.map(|o| format!("Access-Control-Allow-Origin: {o}\r\n")).unwrap_or_default();
    let message = format!(
        "HTTP/1.1 {status}\r\n{allow}Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, Accept, Cache-Control\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Private-Network: true\r\n\
         Content-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    w.write_all(message.as_bytes())?;
    w.flush()
}

/// JSON isteğindeki metin alanı; yoksa boş.
pub(crate) fn text<'a>(request: &'a Map<String, Value>, key: &str) -> &'a str {
    request.get(key).and_then(Value::as_str).unwrap_or("")
}

/// PIN'i istekten çıkarır; bırakılınca bellekten silinir.
pub(crate) fn take_pin(request: &mut Map<String, Value>, key: &str) -> Zeroizing<String> {
    Zeroizing::new(match request.remove(key) {
        Some(Value::String(pin)) => pin,
        _ => String::new(),
    })
}

/// Desteklenmeyen isteğin günlük satırı. Yalnızca alan adları yazılır, değerler yazılmaz.
pub(crate) fn unsupported(who: &str, action: &str, request: &Map<String, Value>) {
    let fields: Vec<String> = request.keys().map(|k| clean(k)).collect();
    println!("Desteklenmeyen işlem ({who}) {}: {}", clean(action), fields.join(" "));
}
