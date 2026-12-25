// SPDX-License-Identifier: GPL-3.0-or-later
//! TOBB e-İmza arayüzü (ws://localhost:14950/tamgaservergate).
//! İstek XML metni, yanıt XML taşıyan ikili çerçeve.
//! Kart/sertifika listesi, PIN doğrulama ve CAdES-BES imza; PAdES, XAdES, EYP ve ek imza yok.
use crate::erisim::Guarded;
use crate::http::{clean, is_site};
use crate::token::{Entry, Error, TokenService};
use crate::websocket;
use crate::zaman::{parts, turkey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Arc;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const PORT: u16 = 14950;
pub(crate) const ORIGIN: &str = "https://eimza.tobb.org.tr";
/// İmzalanacak veri isteğin içinde base64 olarak gelir.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;

/// Sayfa betiğindeki hata kodları.
const INTERNAL: u32 = 40000;
const PIN_LOCKED: u32 = 30000;
const PIN_WRONG: u32 = 50001;
const NO_CARD_LIST: u32 = 50002;
const NO_CERTIFICATE_LIST: u32 = 50003;
const CARD_NOT_PRESENT: u32 = 50004;
const BAD_DATA: u32 = 50005;
const UNREADABLE: u32 = 50010;
const UNKNOWN_REQUEST: u32 = 50011;
const BAD_PARAMETER: u32 = 50023;
const MISSING_PARAMETER: u32 = 50024;

fn escape(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).fold(String::with_capacity(s.len()), |mut out, c| {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
        out
    })
}

/// Tek ayırmada çözer: PIN'in bellekte kopyası kalmasın.
fn unescape(mut s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    'next: while let Some(c) = s.chars().next() {
        for (entity, plain) in [("&lt;", '<'), ("&gt;", '>'), ("&quot;", '"'), ("&apos;", '\''), ("&amp;", '&')] {
            if let Some(rest) = s.strip_prefix(entity) {
                out.push(plain);
                s = rest;
                continue 'next;
            }
        }
        out.push(c);
        s = &s[c.len_utf8()..];
    }
    out
}

/// İlk `<name ...>` etiketinin (nitelikleri, sonrası). Tarayıcının XMLSerializer çıktısı içindir: niteliklerde `>` kaçırılmıştır.
fn element<'a>(xml: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let open = format!("<{name}");
    xml.match_indices(&open).find_map(|(i, _)| {
        let rest = &xml[i + open.len()..];
        rest.starts_with([' ', '>', '/']).then(|| rest.split_once('>')).flatten()
    })
}

fn text(xml: &str, name: &str) -> Zeroizing<String> {
    match element(xml, name) {
        Some((attributes, rest)) if !attributes.ends_with('/') => unescape(rest.split('<').next().unwrap_or("")),
        _ => Default::default(),
    }
}

fn attribute<'a>(xml: &'a str, name: &str, key: &str) -> &'a str {
    element(xml, name)
        .and_then(|(attributes, _)| attributes.split_once(&format!(" {key}=\"")))
        .and_then(|(_, rest)| rest.split_once('"'))
        .map_or("", |(value, _)| value)
}

fn code(e: Error) -> u32 {
    println!("tobb hatası: {e}");
    match e {
        Error::PinIncorrect | Error::PinLength => PIN_WRONG,
        Error::Lost => CARD_NOT_PRESENT,
        Error::PinLocked => PIN_LOCKED,
        Error::Blocked | Error::Other(_) => INTERNAL,
    }
}

/// Liste ayırıcıları ad alanlarında geçerse sayfa listeyi yanlış böler.
fn plain(s: &str) -> String {
    s.replace(['|', '#', '~', ';'], " ")
}

/// "2.09.2026 08:22:55" (Türkiye saati)
fn date(time: OffsetDateTime) -> String {
    let [y, m, d, h, min, s] = parts(turkey(time));
    format!("{}.{m}.{y} {h}:{min}:{s}", d.trim_start_matches('0'))
}

fn describe(e: &Entry, separator: &str) -> String {
    let c = &e.info;
    // Sayfa son alanı doğrudan koşulda kullanır: "False" metni de doğru sayılırdı, bu yüzden boş bırakılır.
    let valid = if c.is_expired() { "" } else { "True" };
    let (start, end) = (date(c.not_before), date(c.not_after));
    [
        &c.serial_decimal,
        &plain(&c.common_name),
        &plain(&c.subject_serial),
        "TR",
        &start,
        &end,
        &plain(&c.issuer_organization),
        valid,
    ]
    .join(separator)
}

fn certificates(entries: &[Arc<Entry>], only_valid: bool, separator: &str) -> Vec<String> {
    entries.iter().filter(|e| !(only_valid && e.info.is_expired())).map(|e| describe(e, separator)).collect()
}

/// Sayfa boş listeyi hata değil, sonuç yerine yazılan kodla anlar.
fn or_empty(list: Vec<String>, separator: &str, code: u32) -> String {
    if list.is_empty() { code.to_string() } else { list.join(separator) }
}

fn dispatch(service: &TokenService, xml: &str, kind: &str) -> Result<String, u32> {
    // Sayfa kartı seri numarasıyla seçer.
    let find = || {
        let wanted = text(xml, "terminal");
        service.list_terminals().into_iter().map(|t| t.slot).find(|&s| service.serial(s).is_some_and(|n| plain(&n) == *wanted))
    };
    let slot = || find().ok_or(CARD_NOT_PRESENT);
    let complete = || {
        if text(xml, "terminal").is_empty() || text(xml, "sertifika").is_empty() || text(xml, "pin").is_empty() {
            Err(MISSING_PARAMETER)
        } else {
            Ok(())
        }
    };
    let only_valid = text(xml, "gecerlisertifikalar").as_str() == "true";
    match kind {
        "1000011" => {
            let cards = service
                .list_terminals()
                .iter()
                .filter_map(|t| Some(format!("{}|{}", plain(&service.serial(t.slot)?), plain(&t.name))))
                .collect();
            Ok(or_empty(cards, "#", NO_CARD_LIST))
        }
        "1000012" => {
            let entries = find().map_or(Ok(Vec::new()), |slot| service.list_certificates(slot)).map_err(code)?;
            Ok(or_empty(certificates(&entries, only_valid, "|"), "#", NO_CERTIFICATE_LIST))
        }
        "1000019" => {
            let mut cards = Vec::new();
            for (t, entries) in service.cards().map_err(code)? {
                let Some(serial) = service.serial(t.slot) else { continue };
                let list = certificates(&entries, only_valid, ";;;");
                let mut card = format!("{}#{}", plain(&serial), plain(&t.name));
                if !list.is_empty() {
                    card = format!("{card}#{}", list.join("~"));
                }
                cards.push(card);
            }
            Ok(or_empty(cards, "|", NO_CARD_LIST))
        }
        "1003" => {
            complete()?;
            service.verify_pin(slot()?, &text(xml, "sertifika"), &text(xml, "pin")).map(|_| "OK".into()).map_err(code)
        }
        "1000" => {
            complete()?;
            let field = |key| attribute(xml, "imzalanacakveri", key);
            let attached = match (field("signaturetype"), field("signaturepackaging")) {
                ("1", "0") => true,
                ("1", "1") => false,
                (kind, packaging) => {
                    println!("Desteklenmeyen imza (tobb): tür {} paket {}", clean(kind), clean(packaging));
                    return Err(BAD_PARAMETER);
                }
            };
            let content = STANDARD.decode(field("base64")).ok().filter(|c| !c.is_empty()).ok_or(BAD_DATA)?;
            service
                .sign_cades(slot()?, &text(xml, "sertifika"), &text(xml, "pin"), &content, attached, true)
                .map(|cms| STANDARD.encode(cms))
                .map_err(code)
        }
        _ => Err(UNKNOWN_REQUEST),
    }
}

/// İzin verilmeyen siteye kart takılı değilmiş gibi yanıt verilir.
fn guarded(guard: &Guarded, origin: &str, xml: &str, kind: &str) -> Result<String, u32> {
    match kind {
        "1000011" | "1000012" | "1000019" | "1003" | "1000" => match (guard.access(origin), kind) {
            (Ok(service), _) => dispatch(service, xml, kind),
            (Err(_), "1003" | "1000") => Err(CARD_NOT_PRESENT),
            (Err(_), "1000012") => Ok(NO_CERTIFICATE_LIST.to_string()),
            (Err(_), _) => Ok(NO_CARD_LIST.to_string()),
        },
        _ => Err(UNKNOWN_REQUEST),
    }
}

fn answer(guard: &Guarded, origin: &str, message: &[u8]) -> String {
    let xml = std::str::from_utf8(message).unwrap_or("");
    let kind = attribute(xml, "Request", "kod");
    let result = if kind.is_empty() { Err(UNREADABLE) } else { guarded(guard, origin, xml, kind) };
    println!("tobb {} -> {}", clean(kind), result.as_ref().map_or_else(|e| e.to_string(), |_| "tamam".into()));
    let (state, result) = match result {
        Ok(r) => ("SUCCESS", escape(&r)),
        Err(e) => ("ERROR", e.to_string()),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Response><State>{state}</State><Result>{result}</Result><Warnings/></Response>"
    )
}

pub fn handle<S: Read + Write>(stream: &mut S, guard: &Guarded) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    // Sayfa önce wss dener. Sertifikamız o adı kapsamaz: TLS isteği hemen kapatılır ki sayfa ws'e geçsin.
    if reader.fill_buf()?.first() == Some(&0x16) {
        return Ok(());
    }
    let Some(origin) = websocket::accept(&mut reader, "tobb", "GET /tamgaservergate ", PORT, is_site)? else { return Ok(()) };

    let mut message = Zeroizing::new(Vec::new());
    loop {
        let (last, opcode, data) = websocket::read(&mut reader, MAX_MESSAGE)?;
        match opcode {
            0x9 => websocket::send(reader.get_mut(), 0xA, &data)?,
            0xA => {}
            0x0 | 0x1 if message.len() + data.len() <= MAX_MESSAGE => {
                // Büyüyen Vec eski belleği silmeden bırakır: önce yeni alan ayrılır, eskisi sıfırlanır.
                let mut joined = Zeroizing::new(Vec::with_capacity(message.len() + data.len()));
                joined.extend_from_slice(&message);
                joined.extend_from_slice(&data);
                message = joined;
                if last {
                    break;
                }
            }
            _ => return Ok(()),
        }
    }
    let reply = answer(guard, &origin, &message);
    drop(message);
    websocket::send(reader.get_mut(), 0x2, reply.as_bytes())?;
    // Sayfa her istekte yeni bağlantı açar ve eskisini kapatmaz; yeri burada boşaltılır.
    websocket::send(reader.get_mut(), 0x8, &1000u16.to_be_bytes())?;
    let _ = websocket::read(&mut reader, 125);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        for (utc, local) in [(1_788_326_575, "2.09.2026 08:22:55"), (1_798_761_599, "1.01.2027 02:59:59")] {
            assert_eq!(super::date(time::OffsetDateTime::from_unix_timestamp(utc).unwrap()), local);
        }
    }
}
