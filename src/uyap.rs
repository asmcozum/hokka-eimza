// SPDX-License-Identifier: GPL-3.0-or-later
//! UYAP giriş ekranlarının çağırdığı yerel arayüz (http://localhost:5975).
//! İmzalanacak değeri UYAP sunucusu üretir; ona yalnızca sertifika gönderilir, PIN bilgisayardan çıkmaz.
use crate::erisim::{Guarded, Refused};
use crate::http::{Head, TOO_LARGE, clean, is_under, respond, take_pin, text};
use crate::zaman::parts;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::io::{BufReader, Read, Write};
use time::OffsetDateTime;

pub const PORT: u16 = 5975;
const MAX_BODY: usize = 1024 * 1024;
const SERVER: &str = "bedesten.adalet.gov.tr";
const SERVER_PATH: &str = "/imza/api/v1/signature/getContentToBeSigned";
const DOMAINS: [&str; 4] = ["uyap.gov.tr", "adalet.gov.tr", "yargitay.gov.tr", "danistay.gov.tr"];

/// Ardından sunucunun iletisi gelir; kişisel veri içerebileceği için ileti yalnızca sayfaya verilir, kayda yazılmaz.
const REFUSED: &str = "UYAP sunucusu imzalanacak değeri vermedi";

/// Sertifikaya karşılık imzalanacak değeri getirir (gerçekte UYAP sunucusu).
pub type Fetch<'a> = &'a dyn Fn(&[u8]) -> Result<Challenge, String>;

pub struct Challenge {
    pub tx_id: String,
    pub content: String,
}

/// Sunucu yalnızca kısa bir işlem değeri imzalatabilir; belge veya keyfi veri kabul edilmez.
pub fn parse_challenge(body: &[u8]) -> Result<Challenge, String> {
    let reply: Value = serde_json::from_slice(body).map_err(|_| "UYAP sunucusu anlaşılamayan yanıt verdi.")?;
    let field = |v: &Value| v.as_str().unwrap_or("").to_string();
    let (tx_id, content) = (field(&reply["data"]["txId"]), field(&reply["data"]["content"]));
    let short = |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic());
    if reply["metadata"]["STATUS"] != "SUCCESS" || !short(&tx_id) || !short(&content) {
        let message = field(&reply["metadata"]["MESSAGE"]);
        return Err(format!("{REFUSED}: {}", message.chars().take(120).collect::<String>()));
    }
    Ok(Challenge { tx_id, content })
}

pub fn request_challenge(certificate: &[u8]) -> Result<Challenge, String> {
    let body = json!({ "pubKey": STANDARD.encode(certificate) }).to_string();
    parse_challenge(&crate::https::post("UYAP", SERVER, SERVER_PATH, "application/json", body.as_bytes(), 8, 64 * 1024)?)
}

/// Yalnızca UYAP sayfaları: DOMAINS ve alt adları.
pub(crate) fn is_allowed(origin: &str) -> bool {
    is_under(origin, &DOMAINS)
}

fn failure(message: &str) -> Value {
    json!({ "metadata": { "STATUS": "ERROR", "MESSAGE": message } })
}

fn success(data: Value) -> Value {
    json!({ "data": data, "metadata": { "STATUS": "SUCCESS", "MESSAGE": "" } })
}

/// "2026-09-02T05:22:55Z"
fn iso(time: OffsetDateTime) -> String {
    let [y, m, d, h, min, s] = parts(time);
    format!("{y}-{m}-{d}T{h}:{min}:{s}Z")
}

fn certificates(guard: &Guarded, origin: &str) -> Value {
    let service = match guard.access(origin) {
        Ok(service) => service,
        Err(Refused::NoCard) => return success(json!([])),
        Err(refused) => return failure(&refused.to_string()),
    };
    let cards = match service.cards() {
        Ok(cards) => cards,
        Err(e) => return failure(&e.to_string()),
    };
    let devices: Vec<Value> = cards
        .iter()
        .filter_map(|(t, entries)| {
            let list: Vec<Value> = entries
                .iter()
                .map(|e| {
                    let c = &e.info;
                    json!({
                        "certificateId": format!("{}:{}", t.slot, c.serial_decimal),
                        "serialNumber": c.serial_decimal, "subject": c.common_name, "commonName": c.common_name,
                        "subjectSerial": c.subject_serial, "issuer": c.issuer_common_name,
                        "notBefore": iso(c.not_before), "notAfter": iso(c.not_after), "valid": !c.is_expired(),
                    })
                })
                .collect();
            (!list.is_empty()).then(|| json!({ "serialNumber": t.slot.to_string(), "terminal": t.name, "certificates": list }))
        })
        .collect();
    success(devices.into())
}

/// Sayfanın gönderdiği "content" alanı resmi uygulamada olduğu gibi kullanılmaz: imzalanan değer sunucudan gelir.
fn sign(guard: &Guarded, origin: &str, fetch: Fetch, body: &[u8]) -> Value {
    let Ok(Value::Object(mut request)) = serde_json::from_slice::<Value>(body) else {
        return failure("İstek okunamadı.");
    };
    let pin = take_pin(&mut request, "password");
    let result = (|| {
        let id = text(&request, "certificateId");
        let (slot, serial) = id.split_once(':').ok_or("Sertifika seçilmedi.".to_string())?;
        let slot = slot.parse().map_err(|_| "Sertifika seçilmedi.".to_string())?;
        if pin.is_empty() {
            return Err("PIN boş.".to_string());
        }
        let service = guard.access(origin).map_err(|refused| refused.to_string())?;
        let entries = service.list_certificates(slot).map_err(|e| e.to_string())?;
        let entry = entries.iter().find(|e| e.info.serial_decimal == serial).ok_or("Sertifika kartta bulunamadı.".to_string())?;
        let challenge = fetch(&entry.info.der)?;
        let cms =
            service.sign_cades(slot, serial, &pin, challenge.content.as_bytes(), false, false).map_err(|e| e.to_string())?;
        Ok((cms, challenge.tx_id))
    })();
    match result {
        Ok((cms, tx_id)) => {
            println!("uyap sign -> tamam");
            success(json!({ "signedData": STANDARD.encode(cms), "txId": tx_id, "signedECorrespondenceData": null }))
        }
        Err(message) => {
            println!("uyap sign hatası: {}", if message.starts_with(REFUSED) { REFUSED.into() } else { clean(&message) });
            failure(&message)
        }
    }
}

pub fn handle<S: Read + Write>(stream: &mut S, guard: &Guarded, fetch: Fetch) -> std::io::Result<()> {
    const JSON: &str = "application/json";
    let mut reader = BufReader::new(stream);
    let Some(head) = Head::read(&mut reader)? else { return Ok(()) };
    let Some(origin) = head.origin("uyap", is_allowed).filter(|_| head.is_local(PORT)) else {
        return respond(reader.get_mut(), "403 Forbidden", JSON, "", None);
    };
    let mut parts = head.line.split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("").split('?').next().unwrap_or(""));
    let (status, kind, body) = match (method, path) {
        ("OPTIONS", _) => ("204 No Content", JSON, String::new()),
        ("GET", "/api/v1/signature/getCertificates") => ("200 OK", JSON, certificates(guard, &origin).to_string()),
        // Sürekli bağlantı tutulmaz: sayfa belirtilen aralıklarla yeniden bağlanıp listeyi tazeler.
        ("GET", "/api/v1/usb-stream") => ("200 OK", "text/event-stream", "retry: 10000\n\n".into()),
        ("POST", "/api/v1/signature/sign") => match head.body(&mut reader, MAX_BODY)? {
            Some(request) => ("200 OK", JSON, sign(guard, &origin, fetch, &request).to_string()),
            None => (TOO_LARGE, JSON, String::new()),
        },
        _ => ("404 Not Found", JSON, String::new()),
    };
    respond(reader.get_mut(), status, kind, &body, Some(&origin))
}
