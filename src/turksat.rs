// SPDX-License-Identifier: GPL-3.0-or-later
//! Türksat giriş sayfasının çağırdığı yerel arayüz (https://localhost:9001): POST gövdesi düz JSON.
//! Yalnızca sertifika listesi ve e-imzalı giriş.
use crate::erisim::{Guarded, Refused};
use crate::http::{Head, TOO_LARGE, clean, is_site, respond, take_pin, text, unsupported};
use crate::token::{Entry, TokenService};
use crate::zaman::parts;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use serde_json::{Map, Value, json};
use std::io::{BufReader, Read, Write};
use time::OffsetDateTime;

pub const PORT: u16 = 9001;
const MAX_BODY: usize = 64 * 1024;
/// Giriş verisi 40 karakterlik, çoğunlukla URL türünde (`-` ve `_`) base64'tür; belge ya da uzun metin imzalatılamasın.
const MAX_CHALLENGE: usize = 128;

fn reply(method: &str, message: Value) -> Value {
    json!({
        "RequestMethod": method, "Message": message, "certList": null, "SignedDataResult": null,
        "AuthResult": null, "scanResult": null, "printerResult": null, "stockContent": null,
        "signerModelList": null, "validationResult": null,
    })
}

/// Özgün servis base64'u 76 karakterlik satırlarla gönderir.
fn wrapped(data: &[u8]) -> String {
    let text = STANDARD.encode(data);
    let lines: Vec<&str> = (0..text.len()).step_by(76).map(|i| &text[i..text.len().min(i + 76)]).collect();
    lines.join("\n")
}

fn describe(slot: u64, e: &Entry) -> Value {
    let c = &e.info;
    let day = |time: OffsetDateTime| {
        let [y, m, d, ..] = parts(time);
        format!("{d}/{m}/{y}")
    };
    json!({
        "slotId": slot, "CN": c.common_name, "Country": "TR", "SerialNumber": c.subject_serial,
        "CertSerialNumber": c.serial_decimal, "validStartDate": day(c.not_before), "validEndDate": day(c.not_after),
        "encodedCert": wrapped(&c.der),
    })
}

const UNREACHABLE: &str = "Akıllı karta erişilemiyor.";

fn certificates(service: &TokenService) -> Result<Value, String> {
    let cards = service.cards().map_err(|e| e.to_string())?;
    let list: Vec<Value> = cards.iter().flat_map(|(t, entries)| entries.iter().map(|e| describe(t.slot, e))).collect();
    if list.is_empty() {
        return Err(UNREACHABLE.into());
    }
    let mut out = reply("GET_CERTIFICATES", Value::Null);
    out["certList"] = list.into();
    Ok(out)
}

fn authenticate(service: &TokenService, request: &Map<String, Value>, pin: &str) -> Result<Value, String> {
    let (serial, challenge) = (text(request, "certSerialNr"), text(request, "authSignData"));
    if challenge.is_empty()
        || challenge.len() > MAX_CHALLENGE
        || (STANDARD.decode(challenge).is_err() && URL_SAFE.decode(challenge).is_err())
    {
        return Err("Giriş verisi okunamadı.".into());
    }
    let slot = service
        .cards()
        .map_err(|e| e.to_string())?
        .iter()
        .find(|(_, entries)| entries.iter().any(|e| e.info.serial_decimal == serial))
        .map(|(t, _)| t.slot)
        .ok_or("Sertifika kartta bulunamadı.")?;
    // Çözülmüş veri değil, base64 metnin kendisi imzalanır.
    let cms = service.sign_policy(slot, serial, pin, challenge.as_bytes()).map_err(|e| e.to_string())?;
    let mut out = reply("AUTHENTICATE", Value::Null);
    out["AuthResult"] = json!({ "AuthSuccess": true, "Message": null, "SignedData": wrapped(&cms) });
    Ok(out)
}

fn dispatch(guard: &Guarded, origin: &str, body: &[u8]) -> Value {
    let Ok(mut request) = serde_json::from_slice::<Map<String, Value>>(body) else {
        return reply("ERROR", "İstek okunamadı.".into());
    };
    let pin = take_pin(&mut request, "pin");
    let method = text(&request, "method");
    let card = || {
        guard.access(origin).map_err(|refused| match refused {
            Refused::NoCard => UNREACHABLE.to_string(),
            Refused::Denied => refused.to_string(),
        })
    };
    let result = match method {
        "GET_CERTIFICATES" => card().and_then(certificates),
        "AUTHENTICATE" => card().and_then(|service| authenticate(service, &request, &pin)),
        // Sayfa sürümü yalnızca güncelleme uyarısı için sorar.
        "VERSION" => Ok(reply("VERSION", "1.0.64".into())),
        _ => {
            unsupported("turksat", method, &request);
            Err("Hokka bu işlemi desteklemiyor.".into())
        }
    };
    println!("turksat {} -> {}", clean(method), if result.is_ok() { "tamam" } else { "hata" });
    result.unwrap_or_else(|message| {
        println!("turksat hatası: {}", clean(&message));
        reply("ERROR", message.into())
    })
}

pub fn handle<S: Read + Write>(stream: &mut S, guard: &Guarded) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let Some(head) = Head::read(&mut reader)? else { return Ok(()) };
    let Some(origin) = head.origin("turksat", is_site).filter(|_| head.is_local(PORT)) else {
        return respond(reader.get_mut(), "403 Forbidden", "application/json", "", None);
    };
    let (status, answer) = if head.line.starts_with("OPTIONS ") {
        ("204 No Content", String::new())
    } else if !head.line.starts_with("POST / ") {
        ("404 Not Found", String::new())
    } else if let Some(body) = head.body(&mut reader, MAX_BODY)? {
        ("200 OK", dispatch(guard, &origin, &body).to_string())
    } else {
        (TOO_LARGE, String::new())
    };
    respond(reader.get_mut(), status, "application/json", &answer, Some(&origin))
}
