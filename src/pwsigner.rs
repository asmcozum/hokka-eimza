// SPDX-License-Identifier: GPL-3.0-or-later
//! SGK, OGN, Reçetem ve aynı betiği kullanan sayfaların arayüzü (https, 16357): POST, multipart "parameters" = base64(JSON), yanıt "([...])".
use crate::erisim::{Guarded, Refused};
use crate::http::{Head, TOO_LARGE, clean, is_site, respond, take_pin, text, unsupported};
use crate::token::{Entry, Error, Terminal, TokenService, sha256};
use crate::zaman::parts;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use std::io::{BufReader, Read, Write};
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const HOST: &str = "local.pwsigner.ark-teknoloji.com:16357";
const MAX_BODY: usize = 1024 * 1024;
const KIND: &str = "application/javascript";

/// Sayfanın çağırdığı ad bu bilgisayarı göstermiyor: PIN başka bir sunucuya gidebilir. Ad çözülemezse bilinmez, uyarılmaz.
pub fn is_misdirected() -> bool {
    std::net::ToSocketAddrs::to_socket_addrs(HOST)
        .is_ok_and(|mut found| found.any(|a| !a.ip().is_loopback() && !a.ip().is_unspecified()))
}

/// TOBB'un aynı betiği kullanan sayfaları (yalnızca 16357 kapısı).
pub(crate) const TOBB_PAGES: [&str; 3] = ["https://giris.tobb.org.tr", "https://medos.tobb.org.tr", "https://sanayi.org.tr"];

pub fn handle<S: Read + Write>(stream: &mut S, guard: &Guarded) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let Some(head) = Head::read(&mut reader)? else { return Ok(()) };
    let local = head.get("host").eq_ignore_ascii_case(HOST);
    let Some(origin) = head.origin("pwsigner", is_site).filter(|_| local) else {
        return respond(reader.get_mut(), "403 Forbidden", KIND, "", None);
    };
    let (status, answer) = if head.line.starts_with("OPTIONS ") {
        ("204 No Content", String::new())
    } else if !head.line.starts_with("POST ") {
        ("405 Method Not Allowed", String::new())
    } else {
        // Gövde, PIN'i de taşıdığı için çözülür çözülmez bırakılır.
        match head.body(&mut reader, MAX_BODY)?.map(|body| parse_parameters(&body)) {
            Some(Some(request)) => {
                println!("Origin: {}", clean(&origin));
                ("200 OK", format!("({})", dispatch(guard, &origin, request)))
            }
            Some(None) => ("400 Bad Request", String::new()),
            None => (TOO_LARGE, String::new()),
        }
    };
    respond(reader.get_mut(), status, KIND, &answer, Some(&origin))
}

fn parse_parameters(body: &[u8]) -> Option<Map<String, Value>> {
    let text = std::str::from_utf8(body).ok()?;
    let rest = text.split_once("name=\"parameters\"\r\n\r\n")?.1;
    let encoded = rest.split_once("\r\n--")?.0;
    let json = Zeroizing::new(STANDARD.decode(encoded).ok()?);
    serde_json::from_slice(&json).ok() // özyineleme sınırı yerleşik
}

fn reply(uuid: &str, code: &str) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("responseCode".into(), code.into());
    o.insert("transactionUUID".into(), uuid.into());
    // Sayfa değeri yalnızca geri gönderir; özet tabanlı, tahmin edilmesi gerekmeyen bir etiket.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    o.insert("nonce".into(), crate::hex(&sha256(format!("{uuid}{now}").as_bytes())).into());
    o
}

/// "2026-09-02 05:22:55 GMT"
fn date(time: OffsetDateTime) -> String {
    let [y, m, d, h, min, s] = parts(time);
    format!("{y}-{m}-{d} {h}:{min}:{s} GMT")
}

fn describe(uuid: &str, e: &Entry) -> Value {
    let c = &e.info;
    let b64 = |s: &str| Value::from(STANDARD.encode(s));
    let full = format!("TR {} {}", c.subject_serial, c.common_name);
    let mut o = reply(uuid, "0");
    o.insert("certificateHex".into(), crate::hex(&c.der).into());
    for (k, v) in [
        ("serialNumber", c.serial_decimal.as_str()),
        ("commonName", &full),
        ("subject", &full),
        ("subjectCommonName", &c.common_name),
        ("subjectSerialNumber", &c.subject_serial),
        ("issuer", &c.issuer),
        ("issuerCommonName", &c.issuer_common_name),
        ("notBefore", &date(c.not_before)),
        ("notAfter", &date(c.not_after)),
        ("isExpired", if c.is_expired() { "true" } else { "false" }),
    ] {
        o.insert(k.into(), b64(v));
    }
    Value::Object(o)
}

/// Karta erişmeyen istekler ve tanınmayanlar burada, ötekiler izin alındıktan sonra `card_action` içinde yanıtlanır.
fn dispatch(guard: &Guarded, origin: &str, mut request: Map<String, Value>) -> Value {
    let pin = take_pin(&mut request, "pincode");
    let (action, uuid) = (text(&request, "action"), text(&request, "transactionUUID"));
    let result = match action {
        "initialize" => Ok(vec![filled(reply(uuid, "0"), &[("nonce2", String::new()), ("clientVersion", "34".into())])]),
        "listCardTypeAndSlots" | "listSignerCertificatesAsJSON" | "signCAdES_BES" | "signPKCS1Padding1.5" => {
            match guard.access(origin) {
                Ok(service) => card_action(service, action, uuid, &request, &pin),
                Err(Refused::NoCard) if action.starts_with("list") => Ok(Vec::new()),
                Err(refused) => Err(refused.to_string()),
            }
        }
        _ => {
            unsupported("pwsigner", action, &request);
            Ok(vec![Value::Object(reply(uuid, "1"))])
        }
    };
    let list = match result {
        Ok(list) if list.is_empty() => vec![Value::Object(reply(uuid, "8"))], // kart/sertifika yok
        Ok(list) => list,
        Err(e) => {
            println!("{} hatası: {e}", clean(action));
            vec![Value::Object(reply(uuid, "1"))]
        }
    };
    println!("{} -> {}", clean(action), list[0]["responseCode"].as_str().unwrap_or("?"));
    json!(list)
}

fn filled(mut object: Map<String, Value>, fields: &[(&str, String)]) -> Value {
    for (key, value) in fields {
        object.insert((*key).into(), value.clone().into());
    }
    Value::Object(object)
}

fn card_action(
    service: &TokenService,
    action: &str,
    uuid: &str,
    request: &Map<String, Value>,
    pin: &str,
) -> Result<Vec<Value>, String> {
    let slot: u64 = text(request, "slotId").parse().unwrap_or(0);
    let serial = text(request, "certSerialNumber");
    let data = || STANDARD.decode(text(request, "dataBase64")).map_err(|_| "dataBase64 geçersiz".to_string());
    let flag = |key: &str| request.get(key).and_then(Value::as_bool).unwrap_or(true);
    // Sayfa her hatada aynı kodu alır ve nedeni gösteremez.
    let failed = |e: Error| {
        service.announce(&e);
        e.to_string()
    };
    match action {
        "listCardTypeAndSlots" => Ok(service.list_terminals().iter().map(|t| terminal(uuid, t)).collect()),
        "listSignerCertificatesAsJSON" => {
            let list = service.list_certificates(slot).map_err(|e| e.to_string())?;
            Ok(list.iter().map(|e| describe(uuid, e)).collect())
        }
        "signCAdES_BES" => {
            let cms =
                service.sign_cades(slot, serial, pin, &data()?, flag("isAttached"), flag("addSigningTime")).map_err(failed)?;
            let encoded = STANDARD.encode(cms);
            Ok(vec![filled(reply(uuid, "0"), &[("signedMime", encoded.clone()), ("signature", encoded)])])
        }
        _ => {
            let signature = service.sign_digest(slot, serial, pin, &data()?).map_err(failed)?;
            Ok(vec![filled(reply(uuid, "0"), &[("signature", STANDARD.encode(signature))])])
        }
    }
}

fn terminal(uuid: &str, t: &Terminal) -> Value {
    let b = |s: &str| STANDARD.encode(s);
    filled(
        reply(uuid, "0"),
        &[
            ("terminal", b(&t.name)),
            ("cardType", b(&t.name)),
            ("slotId", b(&t.slot.to_string())),
            ("library", b("akisp11")),
            ("smartCardType", b("token")),
            ("providesPINReader", b("false")),
            ("isCardInserted", b("true")),
        ],
    )
}
