// SPDX-License-Identifier: GPL-3.0-or-later
//! GİB imza aracı arayüzü (wss://localhost:8543).
//! e-Arşiv: giriş metni imzalama. e-Belge Başvuru: karta giriş ve iki listeleme. e-Fatura, e-Bilet, e-Defter: oturum kodu ve imzalı giriş.
use crate::erisim::Guarded;
use crate::http::{clean, take_pin, text};
use crate::token::TokenService;
use crate::websocket;
use crate::zaman::{Moment, parts, turkey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const PORT: u16 = 8543;
const MAX_MESSAGE: usize = 64 * 1024;
const EBELGE: &str = "https://ebelgebasvuru.gib.gov.tr";
const PORTAL: &str = "https://portal.efatura.gov.tr";
const EDEFTER: &str = "https://edefter.gib.gov.tr";
/// e-Defter uyumluluk test uygulaması; e-Fatura ile aynı giriş akışını kullanır.
const EDEFTER_TEST: &str = "https://uygtest.edefter.gov.tr";
const EARSIV: &str = "https://earsivportal.efatura.gov.tr";
/// GİB'in test ortamları; her biri yalnızca kendi sunucusuna bağlanır.
const EFATURA_TEST: &str = "https://test.efatura.gov.tr";
const EBELGE_TEST: &str = "https://ebelgebasvurutest.gib.gov.tr";
const EARSIV_TEST: &str = "https://earsivportaltest.efatura.gov.tr";
pub(crate) const ORIGINS: [&str; 8] = [EBELGE, PORTAL, EDEFTER, EARSIV, EDEFTER_TEST, EFATURA_TEST, EBELGE_TEST, EARSIV_TEST];

/// İptal/itiraz listelerinin sunucusu: (sunucu adı, yol).
fn list_endpoint(origin: &str, base: &str) -> Option<(&'static str, &'static str)> {
    match (origin, base) {
        (EBELGE, "https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal") => {
            Some(("ebelgebasvuru.gib.gov.tr", "/api/v1/faturaIptal/dispatch"))
        }
        (EBELGE_TEST, "https://ebelgebasvurutest.gib.gov.tr/api/v1/faturaIptal") => {
            Some(("ebelgebasvurutest.gib.gov.tr", "/api/v1/faturaIptal/dispatch"))
        }
        (EFATURA_TEST, "https://test.efatura.gov.tr/FaturaIptal") => Some(("test.efatura.gov.tr", "/FaturaIptal/dispatch")),
        _ => None,
    }
}

/// (sunucu adı, yol, gövde) -> yanıt gövdesi.
pub type Post<'a> = &'a dyn Fn(&str, &str, &[u8]) -> Result<Vec<u8>, String>;

/// Sunucular yalnızca `endpoint` ve `list_endpoint` içindekilerdir. PIN gönderilmez; imzalı CMS (içinde sertifika) gider.
pub fn post(host: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    crate::https::post("GİB", host, path, "application/x-java-serialized-object", body, 20, 1024 * 1024)
}

/// Bağlantıyı kuran sayfa.
struct Page<'a> {
    guard: &'a Guarded,
    origin: &'a str,
    post: Post<'a>,
}

impl Page<'_> {
    /// Karta giriş yapılmış oturumla imzalar. İzne her imzada yeniden bakılır: kullanıcı menüden kaldırmış olabilir.
    fn sign(&self, session: &mut Session, content: &[u8]) -> Result<Vec<u8>, String> {
        let login = session.login.as_ref().ok_or("Önce karta giriş yapın.")?;
        match self.guard.access(self.origin) {
            Ok(service) => service.sign_gib(login.slot, &login.serial, &login.pin, content).map_err(|e| e.to_string()),
            Err(refused) => {
                session.login = None;
                Err(refused.to_string())
            }
        }
    }
}

/// Bir bağlantının durumu.
#[derive(Default)]
struct Session {
    login: Option<Login>,
    /// Sunucunun verdiği [metin, oturum kodu, saat]; başka bir şey imzalanmaz.
    issued: Option<[String; 3]>,
    /// İmzalanmış giriş: [metin, saat, oturum kodu] ve CMS.
    signed: Option<([String; 3], Vec<u8>)>,
}

impl Session {
    fn expire(&mut self) {
        if self.login.as_ref().is_some_and(|l| l.used.elapsed() >= IDLE || l.since.elapsed() >= LOGIN) {
            self.login = None;
        }
    }
}

fn java_text(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Oturum kodu isteği: tek bir Java String.
fn session_request() -> Vec<u8> {
    let mut out = vec![0xAC, 0xED, 0x00, 0x05, b't'];
    java_text(&mut out, "oturumkodu-al");
    out
}

/// "signed-login" + ByteArray(metin) + ObjectHolder(saat) + ObjectHolder(kod) + ByteArray(CMS).
fn login_request(text: &str, time: &str, code: &str, cms: &[u8]) -> Vec<u8> {
    const PACKAGE: &str = "tr.com.cs.eyeks.security.esign.";
    let mut out = vec![0xAC, 0xED, 0x00, 0x05, b't'];
    java_text(&mut out, "signed-login");
    out.extend_from_slice(b"sr");
    java_text(&mut out, &format!("{PACKAGE}ByteArray"));
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0x02, 0x00, 0x01, b'[']);
    java_text(&mut out, "bytes");
    out.push(b't');
    java_text(&mut out, "[B");
    out.extend_from_slice(b"xpur");
    java_text(&mut out, "[B");
    out.extend_from_slice(&[0xAC, 0xF3, 0x17, 0xF8, 0x06, 0x08, 0x54, 0xE0, 0x02, 0x00, 0x00, b'x', b'p']);
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(b"sr");
    java_text(&mut out, &format!("{PACKAGE}ObjectHolder"));
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0x02, 0x00, 0x01, b'L']);
    java_text(&mut out, "object");
    out.push(b't');
    java_text(&mut out, "Ljava/lang/Object;");
    out.extend_from_slice(b"xpt");
    java_text(&mut out, time);
    // Aynı sınıflar bundan sonra akıştaki sıra numarasıyla (0x7E00nn) anılır.
    out.extend_from_slice(&[b's', b'q', 0, 0x7E, 0, 6, b't']);
    java_text(&mut out, code);
    out.extend_from_slice(&[b's', b'q', 0, 0x7E, 0, 1, b'u', b'q', 0, 0x7E, 0, 4]);
    out.extend_from_slice(&(cms.len() as u32).to_be_bytes());
    out.extend_from_slice(cms);
    out
}

/// ObjectHolder zincirindeki metinler (ilk değer sınıf tanımından sonra, diğerleri geri başvuruyla gelir).
pub fn holder_texts(body: &[u8]) -> Vec<String> {
    let text_at = |i: usize| {
        let length = u16::from_be_bytes([*body.get(i)?, *body.get(i + 1)?]) as usize;
        body.get(i + 2..i + 2 + length).map(|b| String::from_utf8_lossy(b).into_owned())
    };
    let mut out = Vec::new();
    if let Some(i) = body.windows(3).position(|w| w == b"xpt") {
        out.extend(text_at(i + 3));
        for (j, w) in body.windows(7).enumerate().skip(i) {
            if w == [b's', b'q', 0, 0x7E, 0, 0, b't'] {
                out.extend(text_at(j + 7));
            }
        }
    }
    out
}

/// Sayfanın origin'ine göre izin verilen sunucu adresi: (sunucu adı, yol).
fn endpoint(origin: &str, base: &str, path: &str) -> Option<(&'static str, &'static str)> {
    let base = base.replacen(".gov.tr:443/", ".gov.tr/", 1);
    match (origin, base.as_str(), path) {
        (PORTAL, "https://portal.efatura.gov.tr/efatura", "eyeks-esign") => {
            Some(("portal.efatura.gov.tr", "/efatura/eyeks-esign"))
        }
        (PORTAL, "https://portal.efatura.gov.tr/ebilet", "eyeks-esign") => Some(("portal.efatura.gov.tr", "/ebilet/eyeks-esign")),
        (EDEFTER, "https://edefter.gib.gov.tr/esign", "get_token") => Some(("edefter.gib.gov.tr", "/esign/get_token")),
        (EDEFTER_TEST, "https://uygtest.edefter.gov.tr/edefter", "eyeks-esign") => {
            Some(("uygtest.edefter.gov.tr", "/edefter/eyeks-esign"))
        }
        (EFATURA_TEST, "https://test.efatura.gov.tr/efatura", "eyeks-esign") => {
            Some(("test.efatura.gov.tr", "/efatura/eyeks-esign"))
        }
        (EFATURA_TEST, "https://test.efatura.gov.tr/ebilet", "eyeks-esign") => {
            Some(("test.efatura.gov.tr", "/ebilet/eyeks-esign"))
        }
        _ => None,
    }
}

/// Boşluk farklarını yok sayar: e-Defter sayfası değerleri yeniden biçimlendirir.
fn squeezed(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn session_code(session: &mut Session, post: Post, (host, path): (&str, &str)) -> Result<String, String> {
    session.issued = None;
    session.signed = None;
    let values = holder_texts(&post(host, path, &session_request())?);
    match values.as_slice() {
        [kind, text, code, time] if kind == "OTURUMKODU" => {
            let issued = [quoted(text), quoted(code), quoted(time)];
            let reply = format!("applet_oturumkoduAlindi(\"{}\",\"{}\",\"{}\");", issued[0], issued[1], issued[2]);
            session.issued = Some(issued);
            Ok(reply)
        }
        [kind, message, ..] if kind == "HATA" => Ok(error_dialog(message)),
        _ => Err("GİB sunucusu oturum kodu vermedi.".into()),
    }
}

fn sign_login(page: &Page, session: &mut Session, request: &Map<String, Value>) -> Result<String, String> {
    let [text, time, code] = ["metin", "saat", "oturumKod"].map(|k| text(request, k).to_string());
    let issued = session.issued.as_ref().ok_or("Önce oturum kodu alın.")?;
    if [&text, &code, &time].iter().zip(issued).any(|(page, server)| squeezed(page) != squeezed(server)) {
        return Err("İmzalanacak metin sunucunun verdiğiyle aynı değil.".into());
    }
    let cms = page.sign(session, format!("{text}\n{time}\n{code}").as_bytes())?;
    session.signed = Some(([text, time, code], cms));
    Ok("applet_imzaAtildi();".into())
}

/// e-Arşiv: sayfa sunucudan aldığı metni verir, imza sayfaya döner. Metin servisce doğrulanamaz.
fn sign_assos(page: &Page, session: &mut Session, request: &Map<String, Value>) -> Result<String, String> {
    let text = text(request, "metin");
    if text.is_empty() || text.len() > 4096 {
        return Err("İmzalanacak metin okunamadı.".into());
    }
    let cms = page.sign(session, text.as_bytes())?;
    Ok(format!("applet_imzaAtildi('{}');", STANDARD.encode(cms)))
}

fn submit_login(session: &mut Session, post: Post, (host, path): (&str, &str)) -> Result<String, String> {
    let ([text, time, code], cms) = session.signed.take().ok_or("Önce giriş metnini imzalayın.")?;
    session.issued = None;
    let values = holder_texts(&post(host, path, &login_request(&text, &time, &code, &cms))?);
    match values.as_slice() {
        [kind, message, ..] if kind == "HATA" => Ok(error_dialog(message)),
        // Başarılı yanıtta ikinci değer, sayfanın girişi tamamladığı belirtectir.
        [_, token] if !token.is_empty() && token.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) => {
            Ok(format!("applet_girisOnaylandi(\"{token}\");"))
        }
        _ => Err("GİB sunucusunun giriş yanıtı tanınmadı.".into()),
    }
}

/// Sayfa listeleri her seferinde yeniden giriş yapmadan ister; resmi araç gibi oturum açık tutulur.
/// Yalnızca bu bağlantıya aittir; 10 dakika kullanılmazsa, bağlantı kapanınca veya 1 saat dolunca silinir.
pub const IDLE: Duration = Duration::from_secs(600);
const LOGIN: Duration = Duration::from_secs(3600);

struct Login {
    since: Moment,
    used: Moment,
    slot: u64,
    serial: String,
    pin: Zeroizing<String>,
}

/// Aracın gönderdiği Java serileştirilmiş gövde: ObjectHolder(işlem adı) + byte[] (CMS).
pub fn request_body(operation: &str, cms: &[u8]) -> Vec<u8> {
    let mut out = vec![0xAC, 0xED, 0x00, 0x05, 0x73, 0x72];
    java_text(&mut out, "tr.com.cs.basvuru.esign.ObjectHolder");
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0x02, 0x00, 0x01, b'L']);
    java_text(&mut out, "object");
    out.push(b't');
    java_text(&mut out, "Ljava/lang/Object;");
    out.extend_from_slice(b"xpt");
    java_text(&mut out, operation);
    out.extend_from_slice(b"ur");
    java_text(&mut out, "[B");
    out.extend_from_slice(&[0xAC, 0xF3, 0x17, 0xF8, 0x06, 0x08, 0x54, 0xE0, 0x02, 0x00, 0x00, b'x', b'p']);
    out.extend_from_slice(&(cms.len() as u32).to_be_bytes());
    out.extend_from_slice(cms);
    out
}

/// Yanıt serileştirilmiş bir Java String'idir; sayfaya yalnızca beklediği komutlar iletilir.
pub fn reply_text(body: &[u8]) -> Result<String, String> {
    let text = match body {
        [0xAC, 0xED, 0x00, 0x05, b't', a, b, rest @ ..] => rest.get(..u16::from_be_bytes([*a, *b]) as usize),
        [0xAC, 0xED, 0x00, 0x05, 0x7C, rest @ ..] if rest.len() >= 8 => {
            let length = u64::from_be_bytes(rest[..8].try_into().unwrap());
            usize::try_from(length).ok().and_then(|n| rest[8..].get(..n))
        }
        _ => None,
    };
    let text = String::from_utf8_lossy(text.ok_or("GİB sunucusu anlaşılamayan yanıt verdi.")?).into_owned();
    if !(text.starts_with("applet_") || text.starts_with("hataDialog(")) {
        return Err("GİB sunucusu beklenmeyen yanıt verdi.".into());
    }
    Ok(text)
}

fn quoted(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && !"'\"\\[]{}".contains(*c)).collect()
}

fn error_dialog(message: &str) -> String {
    format!("hataDialog('{}');", quoted(message))
}

/// "02/09/2026 08:22"
fn date(time: OffsetDateTime) -> String {
    let [y, m, d, h, min, _] = parts(time);
    format!("{d}/{m}/{y} {h}:{min}")
}

fn card_login(service: &TokenService, pin: Zeroizing<String>) -> Result<(Login, String), String> {
    if pin.is_empty() {
        return Err("PIN boş.".into());
    }
    for (terminal, entries) in service.cards().map_err(|e| e.to_string())? {
        let Some(entry) = entries.iter().find(|e| !e.info.is_expired()) else { continue };
        let c = &entry.info;
        service.verify_pin(terminal.slot, &c.serial_decimal, &pin).map_err(|e| e.to_string())?;
        let id = quoted(&c.subject_serial);
        let message = format!(
            "applet_showCertificates(\"[{{alias:'{id}NES0',cert:{{id:'{}',cn:'{}',issuer:'{}',start:'{}',finish:'{}',\
             userId:'{id}',usage:'Sayısal İmza, İnkar Edilemezlik'}}}}]\");",
            c.serial_decimal,
            quoted(&c.common_name),
            quoted(&c.issuer_common_name),
            date(c.not_before),
            date(c.not_after)
        );
        let now = Moment::now();
        return Ok((Login { since: now, used: now, slot: terminal.slot, serial: c.serial_decimal.clone(), pin }, message));
    }
    Err("Kartta geçerli imza sertifikası bulunamadı.".into())
}

/// İptal veya itiraz taleplerinin listesi. `operation`: sunucudaki işlem, `sentence`: imzalanan metnin ilk satırı.
fn list(
    page: &Page,
    session: &mut Session,
    request: &Map<String, Value>,
    operation: &str,
    sentence: &str,
) -> Result<String, String> {
    let (mut start, mut end) = (text(request, "start").to_string(), text(request, "end").to_string());
    // Sekme ilk açıldığında sayfa tarihleri boş gönderir: ekrandaki varsayılan gibi son 10 gün.
    if start.is_empty() && end.is_empty() {
        let today = turkey(OffsetDateTime::now_utc());
        let day = |time| parts(time)[..3].concat();
        (start, end) = (day(today - time::Duration::days(10)), day(today));
    }
    // Yalnızca gün (yyyyMMdd): gün başı ve sonuna tamamlanır. Eski iptal sayfası da böyle gönderir.
    if start.len() == 8 && end.len() == 8 {
        start.push_str("000000");
        end.push_str("235959");
    }
    let stamp = |s: &str| s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit());
    if !stamp(&start) || !stamp(&end) {
        return Err("Tarih aralığı okunamadı.".into());
    }
    let (host, path) = list_endpoint(page.origin, text(request, "serverBase")).ok_or("Beklenmeyen sunucu adresi.")?;
    // İmzalanan metni servis kurar; sayfadan yalnızca tarih aralığı alınır.
    let cms = page.sign(session, format!("{sentence}\n{start}\n{end}").as_bytes())?;
    reply_text(&(page.post)(host, path, &request_body(operation, &cms))?)
}

fn start_login(
    page: &Page,
    session: &mut Session,
    request: &Map<String, Value>,
    pin: Zeroizing<String>,
) -> Result<String, String> {
    session.login = None;
    if text(request, "anahtarTip") != "PKCS11" {
        return Err("Yalnızca akıllı kart desteklenir.".into());
    }
    let service = page.guard.access(page.origin).map_err(|refused| refused.to_string())?;
    let (login, reply) = card_login(service, pin)?;
    session.login = Some(login);
    Ok(reply)
}

fn answer(page: &Page, session: &mut Session, message: &[u8]) -> String {
    let Ok(Value::Object(mut request)) = serde_json::from_slice::<Value>(message) else {
        return error_dialog("İstek okunamadı.");
    };
    let pin = take_pin(&mut request, "sif");
    let method = text(&request, "method");
    let (origin, post) = (page.origin, page.post);
    session.expire();
    let target = || {
        endpoint(origin, text(&request, "serverBase"), text(&request, "pathEx"))
            .ok_or_else(|| "Beklenmeyen sunucu adresi.".to_string())
    };
    // Sayfanın verdiği sürücü yolu (dll) kullanılmaz; dosyadan anahtar (PKCS12) desteklenmez.
    let result = match method {
        "jsKartaGiris" => start_login(page, session, &request, pin),
        "faturaIptalTalepListele" => list(
            page,
            session,
            &request,
            "FATURA_IPTAL_TALEP_LISTELE",
            "Adıma gelen fatura iptal taleplerini ve oluşturduğum iptal taleplerimi listelemek istiyorum",
        ),
        "faturaItirazTalepListele" => list(
            page,
            session,
            &request,
            "FATURA_ITIRAZ_TALEP_LISTELE",
            "Adıma gelen fatura itiraz taleplerini ve oluşturduğum itiraz taleplerimi listelemek istiyorum",
        ),
        "jsOturumKoduAl" => target().and_then(|t| session_code(session, post, t)),
        "jsGirisMetniAssosImzala" if origin == EARSIV || origin == EARSIV_TEST => sign_assos(page, session, &request),
        "jsGirisMetniImzala" if [PORTAL, EDEFTER, EDEFTER_TEST, EFATURA_TEST].contains(&origin) => {
            sign_login(page, session, &request)
        }
        "jsImzaliGiris" => target().and_then(|t| submit_login(session, post, t)),
        _ => Err("Hokka bu işlemi desteklemiyor; GİB imzalama aracını kullanın.".into()),
    };
    if let (true, Some(l)) = (result.is_ok(), session.login.as_mut()) {
        l.used = Moment::now();
    }
    println!("gib {} -> {}", clean(method), if result.is_ok() { "tamam" } else { "hata" });
    result.unwrap_or_else(|e| {
        println!("gib hatası: {}", clean(&e));
        error_dialog(&e)
    })
}

/// `opened`: WebSocket kurulduğunda çağrılır (çağıran, kısa bağlantı süresini kaldırır). Okuma süre aşımı IDLE olmalıdır.
pub fn handle<S: Read + Write>(stream: &mut S, guard: &Guarded, post: Post, opened: &dyn Fn()) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let Some(origin) = websocket::accept(&mut reader, "gib", "GET ", PORT, |o| ORIGINS.contains(&o))? else { return Ok(()) };
    opened();

    let page = Page { guard, origin: &origin, post };
    let mut session = Session::default();
    let mut message = Zeroizing::new(Vec::new());
    let mut silent = 0;
    loop {
        // Çerçeve sınırında beklenir: süre aşımında veri kaybolmaz, yalnızca PIN silinir.
        match reader.fill_buf() {
            Ok([]) => return Ok(()),
            Ok(_) => silent = 0,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) && silent < 2 => {
                silent += 1;
                session.login = None;
                continue;
            }
            Err(e) => return Err(e),
        }
        session.expire();
        let (last, opcode, data) = websocket::read(&mut reader, MAX_MESSAGE)?;
        match opcode {
            0x8 => return websocket::send(reader.get_mut(), 0x8, &[]),
            0x9 => websocket::send(reader.get_mut(), 0xA, &data)?,
            0xA => {}
            0x0 | 0x1 => {
                if message.len() + data.len() > MAX_MESSAGE {
                    return Ok(());
                }
                message.extend_from_slice(&data);
                if last {
                    let reply = answer(&page, &mut session, &message);
                    message = Zeroizing::default();
                    websocket::send(reader.get_mut(), 0x1, reply.as_bytes())?;
                }
            }
            _ => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_expires_during_sleep() {
        let kept = |since, used| {
            let login = Login {
                since: Moment::slept(since),
                used: Moment::slept(used),
                slot: 0,
                serial: String::new(),
                pin: Zeroizing::default(),
            };
            let mut session = Session { login: Some(login), ..Default::default() };
            session.expire();
            session.login.is_some()
        };
        assert!(kept(IDLE, Duration::ZERO));
        assert!(!kept(IDLE, IDLE));
        assert!(!kept(LOGIN, Duration::ZERO));
    }
}
