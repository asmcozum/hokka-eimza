// SPDX-License-Identifier: GPL-3.0-or-later
//! GİB arayüzü.
use crate::sahte_kart::*;
use crate::tel::{Wire, frame, replies};
use hokka::erisim::Guarded;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub const UPGRADE: &str = "GET / HTTP/1.1\r\nOrigin: https://ebelgebasvuru.gib.gov.tr\r\nHost: localhost:8543\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

pub fn gib(g: &Guarded, origin: &str, messages: &[String], sent: &Mutex<Vec<Vec<u8>>>) -> (String, Vec<String>) {
    let mut request = format!(
        "GET / HTTP/1.1\r\nOrigin: {origin}\r\nHost: localhost:8543\r\nUpgrade: websocket\r\n\
                               Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    .into_bytes();
    for m in messages {
        request.extend(frame(m));
    }
    request.extend_from_slice(&[0x88, 0x80, 0, 0, 0, 0]);
    let mut wire = Wire(std::io::Cursor::new(request), Vec::new());
    let post = |_: &str, path: &str, body: &[u8]| {
        sent.lock().unwrap().push(body.to_vec());
        if path.ends_with("eyeks-esign") {
            return Ok(if body.len() == 20 {
                holders(&[
                    "OTURUMKODU",
                    "E-Fatura portaline girmek istiyorum",
                    "Oturum Kodu: 42",
                    "Sunucu Saati: 22/12/2026 04:09",
                ])
            } else {
                holders(&["HATA", "Kullanıcı sistemde tanımlı değil."])
            });
        }
        let text = "applet_talepListe_iptal('{}')";
        let mut reply = vec![0xAC, 0xED, 0, 5, b't', 0, text.len() as u8];
        reply.extend_from_slice(text.as_bytes());
        Ok(reply)
    };
    let _ = hokka::gib::handle(&mut wire, g, &post, &|| {});
    let split = wire.1.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&wire.1[..split]).into_owned();
    (head, replies(&wire.1[split..]))
}

pub fn holders(values: &[&str]) -> Vec<u8> {
    let mut out = vec![0xAC, 0xED, 0, 5];
    for (i, v) in values.iter().enumerate() {
        out.extend_from_slice(if i == 0 { b"xpt" } else { &[b's', b'q', 0, 0x7E, 0, 0, b't'] });
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    out
}

#[test]
fn gib_interface() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    w.lock().unwrap().insert(&a);
    let sent = Mutex::new(Vec::new());
    let ok = "https://ebelgebasvuru.gib.gov.tr";
    for origin in ["https://yabanci.gov.tr", "http://ebelgebasvuru.gib.gov.tr", "null"] {
        assert!(gib(&g, origin, &[], &sent).0.contains("403"), "{origin}");
    }
    let login = |pin: &str| {
        serde_json::json!({"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":pin,"dll":"C:\\baska.dll"}).to_string()
    };
    let list = |base: &str| {
        serde_json::json!({"method":"faturaIptalTalepListele","etiket":"x","start":"20261212000000",
        "end":"20261222235959","serverBase":base})
        .to_string()
    };
    let base = "https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal";

    // Giriş yapılmadan liste, yabancı sunucu adresi ve bilinmeyen komut imza ürettirmez.
    let (head, r) = gib(
        &g,
        ok,
        &[list(base), login(PIN), list("https://yabanci.example"), r#"{"method":"faturaIptalFaturaIptalEt"}"#.into()],
        &sent,
    );
    assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "{head}");
    assert!(r[0].starts_with("hataDialog("));
    assert!(r[1].starts_with("applet_showCertificates(\"[{alias:'"));
    assert!(r[2].starts_with("hataDialog(") && r[3].starts_with("hataDialog("));
    assert!(sent.lock().unwrap().is_empty());

    // Girişten sonra sayfa yeniden PIN göndermeden birden çok liste ister.
    let (_, r) = gib(&g, ok, &[login(PIN), list(base), list(base)], &sent);
    assert_eq!(r[1], "applet_talepListe_iptal('{}')");
    assert_eq!(r[2], "applet_talepListe_iptal('{}')");
    // Yeni bağlantı eski oturumu kullanamaz.
    let (_, r) = gib(&g, ok, &[list(base)], &sent);
    assert!(r[0].starts_with("hataDialog("));
    let bodies = sent.lock().unwrap();
    assert_eq!(bodies.len(), 2);
    let prefix = hokka::gib::request_body("FATURA_IPTAL_TALEP_LISTELE", &[]);
    assert_eq!(prefix.len(), 139, "resmi aracın gövdesiyle aynı uzunluk");
    assert_eq!(bodies[0][..135], prefix[..135]);
    assert!(valid(&bodies[0][139..], &a));
    // İmzacı anahtar kimliğiyle ([0], 20 bayt) gösterilir; NULL parametreli algoritma yoktur.
    let cms = &bodies[0][139..];
    assert!(cms.windows(2).any(|w| w == [0x80, 0x14]));
    assert!(!cms.windows(13).any(|w| w == [0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]));
    let text = "listelemek istiyorum\n20261212000000\n20261222235959";
    assert!(bodies[0].windows(text.len()).any(|w| w == text.as_bytes()));
}

#[test]
fn gib_session_login() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    w.lock().unwrap().insert(&a);
    let sent = Mutex::new(Vec::new());
    let portal = "https://portal.efatura.gov.tr";
    let server =
        |method: &str, base: &str| serde_json::json!({"method":method,"serverBase":base,"pathEx":"eyeks-esign"}).to_string();
    let base = "https://portal.efatura.gov.tr:443/efatura";
    let login = serde_json::json!({"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":PIN}).to_string();
    let sign = |text: &str| {
        serde_json::json!({"method":"jsGirisMetniImzala","metin":text,"oturumKod":"Oturum Kodu: 42",
        "saat":"Sunucu Saati: 22/12/2026 04:09","etiket":"x"})
        .to_string()
    };

    let (_, r) = gib(
        &g,
        portal,
        &[
            server("jsOturumKoduAl", "https://yabanci.example/efatura"),
            login.clone(),
            sign("E-Fatura portaline girmek istiyorum"),
            server("jsOturumKoduAl", base),
            sign("Başka bir belge"),
            sign("E-Fatura portaline girmek istiyorum"),
            server("jsImzaliGiris", base),
        ],
        &sent,
    );
    assert!(r[0].starts_with("hataDialog(") && r[2].starts_with("hataDialog("), "{r:?}");
    assert!(r[3].starts_with("applet_oturumkoduAlindi(\"E-Fatura portaline"));
    assert!(r[4].starts_with("hataDialog("), "sunucunun vermediği metin imzalanmaz");
    assert_eq!(r[5], "applet_imzaAtildi();");
    assert!(r[6].contains("tanımlı değil"));
    let bodies = sent.lock().unwrap();
    assert_eq!(bodies.len(), 2);
    // Resmi istekte CMS öncesi 345 bayt, oturum kodu 50 bayt; buradaki kod 15 bayt.
    let cms_at = bodies[1].windows(2).position(|w| w == [0x30, 0x82]).unwrap();
    assert_eq!(cms_at, 345 - (50 - 15));
    assert!(valid(&bodies[1][cms_at..], &a));
    // e-Belge sayfasının komutları başka origin'de çalışmaz.
    let assos = serde_json::json!({"method":"jsGirisMetniAssosImzala","metin":"veri","etiket":"x"}).to_string();
    let earsiv = "https://earsivportal.efatura.gov.tr";
    drop(bodies);
    let (_, r) = gib(&g, portal, &[login.clone(), assos.clone()], &sent);
    assert!(r[1].starts_with("hataDialog("), "e-Arşiv komutu başka sayfada çalışmaz");
    let (_, r) = gib(&g, earsiv, &[assos.clone(), login, assos], &sent);
    assert!(r[0].starts_with("hataDialog("));
    assert!(r[2].starts_with("applet_imzaAtildi('MI"), "{}", r[2]);
    assert!(gib(&g, "https://yabanci.efatura.gov.tr", &[], &sent).0.contains("403"));
    // e-Defter test uygulaması yalnızca kendi sunucusuna bağlanır.
    let (test, own) = ("https://uygtest.edefter.gov.tr", "https://uygtest.edefter.gov.tr:443/edefter");
    let metin = sign("E-Fatura portaline girmek istiyorum");
    let (_, r) = gib(
        &g,
        test,
        &[
            server("jsOturumKoduAl", base),
            server("jsOturumKoduAl", own),
            serde_json::json!({"method":"jsKartaGiris",
        "anahtarTip":"PKCS11","sif":PIN})
            .to_string(),
            metin,
            server("jsImzaliGiris", own),
        ],
        &sent,
    );
    assert!(r[0].starts_with("hataDialog(") && r[1].starts_with("applet_oturumkoduAlindi("), "{r:?}");
    assert_eq!(r[3], "applet_imzaAtildi();");
    assert!(r[4].contains("tanımlı değil"));
    assert!(gib(&g, portal, &[server("jsOturumKoduAl", own)], &sent).1[0].starts_with("hataDialog("));
    assert!(gib(&g, "https://yabanci.edefter.gov.tr", &[], &sent).0.contains("403"));
    let test = "https://test.efatura.gov.tr";
    for base in ["https://test.efatura.gov.tr:443/efatura", "https://test.efatura.gov.tr:443/ebilet"] {
        assert!(gib(&g, test, &[server("jsOturumKoduAl", base)], &sent).1[0].starts_with("applet_oturumkoduAlindi("), "{base}");
    }
    assert!(gib(&g, test, &[server("jsOturumKoduAl", base)], &sent).1[0].starts_with("hataDialog("), "canli sunucuya gidemez");
}

/// Test ortamlarının iptal/itiraz listeleri yalnızca kendi sunucularına gider.
#[test]
fn gib_test_lists() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    w.lock().unwrap().insert(&a);
    let login = serde_json::json!({"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":PIN}).to_string();
    let list = |base: &str, start: &str, end: &str| {
        serde_json::json!({"method":"faturaItirazTalepListele","etiket":"x",
        "start":start,"end":end,"serverBase":base})
        .to_string()
    };
    let (old, new) = ("https://test.efatura.gov.tr/FaturaIptal", "https://ebelgebasvurutest.gib.gov.tr/api/v1/faturaIptal");
    let live = "https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal";
    for (origin, own, foreign) in [
        ("https://test.efatura.gov.tr", old, live),
        ("https://ebelgebasvurutest.gib.gov.tr", new, live),
        ("https://ebelgebasvuru.gib.gov.tr", live, new),
        ("https://portal.efatura.gov.tr", "", live),
    ] {
        let sent = Mutex::new(Vec::new());
        let (_, r) = gib(&g, origin, &[login.clone(), list(foreign, "", "")], &sent);
        assert!(r[1].starts_with("hataDialog("), "{origin}");
        assert!(sent.lock().unwrap().is_empty());
        if own.is_empty() {
            continue;
        }
        let (_, r) = gib(
            &g,
            origin,
            &[login.clone(), list(own, "20261201", "20261222"), list(own, "", ""), list(own, "20261201", "")],
            &sent,
        );
        assert!(r[1].starts_with("applet_talepListe") && r[2].starts_with("applet_talepListe"), "{r:?}");
        assert!(r[3].starts_with("hataDialog("));
        let text = b"\n20261201000000\n20261222235959";
        assert!(sent.lock().unwrap()[0].windows(text.len()).any(|w| w == text));
    }
    // Talep oluşturma, onaylama, reddetme ve silme test ortamında da yoktur.
    let sent = Mutex::new(Vec::new());
    for m in [
        "faturaIptalTalepKaydet",
        "faturaIptalFaturaIptalEt",
        "faturaIptalTalepReddet",
        "faturaIptalTalepSil",
        "faturaItirazTalepKabulEt",
    ] {
        let (_, r) = gib(
            &g,
            "https://test.efatura.gov.tr",
            &[login.clone(), serde_json::json!({"method":m,"serverBase":old}).to_string()],
            &sent,
        );
        assert!(r[1].starts_with("hataDialog("), "{m}");
    }
    assert!(sent.lock().unwrap().is_empty());
}

/// Mesajları sırayla verir; aralarda okuma süre aşımı olur.
struct Quiet(std::collections::VecDeque<Option<Vec<u8>>>, Vec<u8>);

impl std::io::Read for Quiet {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self.0.pop_front() {
            None => Ok(0),
            Some(None) => Err(std::io::ErrorKind::TimedOut.into()),
            Some(Some(mut d)) => {
                let n = d.len().min(b.len());
                b[..n].copy_from_slice(&d[..n]);
                if n < d.len() {
                    self.0.push_front(Some(d.split_off(n)));
                }
                Ok(n)
            }
        }
    }
}

impl std::io::Write for Quiet {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn gib_forgets_pin_when_silent() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    w.lock().unwrap().insert(&a);
    let login = frame(&serde_json::json!({"method": "jsKartaGiris", "anahtarTip": "PKCS11", "sif": PIN}).to_string());
    let list = frame(&serde_json::json!({"method": "faturaIptalTalepListele", "serverBase": "https://ebelgebasvuru.gib.gov.tr/api/v1/faturaIptal",
        "start": "20261201000000", "end": "20261222235959"}).to_string());
    let post = |_: &str, _: &str, _: &[u8]| -> std::result::Result<Vec<u8>, String> { Err("ulasilamadi".into()) };
    let opened = AtomicU64::new(0);
    let mut wire = Quiet([Some(UPGRADE.into()), Some(login), None, Some(list), None, None, None, None].into(), Vec::new());
    assert!(
        hokka::gib::handle(&mut wire, &g, &post, &|| {
            opened.fetch_add(1, Ordering::SeqCst);
        })
        .is_err(),
        "sonunda kapanır"
    );
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    assert_eq!(w.lock().unwrap().logins, 1, "sessizlikten sonra PIN kullanılmaz");
    assert!(String::from_utf8_lossy(&wire.1).contains("Önce karta giriş yapın"));
    assert_eq!(wire.0.len(), 1, "üç sessiz süreden sonra kapanır");
}

/// Menüden kaldırılan izin, karta giriş yapılmış açık bağlantıda da geçerlidir; giriş de silinir.
#[test]
fn revoked_site_cannot_sign() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    // İzin, ilk imzadan hemen sonra kaldırılır ve üçüncü istekten önce geri verilir.
    let checks = AtomicU64::new(0);
    let g = Guarded::new(s, move |_, _| Some(checks.fetch_add(1, Ordering::SeqCst) != 2));
    let login = serde_json::json!({"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":PIN}).to_string();
    let sign = serde_json::json!({"method":"jsGirisMetniAssosImzala","metin":"veri","etiket":"x"}).to_string();
    let messages = [login, sign.clone(), sign.clone(), sign];
    let (_, r) = gib(&g, "https://earsivportal.efatura.gov.tr", &messages, &Mutex::new(Vec::new()));
    assert!(r[1].starts_with("applet_imzaAtildi('MI"));
    assert!(r[2].contains("izin verilmedi"), "{}", r[2]);
    assert!(r[3].contains("Önce karta giriş yapın"), "{}", r[3]);
    assert_eq!(w.lock().unwrap().logins, 2, "izinsiz istekte PIN kullanılmaz");
}
