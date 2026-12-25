// SPDX-License-Identifier: GPL-3.0-or-later
//! Hangi sayfa dinlenir, hangisi karta erişir.
use crate::gib::UPGRADE;
use crate::sahte_kart::*;
use crate::tel::{Wire, frame};
use crate::tobb::tobb;
use hokka::erisim::{Guarded, Refused};
use hokka::is_site;
use hokka::token::{Card, TokenService};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[test]
fn origins() {
    for good in ["https://tgs.sgk.gov.tr", "https://ornek.com", "https://a.gov.tr:8443"] {
        assert!(is_site(good), "{good}");
    }
    for bad in [
        "http://ogn.saglik.gov.tr",
        "https://a.com/.gov.tr",
        "https://a.com?.gov.tr",
        "https://user@x.com:1@a.gov.tr",
        "https://localhost",
        "https://",
        "https://a b.gov.tr",
        "file://",
        "null",
        "",
    ] {
        assert!(!is_site(bad), "{bad}");
    }
}

#[test]
fn only_secure_pages_are_heard() {
    let (_, s) = setup(false);
    let g = open(&s);
    let head = |origin: &str, port: u16, host: &str| {
        let mut wire = Wire(
            std::io::Cursor::new(format!("OPTIONS / HTTP/1.1\r\nOrigin: {origin}\r\nHost: {host}\r\n\r\n").into_bytes()),
            Vec::new(),
        );
        let _ = if port == 9001 { hokka::turksat::handle(&mut wire, &g) } else { hokka::pwsigner::handle(&mut wire, &g) };
        String::from_utf8_lossy(&wire.1[..12]).into_owned()
    };
    for origin in ["https://giris.tobb.org.tr", "https://medos.tobb.org.tr", "https://sanayi.org.tr"] {
        assert!(head(origin, 16357, hokka::pwsigner::HOST).ends_with("204"), "{origin}");
        assert!(head(origin, 9001, "localhost:9001").ends_with("204"), "{origin}");
    }
    for origin in ["http://giris.tobb.org.tr", "null", "file://", "https://a.com/.gov.tr"] {
        assert!(head(origin, 16357, hokka::pwsigner::HOST).ends_with("403"), "{origin}");
    }
}

/// Sınırı aşan istek yanıtsız bırakılmaz.
#[test]
fn oversized_request_is_answered() {
    let (_, s) = setup(false);
    let g = open(&s);
    let fetch = |_: &[u8]| Err("yok".to_string());
    for (host, path) in [(hokka::pwsigner::HOST, "/"), ("localhost:9001", "/"), ("localhost:5975", "/api/v1/signature/sign")] {
        let origin = "https://a.uyap.gov.tr";
        let request = format!("POST {path} HTTP/1.1\r\nOrigin: {origin}\r\nHost: {host}\r\nContent-Length: 99999999\r\n\r\n");
        let mut wire = Wire(std::io::Cursor::new(request.into_bytes()), Vec::new());
        match host {
            "localhost:9001" => hokka::turksat::handle(&mut wire, &g).unwrap(),
            "localhost:5975" => hokka::uyap::handle(&mut wire, &g, &fetch).unwrap(),
            _ => hokka::pwsigner::handle(&mut wire, &g).unwrap(),
        }
        assert!(wire.1.starts_with(b"HTTP/1.1 413"), "{host}");
    }
}

/// İzin verilmeyen site hiçbir servisten kart bilgisi alamaz; kart takılı değilken kullanıcıya soru sorulmaz.
#[test]
fn site_permission() {
    use base64::Engine;
    let a = token("A", 7);
    let world: Shared = Arc::new(Mutex::new(World::default()));
    let (w, asked, answer) = (world.clone(), Arc::new(AtomicU64::new(0)), Arc::new(Mutex::new(Some(false))));
    let (count, reply) = (asked.clone(), answer.clone());
    let service = Arc::new(TokenService::new(move || Ok(Box::new(Fake(w.clone())) as Box<dyn Card>)));
    let g = Guarded::new(service, move |origin, ask| {
        assert!(origin.starts_with("https://"));
        if !ask {
            return None;
        }
        count.fetch_add(1, Ordering::SeqCst);
        *reply.lock().unwrap()
    });
    let raw = |request: String, frames: Vec<u8>, handle: &dyn Fn(&mut Wire)| {
        let mut wire = Wire(std::io::Cursor::new([request.into_bytes(), frames].concat()), Vec::new());
        handle(&mut wire);
        String::from_utf8_lossy(&wire.1).into_owned()
    };
    let post = |path: &str, origin: &str, host: &str, body: String| {
        format!("POST {path} HTTP/1.1\r\nOrigin: {origin}\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    };
    let form = |json: &str| {
        format!(
            "--B\r\nContent-Disposition: form-data; name=\"parameters\"\r\n\r\n{}\r\n--B--\r\n",
            base64::engine::general_purpose::STANDARD.encode(json)
        )
    };
    let fetch =
        |_: &[u8]| hokka::uyap::parse_challenge(br#"{"data":{"txId":"i","content":"c"},"metadata":{"STATUS":"SUCCESS"}}"#);
    let pwsigner = |json: &str| {
        raw(post("/", "https://a.gov.tr", hokka::pwsigner::HOST, form(json)), vec![], &|w| {
            hokka::pwsigner::handle(w, &g).unwrap()
        })
    };
    let turksat = |json: &str| {
        raw(post("/", "https://ornek.com", "localhost:9001", json.into()), vec![], &|w| hokka::turksat::handle(w, &g).unwrap())
    };
    let uyap = |json: &str| {
        raw(post("/api/v1/signature/sign", "https://a.uyap.gov.tr", "localhost:5975", json.into()), vec![], &|w| {
            hokka::uyap::handle(w, &g, &fetch).unwrap()
        })
    };
    let all = || {
        vec![
            pwsigner(r#"{"action":"listCardTypeAndSlots"}"#),
            pwsigner(r#"{"action":"listSignerCertificatesAsJSON","slotId":"1"}"#),
            pwsigner(r#"{"action":"signCAdES_BES","slotId":"1","certSerialNumber":"7","dataBase64":"QUJD","pincode":"1234"}"#),
            turksat(r#"{"method":"GET_CERTIFICATES"}"#),
            turksat(r#"{"method":"AUTHENTICATE","certSerialNr":"7","authSignData":"QUJD","pin":"1234"}"#),
            uyap(r#"{"certificateId":"1:7","password":"1234"}"#),
            raw(
                "GET /api/v1/signature/getCertificates HTTP/1.1\r\nOrigin: https://a.uyap.gov.tr\r\nHost: localhost:5975\r\n\r\n"
                    .into(),
                vec![],
                &|w| hokka::uyap::handle(w, &g, &fetch).unwrap(),
            ),
            tobb(
                &g,
                "https://a.gov.tr",
                "localhost:14950",
                r#"<Request kod="1000019"><gecerlisertifikalar>true</gecerlisertifikalar></Request>"#,
            )
            .1,
            tobb(
                &g,
                "https://a.gov.tr",
                "localhost:14950",
                r#"<Request kod="1003"><terminal>A</terminal><sertifika>7</sertifika><pin>1234</pin></Request>"#,
            )
            .1,
            raw(UPGRADE.into(), frame(r#"{"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":"1234"}"#), &|w| {
                drop(hokka::gib::handle(w, &g, &|_, _, _| Err("yok".into()), &|| {}))
            }),
        ]
    };
    let succeeded = |r: &String| {
        [
            r#""terminal":""#,
            "certificateHex",
            "signedMime",
            "encodedCert",
            "SignedData\":\"",
            "signedData",
            "certificateId",
            "<Result>A#",
            "<Result>OK",
            "applet_showCertificates",
        ]
        .iter()
        .any(|t| r.contains(t))
    };
    let counted = || {
        let w = world.lock().unwrap();
        (w.value_reads, w.logins)
    };

    assert_eq!(all().iter().filter(|r| succeeded(r)).count(), 0);
    assert_eq!(asked.load(Ordering::SeqCst), 0, "kart yokken sorulmaz");
    world.lock().unwrap().insert(&a);
    for no in [Some(false), None] {
        *answer.lock().unwrap() = no;
        assert_eq!(g.access("https://a.gov.tr").err(), Some(Refused::Denied));
        assert_eq!(all().iter().filter(|r| succeeded(r)).count(), 0, "{no:?}");
        assert_eq!(counted(), (0, 0), "sertifika okunmaz, PIN karta gitmez");
    }
    // Kart gerektirmeyen istekler soru sordurmaz.
    let before = asked.load(Ordering::SeqCst);
    assert!(
        pwsigner(r#"{"action":"initialize"}"#).contains(r#""responseCode":"0""#)
            && turksat(r#"{"method":"VERSION"}"#).contains("1.0.64")
    );
    assert_eq!(asked.load(Ordering::SeqCst), before);
    *answer.lock().unwrap() = Some(true);
    let replies = all();
    assert!(replies.iter().all(succeeded), "{replies:#?}");
}
