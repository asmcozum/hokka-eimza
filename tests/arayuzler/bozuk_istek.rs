// SPDX-License-Identifier: GPL-3.0-or-later
//! Bozulmuş isteklere dayanıklılık.
use crate::gib::{UPGRADE, holders};
use crate::sahte_kart::*;
use crate::tel::{Wire, frame};

/// Dört kapıya ve çözümleyicilere bozulmuş istekler: hiçbiri çöktürmemeli, PIN'siz imza çıkmamalı.
fn fuzz(seed: u64) {
    use base64::Engine;
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    w.lock().unwrap().insert(&a);
    let json = [
        r#"{"action":"signCAdES_BES","transactionUUID":"u","slotId":"1","certSerialNumber":"7","dataBase64":"QUJD","pincode":"","isAttached":true}"#,
        r#"{"action":"signPKCS1Padding1.5","transactionUUID":"u","slotId":"1","certSerialNumber":"7","dataBase64":"MDEwDQYJYIZIAWUDBAIBBQAEIA==","pincode":""}"#,
        r#"{"action":"listSignerCertificatesAsJSON","transactionUUID":"u","slotId":"1"}"#,
        r#"{"method":"AUTHENTICATE","certSerialNr":"7","authSignData":"QUJD","pin":""}"#,
        r#"{"method":"GET_CERTIFICATES"}"#,
        r#"{"certificateId":"1:7","password":"","content":"eA=="}"#,
        r#"{"method":"jsKartaGiris","anahtarTip":"PKCS11","sif":""}"#,
        r#"{"method":"jsOturumKoduAl","serverBase":"https://portal.efatura.gov.tr/efatura","pathEx":"eyeks-esign"}"#,
    ];
    let xml = [
        r#"<Request origin="x" kod="1000019"><terminal/><gecerlisertifikalar>true</gecerlisertifikalar></Request>"#,
        r#"<Request origin="x" kod="1003"><terminal>A</terminal><sertifika>7</sertifika><pin></pin></Request>"#,
        r#"<Request origin="x" kod="1000"><terminal>A</terminal><sertifika>7</sertifika><pin></pin><imzalanacakveri base64="QUJD" signaturetype="1" signaturepackaging="0"/></Request>"#,
    ];
    let mut n = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut rnd = move |k: usize| {
        n ^= n << 13;
        n ^= n >> 7;
        n ^= n << 17;
        (n >> 11) as usize % k.max(1)
    };
    let mut mangle = |mut d: Vec<u8>, times: usize| {
        for _ in 0..rnd(times) {
            let i = rnd(d.len());
            match rnd(6) {
                0 => d[i] = rnd(256) as u8,
                1 => {
                    d.remove(i);
                }
                2 => d.insert(i, b"\"{}[]\\:,\r\n\0\xff"[rnd(12)]),
                3 => d.truncate(i + 1),
                4 => {
                    let j = i + rnd(d.len() - i);
                    let part = d[i..j].to_vec();
                    d.splice(i..i, part);
                }
                _ => d[i] ^= 1 << rnd(8),
            }
            if d.is_empty() {
                d.push(0);
            }
        }
        (d, rnd(8))
    };
    let start = std::time::Instant::now();
    let mut count = 0u32;
    while count < 30_000 && start.elapsed().as_secs() < 20 {
        count += 1;
        let (body, pick) = mangle(json[count as usize % json.len()].into(), 5);
        let http = |line: &str, origin: &str, host: &str, body: &[u8]| {
            let mut r = format!("{line} HTTP/1.1\r\nOrigin: {origin}\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n", body.len())
                .into_bytes();
            r.extend_from_slice(body);
            r
        };
        let post = |_: &str, _: &str, b: &[u8]| Ok(b.to_vec());
        let fetch = |_: &[u8]| hokka::uyap::parse_challenge(&body);
        let form = format!(
            "--B\r\nContent-Disposition: form-data; name=\"parameters\"\r\n\r\n{}\r\n--B--\r\n",
            base64::engine::general_purpose::STANDARD.encode(&body)
        );
        let (request, _) = mangle(xml[count as usize % xml.len()].into(), 5);
        let raw = match count % 5 {
            0 => http("POST /", "https://a.gov.tr", hokka::pwsigner::HOST, form.as_bytes()),
            1 => http("POST /", "https://a.gov.tr", "localhost:9001", &body),
            2 => http("POST /api/v1/signature/sign", "https://a.uyap.gov.tr", "localhost:5975", &body),
            3 => {
                let mut r = b"GET /tamgaservergate HTTP/1.1\r\nOrigin: https://a.gov.tr\r\nHost: localhost:14950\r\nUpgrade: websocket\r\nSec-WebSocket-Key: eA==\r\n\r\n".to_vec();
                r.extend(frame(&String::from_utf8_lossy(&request)));
                r
            }
            _ => {
                let mut r = UPGRADE.as_bytes().to_vec();
                r.extend(frame(&String::from_utf8_lossy(&body)));
                r
            }
        };
        let raw = if pick == 0 { mangle(raw, 4).0 } else { raw };
        let mut wire = Wire(std::io::Cursor::new(raw), Vec::new());
        let _ = match count % 5 {
            0 => hokka::pwsigner::handle(&mut wire, &g),
            1 => hokka::turksat::handle(&mut wire, &g),
            2 => hokka::uyap::handle(&mut wire, &g, &fetch),
            3 => hokka::tobb::handle(&mut wire, &g),
            _ => hokka::gib::handle(&mut wire, &g, &post, &|| {}),
        };
        let _ = hokka::gib::reply_text(&mangle(vec![0xAC, 0xED, 0, 5, 0x7C, 0, 0, 0, 0, 0, 0, 0, 2, b'a', b'p'], 6).0);
        let _ = hokka::gib::holder_texts(&mangle(holders(&["OTURUMKODU", "a", "b", "c"]), 6).0);
        let _ = hokka::cms::CertInfo::parse(mangle(a.der.clone(), 8).0);
    }
    println!("{count} bozuk istek");
    assert!(count > 1_000);
    assert_eq!(w.lock().unwrap().open, 0);
    let logins = w.lock().unwrap().logins;
    assert!(logins <= 2, "bozulmuş PIN en fazla iki kez denenir: {logins}");
}

#[test]
fn fuzz_1() {
    fuzz(1)
}

#[test]
fn fuzz_2() {
    fuzz(2)
}

#[test]
fn fuzz_3() {
    fuzz(3)
}
