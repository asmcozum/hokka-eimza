// SPDX-License-Identifier: GPL-3.0-or-later
//! TOBB arayüzü.
use crate::sahte_kart::*;
use crate::tel::{Wire, frame, replies};
use hokka::erisim::Guarded;

pub fn tobb(g: &Guarded, origin: &str, host: &str, xml: &str) -> (String, String) {
    let mut request = format!(
        "GET /tamgaservergate HTTP/1.1\r\nOrigin: {origin}\r\nHost: {host}\r\nUpgrade: websocket\r\n\
                               Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    .into_bytes();
    request.extend(frame(xml));
    let mut wire = Wire(std::io::Cursor::new(request), Vec::new());
    let _ = hokka::tobb::handle(&mut wire, g);
    let split = wire.1.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&wire.1[..split]).into_owned();
    let rest = &wire.1[split..];
    if !rest.is_empty() {
        assert_eq!(rest[0], 0x82, "sayfa ikili çerçeve (Blob) bekler");
        assert_eq!(rest[rest.len() - 4..], [0x88, 2, 3, 0xE8], "bağlantı kapatılır");
    }
    (head, replies(rest).into_iter().next().unwrap_or_default())
}

/// TOBB sayfasının istekleri.
#[test]
fn tobb_interface() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    let (site, host) = ("https://eimza.tobb.org.tr", "localhost:14950");
    let xml = |kind: &str, pin: &str, data: &str| {
        format!(
            "<Request origin=\"{site}/test?a=1&gt;2\" version=\"3.1.0.0\" kod=\"{kind}\" sonimza=\"false\">\
        <license>x==</license><licensescope>x</licensescope><terminal>A</terminal><sertifika>7</sertifika>\
        <gecerlisertifikalar>true</gecerlisertifikalar><pin>{pin}</pin><zamandamgasi/>{data}<paket/></Request>"
        )
    };
    let ask = |kind: &str, pin: &str, data: &str| tobb(&g, site, host, &xml(kind, pin, data)).1;
    let ok = |r: &str| format!("<State>SUCCESS</State><Result>{r}</Result>");
    let error = |c: u32| format!("<State>ERROR</State><Result>{c}</Result>");

    // Kart yok: sayfa bunu hata değil sonuç olarak bekler ve yeniden dener.
    assert!(ask("1000019", "", "").contains(&ok("50002")));
    w.lock().unwrap().insert(&a);
    let list = ask("1000019", "", "");
    assert!(list.contains("<Result>A#Sahte okuyucu#7;;;A;;;"), "{list}");
    assert!(list.contains(";;;TR;;;1.01.1975 03:00:00;;;") && list.contains(";;;True</Result>"), "{list}");
    assert!(ask("1000011", "", "").contains(&ok("A|Sahte okuyucu")));
    assert!(ask("1000012", "", "").contains("<Result>7|A|"));

    assert!(ask("1003", PIN, "").contains(&ok("OK")));
    assert!(ask("1003", "", "").contains(&error(50024)));
    assert!(ask("1003", "9&amp;99", "").contains(&error(50001)));
    assert!(ask("1003", PIN, "").contains(&ok("OK")));

    let data = |kind: &str, packaging: &str, content: &str| {
        format!(
            "<imzalanacakveri base64=\"{content}\" signaturetype=\"{kind}\" \
        signatureprofile=\"None\" signaturepackaging=\"{packaging}\" signaturealgorithm=\"undefined\"/>"
        )
    };
    for packaging in ["0", "1"] {
        let r = ask("1000", PIN, &data("1", packaging, "dmVyaQ=="));
        let cms = b64.decode(r.split("<Result>").nth(1).unwrap().split('<').next().unwrap()).unwrap();
        assert!(valid(&cms, &a));
        assert_eq!(cms.windows(4).any(|w| w == b"veri"), packaging == "0");
    }
    let logins = w.lock().unwrap().logins;
    assert!(ask("1000", PIN, &data("11", "0", "dmVyaQ==")).contains(&error(50023)), "PAdES yok");
    assert!(ask("1000", PIN, &data("1", "0", "")).contains(&error(50005)));
    for kind in ["1001", "1002", "1000016", "1000017", "1000018", "x"] {
        assert!(ask(kind, PIN, &data("1", "0", "dmVyaQ==")).contains(&error(50011)), "{kind}");
    }
    let other =
        |kind: &str| tobb(&g, site, host, &xml(kind, PIN, &data("1", "0", "dmVyaQ==")).replace("<terminal>A", "<terminal>B")).1;
    assert!(
        other("1000012").contains(&ok("50003")) && other("1003").contains(&error(50004)) && other("1000").contains(&error(50004))
    );
    assert!(tobb(&g, site, host, "cop").1.contains(&error(50010)));
    assert_eq!(w.lock().unwrap().logins, logins, "desteklenmeyen istek PIN kullanmaz");

    // İki yanlış PIN'den sonra kart kilitlenmesin diye durulur.
    for _ in 0..2 {
        assert!(ask("1003", "0000", "").contains(&error(50001)));
    }
    assert!(ask("1003", PIN, "").contains(&error(40000)));

    for (origin, host) in
        [("http://eimza.tobb.org.tr", host), ("null", host), (site, "yabanci.com:14950"), (site, "current.ornek.com:14950")]
    {
        let (head, body) = tobb(&g, origin, host, &xml("1000019", "", ""));
        assert!(head.contains("403") && body.is_empty(), "{origin} {host}");
    }
    assert!(tobb(&g, "https://ornek.gov.tr", host, &xml("1000011", "", "")).0.contains("101"));
    // wss denemesi: yanıt yazmadan kapanır.
    let mut tls = Wire(std::io::Cursor::new(vec![0x16, 3, 1, 0, 5]), Vec::new());
    hokka::tobb::handle(&mut tls, &g).unwrap();
    assert!(tls.1.is_empty());
}

/// Tarayıcı büyük isteği parçalara böler; parçalar tek istek sayılır.
#[test]
fn fragments_are_joined() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    let xml = "<Request kod=\"1000011\"></Request>";
    let mut request = b"GET /tamgaservergate HTTP/1.1\r\nOrigin: https://eimza.tobb.org.tr\r\nHost: localhost:14950\r\n\
        Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        .to_vec();
    let last = xml.len().div_ceil(5) - 1;
    for (i, part) in xml.as_bytes().chunks(5).enumerate() {
        request.push(if i == last { 0x80 } else { 0 } | (i == 0) as u8);
        request.extend([0x80 | part.len() as u8, 0, 0, 0, 0]);
        request.extend(part);
    }
    let mut wire = Wire(std::io::Cursor::new(request), Vec::new());
    let _ = hokka::tobb::handle(&mut wire, &open(&s));
    assert!(String::from_utf8_lossy(&wire.1).contains("<State>SUCCESS</State><Result>A|Sahte okuyucu</Result>"));
}
