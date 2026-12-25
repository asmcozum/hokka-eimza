// SPDX-License-Identifier: GPL-3.0-or-later
//! Türksat arayüzü.
use crate::sahte_kart::*;
use crate::tel::Wire;

#[test]
fn turksat_interface() {
    use base64::Engine;
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    let send = |origin: &str, host: &str, body: serde_json::Value| {
        let body = body.to_string();
        let mut d = Wire(
            std::io::Cursor::new(
                format!("POST / HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                    .into_bytes(),
            ),
            Vec::new(),
        );
        hokka::turksat::handle(&mut d, &g).unwrap();
        let text = String::from_utf8(d.1).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_string(), serde_json::from_str::<serde_json::Value>(body).unwrap_or_default())
    };
    let (ok, host) = ("https://ebysegitim.meb.gov.tr", "localhost:9001");
    let list = serde_json::json!({"method": "GET_CERTIFICATES"});
    assert!(send("http://yabanci.example", host, list.clone()).0.contains("403"));
    assert!(send(ok, "yabanci.example:9001", list.clone()).0.contains("403"), "DNS rebinding");
    assert_eq!(send(ok, host, list.clone()).1["RequestMethod"], "ERROR", "kart yok");
    w.lock().unwrap().insert(&a);
    let certs = send(ok, host, list).1;
    let serial = certs["certList"][0]["CertSerialNumber"].as_str().unwrap().to_string();
    assert_eq!(serial, a.number);
    assert_eq!(certs["certList"][0]["validEndDate"].as_str().unwrap().split('/').count(), 3);

    // 30 baytlik giriş verisi; sayfada olduğu gibi 40 karakter.
    let challenge = base64::engine::general_purpose::STANDARD.encode([0xA5u8; 30]);
    let auth = |data: &str, pin: &str| serde_json::json!({"pin": pin, "certSerialNr": serial, "signSettings": "PD94", "authSignData": data, "method": "AUTHENTICATE"});
    assert_eq!(send(ok, host, auth("bu bir belge metni", PIN)).1["RequestMethod"], "ERROR");
    assert_eq!(send(ok, host, auth(&"QUJD".repeat(100), PIN)).1["RequestMethod"], "ERROR");
    assert_eq!(w.lock().unwrap().logins, 0, "geçersiz veri karta ulaşmaz");
    assert_eq!(send(ok, host, serde_json::json!({"method": "SIGN", "pin": PIN})).1["RequestMethod"], "ERROR");
    let r = send(ok, host, auth(&challenge, PIN)).1;
    assert_eq!((&r["RequestMethod"], &r["AuthResult"]["AuthSuccess"]), (&"AUTHENTICATE".into(), &true.into()));
    let cms = base64::engine::general_purpose::STANDARD
        .decode(r["AuthResult"]["SignedData"].as_str().unwrap().replace('\n', ""))
        .unwrap();
    assert!(valid(&cms, &a));

    // Siteler veriyi URL türünde de gönderir; imzalanan yine metnin kendisidir.
    let url = base64::engine::general_purpose::URL_SAFE.encode([0xFBu8, 0xFF, 0xBF].repeat(10));
    assert!(url.len() == 40 && url.contains('-') && url.contains('_'));
    let r = send(ok, host, auth(&url, PIN)).1;
    assert_eq!(r["AuthResult"]["AuthSuccess"], true, "{r}");
    let other = base64::engine::general_purpose::STANDARD
        .decode(r["AuthResult"]["SignedData"].as_str().unwrap().replace('\n', ""))
        .unwrap();
    assert!(valid(&other, &a) && other.windows(40).any(|w| w == url.as_bytes()));

    // Gözlenen Türksat imzasıyla aynı yapı.
    let signed = children(children(children(&cms)[0].1)[1].1);
    let signed = children(signed[0].1);
    let sha384_alg: &[u8] = &[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    assert_eq!((signed[0].1, signed[1].1), (&[1u8][..], sha384_alg));
    assert!(signed[2].1.ends_with(challenge.as_bytes()), "base64 metnin kendisi imzalanır");
    let info = children(children(signed.last().unwrap().1)[0].1);
    assert_eq!((info[1].0, info[2].2, info[4].1.len()), (0x30, sha384_alg, 10));
    let attrs = children(info[3].1);
    assert_eq!(attrs.iter().take(3).map(|x| x.1.len()).collect::<Vec<_>>(), [24, 28, 63]);
    assert_eq!(attrs.len(), 5);
    let found = attrs.iter().find(|x| x.1.len() == 165).expect("politika özniteliği");
    let mut policy = vec![
        0x30, 0x81, 0xa5, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0f, 0x31, 0x81, 0x95, 0x30,
        0x81, 0x92, 0x06, 0x0c, 0x60, 0x86, 0x18, 0x01, 0x3d, 0x00, 0x01, 0xa7, 0x4e, 0x03, 0x03, 0x01, 0x30, 0x2f,
    ];
    policy.extend_from_slice(&[
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20, 0xff, 0x39,
    ]);
    assert!(found.2.starts_with(&policy));
    assert!(found.2.ends_with(b"216792161015070321.pdf"));
}
