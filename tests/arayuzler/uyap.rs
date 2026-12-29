// SPDX-License-Identifier: GPL-3.0-or-later
//! UYAP arayüzü.
use crate::sahte_kart::*;
use crate::tel::Wire;
use hokka::erisim::Guarded;
use hokka::token::sha384;

fn call(g: &Guarded, line: &str, origin: &str, host: &str, body: &str) -> (String, serde_json::Value) {
    let request = format!("{line} HTTP/1.1\r\nOrigin: {origin}\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let mut wire = Wire(std::io::Cursor::new(request.into_bytes()), Vec::new());
    let fetch = |certificate: &[u8]| {
        assert!(!certificate.is_empty());
        hokka::uyap::parse_challenge(
            br#"{"data":{"txId":"islem-1","content":"sunucudan-gelen_deger"},"metadata":{"STATUS":"SUCCESS"}}"#,
        )
    };
    hokka::uyap::handle(&mut wire, g, &fetch).unwrap();
    let text = String::from_utf8(wire.1).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.lines().next().unwrap().to_string(), serde_json::from_str(body).unwrap_or_default())
}

#[test]
fn uyap_interface() {
    use base64::Engine;
    let a = token("A", 7);
    let (w, s) = setup(false);
    let g = open(&s);
    w.lock().unwrap().insert(&a);
    let (ok, host, list) = ("https://kurum.uyap.gov.tr", "localhost:5975", "GET /api/v1/signature/getCertificates");
    for origin in
        ["https://uyap.gov.tr.example.com", "http://kurum.uyap.gov.tr", "https://ogn.saglik.gov.tr", "https://sahteuyap.gov.tr"]
    {
        assert!(call(&g, list, origin, host, "").0.contains("403"), "{origin}");
    }
    assert!(call(&g, list, ok, "yabanci.example:5975", "").0.contains("403"), "DNS rebinding");
    let reply = call(&g, list, ok, host, "").1;
    let id = reply["data"][0]["certificates"][0]["certificateId"].as_str().unwrap().to_string();
    let post = "POST /api/v1/signature/sign";
    let body = |pin: &str| serde_json::json!({ "certificateId": id, "password": pin, "content": "ZGVuZW1l" }).to_string();
    assert_eq!(call(&g, post, ok, host, &body("")).1["metadata"]["STATUS"], "ERROR");
    assert_eq!(w.lock().unwrap().logins, 0);
    let signed = call(&g, post, ok, host, &body(PIN)).1;
    assert_eq!(signed["data"]["txId"], "islem-1");
    let cms = base64::engine::general_purpose::STANDARD.decode(signed["data"]["signedData"].as_str().unwrap()).unwrap();
    assert!(valid(&cms, &a));
    let digest = sha384(b"sunucudan-gelen_deger");
    assert!(cms.windows(digest.len()).any(|w| w == digest), "sunucu değeri imzalanır, sayfanın içeriği değil");
    assert!(
        hokka::uyap::parse_challenge(br#"{"data":{"txId":"x","content":"bosluk iceren belge"},"metadata":{"STATUS":"SUCCESS"}}"#)
            .is_err()
    );
}
