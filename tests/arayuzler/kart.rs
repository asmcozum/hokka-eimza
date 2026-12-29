// SPDX-License-Identifier: GPL-3.0-or-later
//! Kart takma, çıkarma, kopma ve PIN koruması.
use crate::sahte_kart::*;
use crate::tel::*;
use hokka::token::{Card, CardSession, Error, RawCertificate, Result, TokenService, sha256, sha384};
use p384::ecdsa::Signature;
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[test]
fn insert_remove_swap() {
    let (a, b) = (token("A", 7), token("B", 9));
    let (w, s) = setup(true);
    assert!(s.list_terminals().is_empty());
    assert!(s.list_certificates(1).unwrap().is_empty());
    w.lock().unwrap().insert(&a);
    assert_eq!(s.list_terminals().len(), 1, "sonradan takılan kart görülür");
    assert_eq!(s.list_certificates(1).unwrap()[0].info.common_name, "A");
    s.list_certificates(1).unwrap();
    assert_eq!(w.lock().unwrap().value_reads, 1, "ikinci listeleme önbellekten");
    let cms = sign(&s, &a, PIN).unwrap();
    assert!(valid(&cms, &a));
    std::fs::write(concat!(env!("CARGO_TARGET_TMPDIR"), "/ornek.cms"), cms).unwrap();
    w.lock().unwrap().remove();
    assert!(s.list_terminals().is_empty() && s.list_certificates(1).unwrap().is_empty());
    w.lock().unwrap().insert(&b);
    s.list_terminals();
    assert_eq!(s.list_certificates(1).unwrap()[0].info.common_name, "B");
    assert!(sign(&s, &a, PIN).is_err());
    w.lock().unwrap().insert(&a); // listelemeden değiştir
    assert_eq!(s.list_certificates(1).unwrap()[0].info.common_name, "A");
}

#[test]
fn loss_during_signing() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    for point in ["open", "login", "sign"] {
        s.list_certificates(1).unwrap();
        let before = w.lock().unwrap().logins;
        w.lock().unwrap().fault = Some(point);
        let result = sign(&s, &a, PIN);
        assert_eq!(result.is_ok(), point == "open", "{point}");
        assert!(w.lock().unwrap().logins - before <= 1, "{point}: PIN bir kez");
        assert_eq!(w.lock().unwrap().open, 0, "{point}: oturum sızmaz");
        assert!(valid(&sign(&s, &a, PIN).unwrap(), &a), "{point} sonrası toparlanır");
    }
}

#[test]
fn digest_signature_is_der() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    let hash = sha384(b"recete");
    // Özet doğrudan ya da DigestInfo ön ekiyle gelebilir.
    let prefixed = [
        &[0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30][..],
        &hash,
    ]
    .concat();
    for input in [&hash, &prefixed] {
        let signature = s.sign_digest(1, &a.number, PIN, input).unwrap();
        let parsed = Signature::from_der(&signature).expect("DER");
        assert!(a.key.verifying_key().verify_prehash(&hash, &parsed).is_ok());
    }
    let logins = w.lock().unwrap().logins;
    for bad in [&[][..], &[1; 31], &[0x30; 67], &[7; 400_000]] {
        assert!(s.sign_digest(1, &a.number, PIN, bad).is_err());
    }
    assert_eq!(w.lock().unwrap().logins, logins, "özet olmayan veri için PIN kullanılmaz");
}

/// e-Rapor akışı: sayfa PIN'i base64 alfabesini imzalatarak dener, sonra her raporun özetini iki kez imzalatır.
#[test]
fn report_signing_flow() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    let g = open(&s);
    let ask = |action: &str, data: &str| {
        let request = json!({"action": action, "transactionUUID": "u-1", "library": "akisp11", "slotId": "1",
            "certSerialNumber": a.number, "dataBase64": data, "pincode": PIN, "addSigningTime": true});
        let encoded = STANDARD.encode(request.to_string());
        let body = format!("--B\r\nContent-Disposition: form-data; name=\"parameters\"\r\n\r\n{encoded}\r\n--B--\r\n");
        let head =
            format!("Origin: https://erapor.saglik.gov.tr\r\nHost: {}\r\nContent-Length: {}", hokka::pwsigner::HOST, body.len());
        let mut wire = Wire(std::io::Cursor::new(format!("POST / HTTP/1.1\r\n{head}\r\n\r\n{body}").into_bytes()), Vec::new());
        hokka::pwsigner::handle(&mut wire, &g).unwrap();
        let text = String::from_utf8(wire.1).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("Access-Control-Allow-Origin: https://erapor.saglik.gov.tr\r\n"));
        let list: Value = serde_json::from_str(body.strip_prefix('(').unwrap().strip_suffix(')').unwrap()).unwrap();
        assert_eq!(list[0]["transactionUUID"], "u-1");
        list[0].clone()
    };
    assert_eq!(ask("initialize", "")["responseCode"], "0");
    assert_eq!(ask("listCardTypeAndSlots", "")["responseCode"], "0");
    let hex: String = a.der.iter().map(|b| format!("{b:02x}")).collect();
    assert!(ask("listSignerCertificatesAsJSON", "")["certificateHex"].as_str().unwrap().eq_ignore_ascii_case(&hex));
    let trial = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    let reply = ask("signCAdES_BES", trial);
    assert_eq!(reply["responseCode"], "0");
    assert!(valid(&STANDARD.decode(reply["signedMime"].as_str().unwrap()).unwrap(), &a));
    for digest in [sha384(b"serhli"), sha384(b"serhsiz"), sha256(b"rapor")] {
        let reply = ask("signPKCS1Padding1.5", &STANDARD.encode(&digest));
        let signature = STANDARD.decode(reply["signature"].as_str().unwrap()).unwrap();
        let signature = Signature::from_der(&signature).expect("DER");
        assert!(a.key.verifying_key().verify_prehash(&digest, &signature).is_ok(), "özet yeniden özetlenmez");
    }
    assert_eq!(w.lock().unwrap().open, 0, "oturum açık kalmaz");
    for (text, code) in [("QQ", "0"), ("QQ=", "0"), ("QQ==", "0"), ("Q", "14"), ("Q=Q=", "14"), ("Q Q", "14"), ("*", "14")] {
        assert_eq!(ask("signCAdES_BES", text)["responseCode"], code, "{text}");
    }
}

#[test]
fn pin_guard() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    assert!(sign(&s, &a, "").is_err());
    assert_eq!(w.lock().unwrap().logins, 0, "boş PIN karta gitmez");
    for _ in 0..5 {
        assert!(sign(&s, &a, "0000").is_err());
    }
    assert_eq!(w.lock().unwrap().logins, 2);
    assert_eq!(w.lock().unwrap().tries["A"], 1, "kart kilitlenmedi");
    assert!(sign(&s, &a, PIN).is_err());
    replug(&w, &s, &a);
    assert!(sign(&s, &a, PIN).is_ok(), "çıkar-tak sonrası açılır");
}

/// Koruma devreye girer girmez ve sürdükçe kullanıcıya haber verilir; doğru PIN ve ilk yanlışta verilmez.
#[test]
fn blocked_pin_is_announced() {
    let a = token("A", 7);
    let world = Shared::default();
    world.lock().unwrap().insert(&a);
    let (w, told) = (world.clone(), Arc::new(Mutex::new(Vec::new())));
    let record = told.clone();
    let card = move || Ok(Box::new(Fake(w.clone())) as Box<dyn Card>);
    let s = Arc::new(TokenService::new(card).with_warning(move |e| record.lock().unwrap().push(e.to_string())));
    let count = || told.lock().unwrap().len();
    assert!(sign(&s, &a, PIN).is_ok());
    assert!(sign(&s, &a, "0000").is_err());
    assert_eq!(count(), 0);
    assert!(matches!(sign(&s, &a, "0000"), Err(Error::PinIncorrect)));
    assert_eq!(count(), 1, "ikinci yanlışta hemen");
    assert!(matches!(sign(&s, &a, PIN), Err(Error::Blocked)));
    assert_eq!(count(), 2);
    replug(&world, &s, &a);
    assert!(sign(&s, &a, PIN).is_ok());
    assert_eq!(count(), 2);
    world.lock().unwrap().refusal = Some(|| Error::PinLocked);
    assert!(sign(&s, &a, "0000").is_err());
    assert_eq!(told.lock().unwrap().last(), Some(&Error::PinLocked.to_string()));
}

/// PW Signer sayfasına nedenin kodu döner; neden ayrıca kullanıcıya bildirilir.
#[test]
fn page_errors_are_announced() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let a = token("A", 7);
    let world = Shared::default();
    world.lock().unwrap().insert(&a);
    let (w, told) = (world.clone(), Arc::new(Mutex::new(Vec::new())));
    let record = told.clone();
    let card = move || Ok(Box::new(Fake(w.clone())) as Box<dyn Card>);
    let g = open(&Arc::new(TokenService::new(card).with_warning(move |e| record.lock().unwrap().push(e.to_string()))));
    let sign = |number: &str, pin: &str| {
        let json = format!(
            r#"{{"action":"signCAdES_BES","slotId":"1","certSerialNumber":"{number}","dataBase64":"QUJD","pincode":"{pin}"}}"#
        );
        let body =
            format!("--B\r\nContent-Disposition: form-data; name=\"parameters\"\r\n\r\n{}\r\n--B--\r\n", STANDARD.encode(json));
        let head = format!("Origin: https://a.gov.tr\r\nHost: {}\r\nContent-Length: {}", hokka::pwsigner::HOST, body.len());
        let mut wire = Wire(std::io::Cursor::new(format!("POST / HTTP/1.1\r\n{head}\r\n\r\n{body}").into_bytes()), Vec::new());
        hokka::pwsigner::handle(&mut wire, &g).unwrap();
        let text = String::from_utf8(wire.1).unwrap();
        let code = text.split_once(r#""responseCode":""#).unwrap().1.split_once('"').unwrap().0.to_string();
        (code, std::mem::take(&mut *told.lock().unwrap()))
    };
    assert_eq!(sign("7", PIN), ("0".into(), vec![]));
    assert_eq!(sign("7", "1"), ("27".into(), vec![Error::PinLength.to_string()]));
    assert_eq!(sign("7", "0000"), ("27".into(), vec![Error::PinIncorrect.to_string()]));
    assert_eq!(sign("8", PIN), ("11".into(), vec!["Sertifika kartta bulunamadı.".to_string()]));
    world.lock().unwrap().fault = Some("sign");
    assert_eq!(sign("7", PIN), ("11".into(), vec![Error::Lost.to_string()]));
    world.lock().unwrap().refusal = Some(|| Error::PinLocked);
    assert_eq!(sign("7", "0000").0, "38");
    world.lock().unwrap().remove();
    assert_eq!(sign("7", PIN).0, "11", "kart işlem sırasında yok");
}

#[test]
fn pin_length() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    for bad in ["1", "123", &"9".repeat(17), &"9".repeat(900_000)] {
        assert!(matches!(sign(&s, &a, bad), Err(Error::PinLength)));
    }
    assert_eq!(w.lock().unwrap().logins, 0, "geçersiz uzunluk karta gitmez");
    assert!(sign(&s, &a, PIN).is_ok(), "deneme sayılmaz");
}

/// Sürücünün kartı bir an görmemesi sayacı sıfırlamaz; yalnızca okuyucudan çıkan kart tek deneme hakkı kazanır.
#[test]
fn pin_guard_survives_glitches() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    w.lock().unwrap().tries.insert("A", 99); // sahte kartın hakkı bitmesin: yalnızca denemeler sayılıyor
    for _ in 0..3 {
        let _ = sign(&s, &a, "0000");
    }
    let mut logins = 2;
    for _ in 0..3 {
        w.lock().unwrap().remove();
        assert!(s.list_terminals().is_empty() && s.list_certificates(1).unwrap().is_empty());
        w.lock().unwrap().insert(&a);
        s.refresh(1);
        for _ in 0..3 {
            assert!(sign(&s, &a, "0000").is_err());
        }
        assert_eq!(w.lock().unwrap().logins, logins, "sürücünün kartı görmemesi");
    }
    for _ in 0..3 {
        replug(&w, &s, &a);
        for _ in 0..3 {
            assert!(sign(&s, &a, "0000").is_err());
        }
        logins += 1;
        assert_eq!(w.lock().unwrap().logins, logins, "çıkar-tak başına tek deneme");
    }
}

#[test]
fn every_failed_login_counts() {
    let a = token("A", 7);
    for refusal in [|| Error::Lost, || Error::Other("CKR_PIN_LEN_RANGE".into()), || Error::PinIncorrect] as [fn() -> Error; 3] {
        let (w, s) = setup(false);
        w.lock().unwrap().insert(&a);
        w.lock().unwrap().refusal = Some(refusal);
        for _ in 0..6 {
            assert!(sign(&s, &a, "0000").is_err());
        }
        assert_eq!(w.lock().unwrap().logins, 2, "{}", refusal());
    }
}

#[test]
fn chaos() {
    let (a, b) = (token("A", 7), token("B", 9));
    let (w, s) = setup(true);
    w.lock().unwrap().insert(&a);
    w.lock().unwrap().chaos = 7;
    let stop = Arc::new(AtomicBool::new(false));
    let (signed, rejected) = (AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|scope| {
        let toggler = scope.spawn(|| {
            let mut n = 0u64;
            while !stop.load(Ordering::SeqCst) {
                n += 1;
                match (n * 7 + n / 3) % 3 {
                    0 => w.lock().unwrap().remove(),
                    1 => w.lock().unwrap().insert(&a),
                    _ => w.lock().unwrap().insert(&b),
                }
                std::thread::sleep(std::time::Duration::from_millis(1 + n % 4));
            }
            n
        });
        let workers: Vec<_> = (0..8)
            .map(|seed| {
                let (s, a, b, signed, rejected) = (&s, &a, &b, &signed, &rejected);
                scope.spawn(move || {
                    for i in 0..400u64 {
                        match (i * 5 + seed + i / 7) % 3 {
                            0 => {
                                s.list_terminals();
                            }
                            1 => {
                                let _ = s.list_certificates(1);
                            }
                            _ => {
                                let t = if (i / 3 + seed) % 2 == 0 { a } else { b };
                                match sign(s, t, PIN) {
                                    Ok(cms) => {
                                        assert!(valid(&cms, t));
                                        signed.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Err(_) => {
                                        rejected.fetch_add(1, Ordering::SeqCst);
                                    }
                                }
                            }
                        }
                        if i % 20 == 0 {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                    }
                })
            })
            .collect();
        for h in workers {
            h.join().expect("iş parçacığı çöktü");
        }
        stop.store(true, Ordering::SeqCst);
        println!("{} tak-çıkar", toggler.join().unwrap());
    });
    println!("{} geçerli imza, {} temiz ret", signed.load(Ordering::SeqCst), rejected.load(Ordering::SeqCst));
    assert!(signed.load(Ordering::SeqCst) > 0);
    w.lock().unwrap().chaos = 0;
    replug(&w, &s, &a);
    let world = w.lock().unwrap();
    assert_eq!(world.open, 0);
    assert!(world.tries.values().all(|&t| t == 3));
    drop(world);
    assert!(valid(&sign(&s, &a, PIN).unwrap(), &a));
}

#[test]
fn unknown_slot_cannot_touch_driver() {
    let a = token("A", 7);
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    s.list_terminals();
    for _ in 0..5 {
        let _ = sign(&s, &a, "0000");
    }
    for slot in [0, 2, 999, u64::MAX] {
        assert!(s.list_certificates(slot).unwrap().is_empty());
        assert!(s.sign_cades(slot, &a.number, PIN, b"x", true, true).is_err());
    }
    assert_eq!(w.lock().unwrap().restarts, 0, "sürücü yeniden başlatılamaz");
    assert!(sign(&s, &a, "0000").is_err());
    assert_eq!(w.lock().unwrap().tries["A"], 1, "PIN sayacı sıfırlatılamaz");
}

#[test]
fn quick_swap_never_signs_with_stale_list() {
    let (a, b) = (token("A", 7), token("B", 9));
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    s.list_terminals();
    s.list_certificates(1).unwrap();
    let before = w.lock().unwrap().serial_reads;
    s.list_certificates(1).unwrap();
    assert_eq!(w.lock().unwrap().serial_reads, before, "art arda istek kartı yeniden okumaz");
    w.lock().unwrap().insert(&b); // liste taze sayılırken kart değişir
    assert!(sign(&s, &a, PIN).is_err());
    assert_eq!(w.lock().unwrap().logins, 0, "PIN yanlış karta gitmez");
    assert!(valid(&sign(&s, &b, PIN).unwrap(), &b));
}

/// Sürücülerin bazısı yeni kartı yeniden başlatılmadan görmez: takılı kart sayısı eksikse bir kez başlatılır.
#[test]
fn refresh_after_plug_event() {
    let a = token("A", 7);
    let (w, s) = setup(true);
    w.lock().unwrap().insert(&a);
    assert_eq!(s.refresh(1).len(), 1);
    let restarts = w.lock().unwrap().restarts;
    assert_eq!(s.refresh(1).len(), 1);
    assert_eq!(w.lock().unwrap().restarts, restarts, "eksik kart yoksa sürücüye dokunulmaz");
    // İki kart takılı, biri tanınmıyor: tek yeniden başlatma, tanınan kart kalır ve imzalar.
    assert_eq!(s.refresh(2).len(), 1);
    assert_eq!(w.lock().unwrap().restarts, restarts + 1);
    assert!(valid(&sign(&s, &a, PIN).unwrap(), &a));
    w.lock().unwrap().remove();
    assert!(s.refresh(0).is_empty());
}

/// Kart yokken yineleyen sayfa sürücüyü yormaz; sonradan takılan kart yine görülür.
#[test]
fn polling_without_card_keeps_driver() {
    let a = token("A", 7);
    let (w, s) = setup(true);
    assert!(s.refresh(0).is_empty());
    let restarts = w.lock().unwrap().restarts;
    for _ in 0..20 {
        assert!(s.list_terminals().is_empty());
    }
    assert_eq!(w.lock().unwrap().restarts, restarts);
    w.lock().unwrap().insert(&a);
    assert_eq!(s.refresh(1).len(), 1);
    assert!(valid(&sign(&s, &a, PIN).unwrap(), &a));
}

/// Süre, kart takılıyken dolunca da fark edilir.
#[test]
fn expiry_is_noticed_while_inserted() {
    let mut a = token("A", 7);
    let key = rcgen::KeyPair::try_from(p384::pkcs8::EncodePrivateKey::to_pkcs8_der(&a.key).unwrap().as_bytes()).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.key_usages = vec![rcgen::KeyUsagePurpose::ContentCommitment];
    params.not_after = (std::time::SystemTime::now() + std::time::Duration::from_secs(3)).into();
    a.der = params.self_signed(&key).unwrap().der().to_vec();
    let (w, s) = setup(false);
    w.lock().unwrap().insert(&a);
    let expired = || s.list_certificates(1).unwrap()[0].info.is_expired();
    assert!(!expired());
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert!(expired());
    assert_eq!(w.lock().unwrap().value_reads, 1, "sertifika yeniden okunmadan");
}

/// Aynı sertifikayı taşıyan iki yuva; ikincisi istenirse okunamaz. İmzalanan veriyi kaydeder.
struct Two {
    der: Vec<u8>,
    signed: Arc<Mutex<Vec<Vec<u8>>>>,
    broken: &'static [u64],
}
struct Recorder(Arc<Mutex<Vec<Vec<u8>>>>);

impl CardSession for Recorder {
    fn login(&mut self, _: &str) -> Result<()> {
        Ok(())
    }
    fn sign(&mut self, _: &[u8], data: &[u8], _: bool) -> Result<Vec<u8>> {
        self.0.lock().unwrap().push(data.to_vec());
        Ok(vec![0; 256])
    }
}

impl Card for Two {
    fn reinitialize(&mut self) -> Result<()> {
        Ok(())
    }
    fn slots(&mut self) -> Result<Vec<u64>> {
        Ok(vec![1, 2])
    }
    fn slot_name(&mut self, slot: u64) -> Result<String> {
        if self.broken.contains(&slot) {
            return Err(Error::Other("adı okunamayan okuyucu".into()));
        }
        Ok(format!("Okuyucu {slot}"))
    }
    fn token_serial(&mut self, slot: u64) -> Result<String> {
        Ok(format!("S{slot}"))
    }
    fn certificates(&mut self, slot: u64) -> Result<Vec<RawCertificate>> {
        if self.broken.contains(&slot) {
            return Err(Error::Other("okunamayan kart".into()));
        }
        Ok(vec![RawCertificate { der: self.der.clone(), id: vec![1] }])
    }
    fn open(&mut self, _: u64) -> Result<Box<dyn CardSession>> {
        Ok(Box::new(Recorder(self.signed.clone())))
    }
}

fn two(der: &[u8], broken: &'static [u64]) -> (Arc<Mutex<Vec<Vec<u8>>>>, TokenService) {
    let (der, signed) = (der.to_vec(), Arc::new(Mutex::new(Vec::new())));
    let record = signed.clone();
    let card = move || Ok(Box::new(Two { der: der.clone(), signed: record.clone(), broken }) as Box<dyn Card>);
    (signed, TokenService::new(card))
}

#[test]
fn unreadable_card_does_not_hide_the_other() {
    let der = token("A", 7).der;
    let slots = |broken| two(&der, broken).1.cards().map(|c| c.iter().map(|(t, _)| t.slot).collect::<Vec<_>>());
    assert_eq!(slots(&[]).unwrap(), [1, 2]);
    assert_eq!(slots(&[1]).unwrap(), [2]);
    assert_eq!(slots(&[2]).unwrap(), [1]);
    assert!(slots(&[1, 2]).is_err(), "hiçbiri okunamıyorsa hata");
    assert_eq!(two(&der, &[1]).1.list_terminals().len(), 2);
}

/// RSA'da çıplak özet, türünü belirten DigestInfo içinde imzalanır; sayfanın DigestInfo'su değiştirilmez.
#[test]
fn rsa_digest_is_wrapped() {
    let (signed, s) = two(include_bytes!("rsa.der"), &[]);
    let number = s.list_certificates(1).unwrap()[0].info.serial_decimal.clone();
    for (size, prefix) in [(20, 15), (32, 19), (48, 19), (64, 19)] {
        let hash = vec![7; size];
        s.sign_digest(1, &number, PIN, &hash).unwrap();
        let wrapped = signed.lock().unwrap().pop().unwrap();
        assert_eq!((wrapped.len(), wrapped[0], wrapped[1] as usize), (prefix + size, 0x30, prefix + size - 2));
        assert!(wrapped.ends_with(&[&[0x04, size as u8], &hash[..]].concat()));
        s.sign_digest(1, &number, PIN, &wrapped).unwrap();
        assert_eq!(signed.lock().unwrap().pop().unwrap(), wrapped);
    }
}
