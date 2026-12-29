// SPDX-License-Identifier: GPL-3.0-or-later
//! Takılıp çıkarılabilen sahte kart. Gerçek karta ve PIN'e dokunmaz.
use hokka::erisim::Guarded;
use hokka::token::{Card, CardSession, Error, RawCertificate, Result, TokenService, sha384};
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::ecdsa::{Signature, SigningKey};
use p384::pkcs8::EncodePrivateKey;
use std::sync::{Arc, Mutex};

pub const PIN: &str = "1234";

#[derive(Clone)]
pub struct FakeToken {
    pub serial: &'static str,
    pub key: SigningKey,
    pub der: Vec<u8>,
    pub number: String,
}

pub fn token(serial: &'static str, seed: u8) -> FakeToken {
    let key = SigningKey::from_slice(&[seed; 48]).unwrap();
    let pkcs8 = key.to_pkcs8_der().unwrap();
    let pair = rcgen::KeyPair::try_from(pkcs8.as_bytes()).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name.push(rcgen::DnType::CommonName, serial);
    params.key_usages = vec![rcgen::KeyUsagePurpose::ContentCommitment];
    params.use_authority_key_identifier_extension = true;
    params.is_ca = rcgen::IsCa::ExplicitNoCa; // SKI uzantısı yazılsın
    params.serial_number = Some(rcgen::SerialNumber::from(vec![seed]));
    let der = params.self_signed(&pair).unwrap().der().to_vec();
    FakeToken { serial, key, der, number: seed.to_string() }
}

#[derive(Default)]
pub struct World {
    pub present: Option<FakeToken>,
    pub tries: std::collections::HashMap<&'static str, u32>,
    pub stale: bool,
    pub hidden: bool,
    pub fault: Option<&'static str>,
    pub chaos: u64,
    pub logins: u32,
    pub value_reads: u32,
    pub open: i32,
    pub epoch: u64,
    pub restarts: u32,
    pub serial_reads: u32,
    /// Yanlış PIN'e "PIN yanlış" yerine verilecek hata.
    pub refusal: Option<fn() -> Error>,
}

impl World {
    fn fault(&mut self, call: &str) -> Result<()> {
        if self.fault == Some(call) {
            self.fault = None;
            return Err(Error::Lost);
        }
        if self.chaos > 0 {
            self.chaos = self.chaos.wrapping_mul(6364136223846793005).wrapping_add(1);
            if (self.chaos >> 33).is_multiple_of(100) {
                return Err(Error::Lost);
            }
        }
        Ok(())
    }
    fn token(&mut self, call: &str) -> Result<FakeToken> {
        self.fault(call)?;
        match &self.present {
            Some(t) if !self.hidden => Ok(t.clone()),
            _ => Err(Error::Lost),
        }
    }
    pub fn insert(&mut self, t: &FakeToken) {
        self.present = Some(t.clone());
        self.tries.entry(t.serial).or_insert(3);
        self.hidden = self.stale;
        self.epoch += 1;
    }
    pub fn remove(&mut self) {
        self.present = None;
        self.epoch += 1;
    }
}

pub type Shared = Arc<Mutex<World>>;

pub struct Fake(pub Shared);

pub struct FakeSession(Shared, FakeToken, u64);

impl Card for Fake {
    fn reinitialize(&mut self) -> Result<()> {
        let mut w = self.0.lock().unwrap();
        w.hidden = false;
        w.restarts += 1;
        Ok(())
    }
    fn slots(&mut self) -> Result<Vec<u64>> {
        let mut w = self.0.lock().unwrap();
        w.fault("slots")?;
        Ok(if w.present.is_some() && !w.hidden { vec![1] } else { vec![] })
    }
    fn slot_name(&mut self, _: u64) -> Result<String> {
        self.0.lock().unwrap().token("name").map(|_| "Sahte okuyucu".into())
    }
    fn token_serial(&mut self, _: u64) -> Result<String> {
        let mut w = self.0.lock().unwrap();
        w.serial_reads += 1;
        w.token("serial").map(|t| t.serial.into())
    }
    fn certificates(&mut self, _: u64) -> Result<Vec<RawCertificate>> {
        let mut w = self.0.lock().unwrap();
        let t = w.token("certs")?;
        w.value_reads += 1;
        Ok(vec![RawCertificate { der: t.der, id: vec![1] }])
    }
    fn open(&mut self, _: u64) -> Result<Box<dyn CardSession>> {
        let mut w = self.0.lock().unwrap();
        let t = w.token("open")?;
        w.open += 1;
        let epoch = w.epoch;
        Ok(Box::new(FakeSession(self.0.clone(), t, epoch)))
    }
}

impl CardSession for FakeSession {
    fn login(&mut self, pin: &str) -> Result<()> {
        let mut w = self.0.lock().unwrap();
        w.token("login")?;
        if w.epoch != self.2 {
            return Err(Error::Lost);
        }
        w.logins += 1;
        let tries = w.tries.get_mut(self.1.serial).unwrap();
        if pin != PIN {
            *tries -= 1;
            return Err(w.refusal.map_or(Error::PinIncorrect, |e| e()));
        }
        *tries = 3;
        Ok(())
    }
    fn sign(&mut self, _: &[u8], data: &[u8], _: bool) -> Result<Vec<u8>> {
        let mut w = self.0.lock().unwrap();
        w.token("sign")?;
        if w.epoch != self.2 {
            return Err(Error::Lost);
        }
        let signature: Signature = self.1.key.sign_prehash(data).unwrap();
        Ok(signature.to_bytes().to_vec())
    }
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.0.lock().unwrap().open -= 1;
    }
}

/// (etiket, içerik, tüm TLV) dizisi.
pub fn children(mut d: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
    let mut out = Vec::new();
    while !d.is_empty() {
        let (mut len, mut head) = (d[1] as usize, 2);
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            len = d[2..2 + n].iter().fold(0, |a, &b| a * 256 + b as usize);
            head += n;
        }
        out.push((d[0], &d[head..head + len], &d[..head + len]));
        d = &d[head + len..];
    }
    out
}

pub fn valid(cms: &[u8], t: &FakeToken) -> bool {
    let content_info = children(children(cms)[0].1);
    let signed = children(children(content_info[1].1)[0].1);
    let info = children(children(signed.last().unwrap().1)[0].1);
    let mut attrs = info[3].2.to_vec();
    attrs[0] = 0x31;
    let signature = Signature::from_der(info[5].1).unwrap();
    signed[3].1 == t.der && t.key.verifying_key().verify_prehash(&sha384(&attrs), &signature).is_ok()
}

pub fn setup(stale: bool) -> (Shared, Arc<TokenService>) {
    let world: Shared = Arc::new(Mutex::new(World { stale, ..Default::default() }));
    let w = world.clone();
    (world, Arc::new(TokenService::new(move || Ok(Box::new(Fake(w.clone())) as Box<dyn Card>))))
}

pub fn sign(s: &TokenService, t: &FakeToken, pin: &str) -> Result<Vec<u8>> {
    s.sign_cades(1, &t.number, pin, b"deneme", true, true)
}

pub fn replug(w: &Shared, s: &TokenService, t: &FakeToken) {
    w.lock().unwrap().remove();
    s.refresh(0);
    w.lock().unwrap().insert(t);
    s.refresh(1);
}

/// Her siteye izin verilmiş kart.
pub fn open(s: &Arc<TokenService>) -> Guarded {
    Guarded::new(s.clone(), |_, _| Some(true))
}
