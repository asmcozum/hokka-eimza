// SPDX-License-Identifier: GPL-3.0-or-later
//! Gerçek kart: resmi PKCS#11 sürücüsü üzerinden.
use crate::token::{Card, CardSession, Error, RawCertificate, Result};
use cryptoki::context::Pkcs11;
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn map(e: CkError) -> Error {
    match e {
        CkError::Pkcs11(rv, function) => match rv {
            RvError::DeviceRemoved
            | RvError::DeviceError
            | RvError::SessionClosed
            | RvError::SessionHandleInvalid
            | RvError::TokenNotPresent
            | RvError::TokenNotRecognized
            | RvError::CryptokiNotInitialized
            | RvError::SlotIdInvalid
            | RvError::GeneralError
            | RvError::FunctionFailed
            | RvError::ObjectHandleInvalid => Error::Lost,
            RvError::PinIncorrect => Error::PinIncorrect,
            RvError::PinLocked => Error::PinLocked,
            other => Error::Other(format!("PKCS#11 {function}: {other}")),
        },
        other => Error::Other(format!("PKCS#11: {other}")),
    }
}

/// AKİS sürücüsü CK_C_INITIALIZE_ARGS yapısını reddeder (CKR_ARGUMENTS_BAD); NULL ile başlatılır.
/// Çok iş parçacığı koruması istenmez: bütün çağrılar TokenService kilidi altındadır.
fn initialize_with_null(path: &std::path::Path) -> Result<()> {
    type Initialize = unsafe extern "C" fn(*mut std::ffi::c_void) -> std::ffi::c_ulong;
    // SAFETY: imza PKCS#11 v2.40 C_Initialize tanımıdır; DLL cryptoki tarafından yüklü kalır.
    let rv = unsafe {
        let library = libloading::Library::new(path).map_err(|e| Error::Other(e.to_string()))?;
        let initialize = library.get::<Initialize>(b"C_Initialize\0").map_err(|e| Error::Other(e.to_string()))?;
        initialize(std::ptr::null_mut())
    };
    match rv {
        0 | 0x191 /* zaten başlatılmış */ => Ok(()),
        other => Err(Error::Other(format!("C_Initialize başarısız: 0x{other:X}"))),
    }
}

/// PIN girilmemiş boşta oturum. AKİS sürücüsünde C_CloseSession 1 saniye bekler; bu yüzden oturum
/// kapatılmaz, C_Logout'tan sonra bir sonraki işlem için saklanır.
type Idle = Arc<Mutex<Option<(u64, Session)>>>;

pub struct Pkcs11Card {
    path: PathBuf,
    context: Option<Pkcs11>,
    idle: Idle,
    pin_length: (usize, usize),
    _hold: Option<std::fs::File>,
}

impl Pkcs11Card {
    /// `hold`: imzası doğrulanan dosyayı, kullanım boyunca değiştirilemez tutar.
    pub fn new(path: PathBuf, hold: Option<std::fs::File>) -> Result<Self> {
        let mut card = Pkcs11Card { path, context: None, idle: Idle::default(), pin_length: (0, 0), _hold: hold };
        card.reinitialize()?;
        Ok(card)
    }

    fn context(&self) -> Result<&Pkcs11> {
        self.context.as_ref().ok_or(Error::Lost)
    }

    fn slot(id: u64) -> Result<Slot> {
        Slot::try_from(id).map_err(map)
    }

    fn take_idle(&self) -> Option<(u64, Session)> {
        crate::locked(&self.idle).take()
    }

    fn session(&self, slot: u64) -> Result<Pkcs11Session> {
        let context = self.context()?;
        let session = match self.take_idle().filter(|(s, session)| *s == slot && is_public(session)) {
            Some((_, session)) => session,
            None => context.open_ro_session(Self::slot(slot)?).map_err(map)?,
        };
        Ok(Pkcs11Session { session: Some(session), slot, idle: self.idle.clone(), login_tried: false })
    }
}

fn is_public(session: &Session) -> bool {
    session.get_session_info().is_ok_and(|i| matches!(i.session_state(), SessionState::RoPublic))
}

fn attribute(session: &Session, handle: cryptoki::object::ObjectHandle, kind: AttributeType) -> Result<Vec<u8>> {
    for a in session.get_attributes(handle, &[kind]).map_err(map)? {
        match a {
            Attribute::Value(v) | Attribute::Id(v) => return Ok(v),
            _ => {}
        }
    }
    Ok(Vec::new())
}

/// pcscd adı "Üretici model [arayüz] (seri no) 00 00" biçimindedir ve sayfalardaki kutulara sığmaz.
/// Köşeli parantezdeki ürün adı, orada yalnızca genel sözcükler varsa baştaki ad gösterilir; sondaki sayaçlar yalnızca ikinci okuyucu veya yuvada gösterilir. Seri no atılır.
#[cfg(target_os = "linux")]
fn short_name(full: &str) -> String {
    const COMMON: &[&str] = &["smart", "card", "smartcard", "reader", "ccid", "interface", "usb", "icc", "device"];
    let distinct = |text: &str| text.split_whitespace().any(|w| !COMMON.contains(&w.to_lowercase().as_str()));
    let mut words: Vec<&str> = full.split_whitespace().collect();
    let number = |w: &str| (w.len() == 2).then(|| u32::from_str_radix(w, 16).ok()).flatten();
    let (mut reader, mut slot) = (0, 0);
    if let [.., r, s] = words[..]
        && let (Some(r), Some(s)) = (number(r), number(s))
    {
        (reader, slot) = (r, s);
        words.truncate(words.len() - 2);
    }
    let name = words.join(" ");
    let base = name.split(['[', '(']).next().unwrap_or("").trim();
    let inner = name.split_once('[').map_or("", |(_, r)| r.split(']').next().unwrap_or("")).trim();
    let mut short = [inner, base].into_iter().find(|n| distinct(n)).unwrap_or(&name).to_string();
    if reader > 0 {
        short += &format!(" {}", reader + 1);
    }
    if slot > 0 {
        short += &format!(" / {}", slot + 1);
    }
    short
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn reader_names_are_short() {
        for (full, short) in [
            ("Inside Secure AT90SCR200 [ATR19 Smart Card Reader] 00 00", "ATR19 Smart Card Reader"),
            ("Inside Secure AT90SCR200 [ATR19 Smart Card Reader] 01 00", "ATR19 Smart Card Reader 2"),
            ("Gemalto PC Twin Reader (A1B2C3) 00 00", "Gemalto PC Twin Reader"),
            ("Generic EMV Smartcard Reader [CCID Interface] (2010) 00 01", "Generic EMV Smartcard Reader / 2"),
            ("Smart Card Reader 00 00", "Smart Card Reader"),
            ("ACS ACR39U ICC Reader 0A 00", "ACS ACR39U ICC Reader 11"),
            ("Kesik [ATR19 Smart Ca", "ATR19 Smart Ca"),
            ("", ""),
        ] {
            assert_eq!(super::short_name(full), short, "{full}");
        }
    }
}

impl Card for Pkcs11Card {
    fn reinitialize(&mut self) -> Result<()> {
        if let Some(old) = self.context.take() {
            let _ = old.finalize();
        }
        // C_Finalize bütün oturumları bitirdi; eski tutamaç kapatılırsa yeni bir oturumunkiyle çakışabilir.
        std::mem::forget(self.take_idle());
        let context = Pkcs11::new(&self.path).map_err(map)?;
        initialize_with_null(&self.path)?;
        self.context = Some(context);
        Ok(())
    }

    fn slots(&mut self) -> Result<Vec<u64>> {
        Ok(self.context()?.get_slots_with_token().map_err(map)?.iter().map(|s| s.id()).collect())
    }

    fn slot_name(&mut self, slot: u64) -> Result<String> {
        let info = self.context()?.get_slot_info(Self::slot(slot)?).map_err(map)?;
        // AKİS adı NUL ile dolduruyor; sayfada görünmesin.
        let name = info.slot_description().trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
        #[cfg(target_os = "linux")]
        let name = short_name(&name);
        Ok(name)
    }

    // cryptoki'nin get_token_info'su AKİS'in saat alanını çözemiyor; yalnızca seri no doğrudan okunur.
    fn token_serial(&mut self, slot: u64) -> Result<String> {
        self.context()?;
        type GetTokenInfo = unsafe extern "C" fn(std::ffi::c_ulong, *mut cryptoki_sys::CK_TOKEN_INFO) -> std::ffi::c_ulong;
        #[allow(clippy::useless_conversion)] // c_ulong Windows'ta 32, diğerlerinde 64 bittir
        let slot = slot.try_into().map_err(|_| Error::Lost)?;
        // SAFETY: imza ve yapı PKCS#11 v2.40 C_GetTokenInfo tanımıdır; yapı sıfırlanmış olarak verilir.
        let (rv, info) = unsafe {
            let library = libloading::Library::new(&self.path).map_err(|e| Error::Other(e.to_string()))?;
            let get = library.get::<GetTokenInfo>(b"C_GetTokenInfo\0").map_err(|e| Error::Other(e.to_string()))?;
            let mut info: cryptoki_sys::CK_TOKEN_INFO = std::mem::zeroed();
            (get(slot, &mut info), info)
        };
        if rv != 0 {
            // Kart yok / okuyucu gitti / geçersiz slot.
            return Err(match rv {
                0x03 | 0x05 | 0x06 | 0x30 | 0x32 | 0xE0 | 0xE1 | 0x190 => Error::Lost,
                other => Error::Other(format!("C_GetTokenInfo başarısız: 0x{other:X}")),
            });
        }
        #[allow(clippy::unnecessary_cast)] // c_ulong Windows'ta 32, diğerlerinde 64 bittir
        let length = (info.ulMinPinLen as usize, info.ulMaxPinLen as usize);
        self.pin_length = length;
        let serial = info.serialNumber;
        Ok(String::from_utf8_lossy(&serial).trim_end().to_string())
    }

    fn pin_length(&self) -> (usize, usize) {
        self.pin_length
    }

    fn certificates(&mut self, slot: u64) -> Result<Vec<RawCertificate>> {
        let guard = self.session(slot)?;
        let session = guard.session()?;
        let mut out = Vec::new();
        for h in session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).map_err(map)? {
            let der = attribute(session, h, AttributeType::Value)?;
            if !der.is_empty() {
                out.push(RawCertificate { der, id: attribute(session, h, AttributeType::Id)? });
            }
        }
        Ok(out)
    }

    fn open(&mut self, slot: u64) -> Result<Box<dyn CardSession>> {
        Ok(Box::new(self.session(slot)?))
    }

    fn release(&mut self) {
        drop(self.take_idle());
    }
}

struct Pkcs11Session {
    session: Option<Session>,
    slot: u64,
    idle: Idle,
    login_tried: bool,
}

impl Pkcs11Session {
    fn session(&self) -> Result<&Session> {
        self.session.as_ref().ok_or(Error::Lost)
    }
}

impl CardSession for Pkcs11Session {
    fn login(&mut self, pin: &str) -> Result<()> {
        let pin = AuthPin::from(pin.to_string()); // bırakılınca sıfırlanır
        self.login_tried = true;
        self.session()?.login(UserType::User, Some(&pin)).map_err(map)
    }

    fn sign(&mut self, key_id: &[u8], data: &[u8], ec: bool) -> Result<Vec<u8>> {
        let session = self.session()?;
        let keys =
            session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Id(key_id.to_vec())]).map_err(map)?;
        let key = *keys.first().ok_or_else(|| Error::Other("Sertifikaya ait özel anahtar yok.".into()))?;
        let mechanism = if ec { Mechanism::Ecdsa } else { Mechanism::RsaPkcs };
        session.sign(&mechanism, key, data).map_err(map)
    }
}

impl Drop for Pkcs11Session {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else { return };
        let logged_out = !self.login_tried
            || match session.logout() {
                Ok(()) => true,
                Err(CkError::Pkcs11(rv, _)) => matches!(rv, RvError::UserNotLoggedIn),
                Err(_) => false,
            };
        // PIN yetkisinin bittiği doğrulanamazsa oturum saklanmaz: bırakılınca kapanır.
        if logged_out && is_public(&session) {
            let old = crate::locked(&self.idle).replace((self.slot, session));
            drop(old);
        }
    }
}
