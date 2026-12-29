// SPDX-License-Identifier: GPL-3.0-or-later
//! Kart mantığı. Okumalar cihaz koparsa bir kez yinelenir; login ve sign ASLA yinelenmez.
use crate::cms::{self, CertInfo, Format, Profile};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Üçüncü yanlış deneme kartı kilitleyebilir.
const MAX_PIN_FAILURES: u32 = 2;

/// Sürücü makul bir üst sınır bildirmezse: daha uzun metin PIN sayılmaz.
const MAX_PIN_LENGTH: usize = 64;

/// Seri no karttan ~50 ms'de okunur; sayfanın art arda istekleri bu süre içinde yeniden okutmaz.
/// İmzadan hemen önce seri no her zaman karttan yeniden okunur.
const FRESH: Duration = Duration::from_secs(2);
/// Kart takılı değilken sürücü bu süre dolmadan yeniden başlatılmaz.
const RESTART: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum Error {
    /// Kart/okuyucu koptu veya sürücü durumu bozuldu.
    Lost,
    PinIncorrect,
    PinLocked,
    /// Art arda yanlış PIN: kart çıkarılıp takılana kadar karta PIN gönderilmez.
    Blocked,
    /// Kartın kabul ettiği uzunlukta değil; karta gönderilmedi.
    PinLength,
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Lost => f.write_str("Kart bağlantısı koptu."),
            Error::PinIncorrect => f.write_str("PIN yanlış."),
            Error::PinLocked => f.write_str("PIN kilitli."),
            Error::Blocked => f.write_str("Art arda yanlış PIN: kart kilitlenmesin diye durduruldu. Kartı çıkarıp takın."),
            Error::PinLength => f.write_str("PIN uzunluğu geçersiz; karta gönderilmedi."),
            Error::Other(m) => f.write_str(m),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn other<T>(m: &str) -> Result<T> {
    Err(Error::Other(m.to_string()))
}

pub struct RawCertificate {
    pub der: Vec<u8>,
    pub id: Vec<u8>,
}

/// Sürücü soyutlaması: gerçek PKCS#11 veya testteki sahte kart.
pub trait Card: Send {
    fn reinitialize(&mut self) -> Result<()>;
    fn slots(&mut self) -> Result<Vec<u64>>;
    fn slot_name(&mut self, slot: u64) -> Result<String>;
    fn token_serial(&mut self, slot: u64) -> Result<String>;
    /// Seri numarası son okunan kartın bildirdiği en kısa ve en uzun PIN.
    fn pin_length(&self) -> (usize, usize) {
        (4, 16)
    }
    fn certificates(&mut self, slot: u64) -> Result<Vec<RawCertificate>>;
    fn open(&mut self, slot: u64) -> Result<Box<dyn CardSession>>;
    /// Kart değişti: saklı oturum varsa kapatılır.
    fn release(&mut self) {}
}

/// Bırakıldığında (drop) karttan çıkış yapar.
pub trait CardSession {
    fn login(&mut self, pin: &str) -> Result<()>;
    fn sign(&mut self, key_id: &[u8], data: &[u8], ec: bool) -> Result<Vec<u8>>;
}

pub struct Entry {
    pub info: CertInfo,
    pub id: Vec<u8>,
}

pub struct Terminal {
    pub slot: u64,
    pub name: String,
}

struct SlotCache {
    serial: String,
    entries: Vec<Arc<Entry>>,
    checked: Option<Instant>,
}

/// Bir kartın başarısız PIN denemeleri.
#[derive(Default)]
struct Attempts {
    failed: u32,
    /// Son denemeden sonra kart çıkarıldı: sınır aşılmışsa tek bir deneme daha yapılabilir.
    removed: bool,
}

/// Kart seri numarasına göre PIN denemeleri. Sayaç yalnızca doğru PIN ile silinir.
#[derive(Default)]
struct PinGuard(HashMap<String, Attempts>);

impl PinGuard {
    fn is_blocked(&self, serial: &str) -> bool {
        self.0.get(serial).is_some_and(|a| a.failed >= MAX_PIN_FAILURES && !a.removed)
    }

    /// Karta gönderilmeden önce sayılır: sürücü yanlış PIN için başka bir hata da verebilir.
    fn count(&mut self, serial: &str) {
        let attempts = self.0.entry(serial.to_string()).or_default();
        *attempts = Attempts { failed: attempts.failed + 1, removed: false };
    }

    fn accepted(&mut self, serial: &str) {
        self.0.remove(serial);
    }

    /// Okuyucudan çıkarıldığı kesin olan kartlar: `present` dışındaki bütün seri numaraları.
    fn removed(&mut self, present: &[String]) {
        for (_, attempts) in self.0.iter_mut().filter(|(serial, _)| !present.contains(serial)) {
            attempts.removed = true;
        }
    }
}

type Factory = Box<dyn Fn() -> Result<Box<dyn Card>> + Send>;

/// Sürücünün çalışıp çalışmadığı bildirilir.
type Status = Box<dyn Fn(bool) + Send + Sync>;

/// Kullanıcının bilmesi gereken hata.
type Warn = Box<dyn Fn(&Error) + Send + Sync>;

struct State {
    factory: Factory,
    card: Option<Box<dyn Card>>,
    cache: HashMap<u64, SlotCache>,
    pins: PinGuard,
    /// Okuyucular son olayda hiç kart bildirmedi.
    empty: bool,
    restarted: Option<Instant>,
}

pub struct TokenService {
    state: Mutex<State>,
    status: Option<Status>,
    warn: Option<Warn>,
}

impl State {
    fn card(&mut self) -> Result<&mut Box<dyn Card>> {
        if self.card.is_none() {
            self.card = Some((self.factory)()?);
        }
        Ok(self.card.as_mut().unwrap())
    }

    fn reset(&mut self) {
        if let Some(Err(e)) = self.card.as_mut().map(|c| c.reinitialize()) {
            println!("Sürücü yeniden başlatılamadı: {e}");
            self.card = None;
        }
    }

    /// Yan etkisiz okumalar için tek tekrar.
    fn read<T>(&mut self, work: impl Fn(&mut dyn Card) -> Result<T>) -> Result<T> {
        match work(self.card()?.as_mut()) {
            Err(Error::Lost) => {
                self.reset();
                work(self.card()?.as_mut())
            }
            other => other,
        }
    }

    /// Kart artık listede yok: önbellek düşürülür. PIN sayacı kalır; sürücü takılı kartı da bir an görmeyebilir.
    fn forget(&mut self, slot: u64) {
        if self.cache.remove(&slot).is_some()
            && let Some(card) = self.card.as_mut()
        {
            card.release();
        }
    }

    /// Takılı kartların yuvaları. Bazı sürücüler sonradan takılan kartı yeniden başlatılmadan görmez.
    fn slots(&mut self) -> Result<Vec<u64>> {
        let slots = self.read(|c| c.slots())?;
        // Kart takılı değilken yineleyen sayfalar sürücüyü her istekte yeniden başlatmasın.
        let idle = self.empty && self.restarted.is_some_and(|t| t.elapsed() < RESTART);
        if !slots.is_empty() || idle {
            return Ok(slots);
        }
        self.restart();
        self.read(|c| c.slots())
    }

    /// Sürücüyü yeniden başlatır; önbellekteki kartların seri numarası bir sonraki istekte yeniden okunur.
    fn restart(&mut self) {
        self.restarted = Some(Instant::now());
        for c in self.cache.values_mut() {
            c.checked = None;
        }
        self.reset();
    }

    fn load(&mut self, slot: u64) -> Result<(String, Vec<Arc<Entry>>)> {
        // Olmayan bir yuva numarası sürücüye ulaşmaz (aksi halde sayfa sürücüyü yeniden başlattırabilirdi).
        if !self.slots()?.contains(&slot) {
            return Err(Error::Lost);
        }
        if let Some(c) = self.cache.get(&slot).filter(|c| c.checked.is_some_and(|t| t.elapsed() < FRESH)) {
            return Ok((c.serial.clone(), c.entries.clone()));
        }
        let serial = self.read(|c| c.token_serial(slot))?;
        if let Some(c) = self.cache.get_mut(&slot) {
            if c.serial == serial {
                c.checked = Some(Instant::now());
                return Ok((serial, c.entries.clone()));
            }
            self.forget(slot);
        }
        let entries: Vec<Arc<Entry>> = self
            .read(|c| c.certificates(slot))?
            .into_iter()
            .filter_map(|raw| {
                let info = CertInfo::parse(raw.der)?;
                info.can_sign.then(|| Arc::new(Entry { info, id: raw.id }))
            })
            .collect();
        self.cache.insert(slot, SlotCache { serial: serial.clone(), entries: entries.clone(), checked: Some(Instant::now()) });
        Ok((serial, entries))
    }

    /// Kartın seri numarası ve istenen sertifika. Önbellek yeter: aynı kart olduğu, PIN'den hemen önce karttan okunur.
    fn find(&mut self, slot: u64, serial: &str) -> Result<(String, Arc<Entry>)> {
        let wanted = |entries: &[Arc<Entry>]| entries.iter().find(|e| e.info.serial_decimal == serial).cloned();
        let cached = self.cache.get(&slot).and_then(|c| Some((c.serial.clone(), wanted(&c.entries)?)));
        if let Some(known) = cached
            && self.slots()?.contains(&slot)
        {
            return Ok(known);
        }
        let (token, entries) = self.load(slot)?;
        match wanted(&entries) {
            Some(entry) => Ok((token, entry)),
            None => other("Sertifika kartta bulunamadı."),
        }
    }

    /// PIN yalnızca seri numarası `token` olan karta verilir; loglanmaz, saklanmaz, yeniden denenmez.
    fn login(&mut self, slot: u64, token: &str, pin: &str) -> Result<Box<dyn CardSession>> {
        let mut session = self.read(|c| c.open(slot))?;
        if self.card()?.token_serial(slot)? != token {
            drop(session);
            self.cache.remove(&slot);
            self.card()?.release();
            return other("Kart değişti.");
        }
        let (min, max) = self.card()?.pin_length();
        let max = if max == 0 { MAX_PIN_LENGTH } else { max.min(MAX_PIN_LENGTH) };
        if !(min.max(1)..=max).contains(&pin.len()) {
            return Err(Error::PinLength);
        }
        self.pins.count(token);
        session.login(pin)?;
        self.pins.accepted(token);
        Ok(session)
    }
}

/// PIN'i girilmiş kart. Bırakılınca karttan çıkılır.
struct Signer<'a> {
    entry: &'a Entry,
    session: Box<dyn CardSession>,
}

impl Signer<'_> {
    /// Çıplak özeti imzalar. RSA'da özet, türünü belirten DigestInfo içine konur.
    fn sign_hash(&mut self, hash: &[u8]) -> Result<Vec<u8>> {
        if self.entry.info.ec {
            return self.sign_raw(hash);
        }
        match digest_info(hash) {
            Some(data) => self.sign_raw(&data),
            None => other("Özet uzunluğu tanınmadı."),
        }
    }

    fn sign_raw(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.session.sign(&self.entry.id, data, self.entry.info.ec)
    }
}

impl TokenService {
    pub fn new(factory: impl Fn() -> Result<Box<dyn Card>> + Send + 'static) -> Self {
        TokenService {
            state: Mutex::new(State {
                factory: Box::new(factory),
                card: None,
                cache: HashMap::new(),
                pins: PinGuard::default(),
                empty: false,
                restarted: None,
            }),
            status: None,
            warn: None,
        }
    }

    /// `status`: sürücü son isteğe yanıt verdi mi; her listelemede çağrılır.
    pub fn with_status(mut self, status: impl Fn(bool) + Send + Sync + 'static) -> Self {
        self.status = Some(Box::new(status));
        self
    }

    /// `warn`: koruma devreye girince, koruma sürerken yapılan her denemede, kartın PIN'i kilitliyse ve `announce` ile çağrılır.
    pub fn with_warning(mut self, warn: impl Fn(&Error) + Send + Sync + 'static) -> Self {
        self.warn = Some(Box::new(warn));
        self
    }

    /// Sayfanın göstermediği hatayı kullanıcıya bildirir.
    pub fn announce(&self, error: &Error) {
        if let Some(warn) = &self.warn {
            warn(error);
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        crate::locked(&self.state)
    }

    pub fn list_terminals(&self) -> Vec<Terminal> {
        let mut s = self.lock();
        let listed = (|| -> Result<Vec<Terminal>> {
            let slots = s.slots()?;
            let gone: Vec<u64> = s.cache.keys().filter(|k| !slots.contains(k)).copied().collect();
            for slot in gone {
                s.forget(slot);
            }
            Ok(slots
                .into_iter()
                .map(|slot| {
                    // Adı okunamayan okuyucu ötekileri gizlemez.
                    let name = s.read(|c| c.slot_name(slot)).unwrap_or_else(|e| {
                        println!("Okuyucunun adı okunamadı: {e}");
                        format!("Okuyucu {slot}")
                    });
                    Terminal { slot, name }
                })
                .collect())
        })();
        drop(s);
        if let Some(status) = &self.status {
            status(listed.is_ok());
        }
        listed.unwrap_or_else(|e| {
            println!("Terminal listelenemedi: {e}");
            Vec::new()
        })
    }

    /// Tak-çıkar olayından sonra listeler. Sürücü, takılı karttan azını görüyorsa bir kez yeniden başlatılır.
    pub fn refresh(&self, present: usize) -> Vec<Terminal> {
        {
            let mut s = self.lock();
            s.empty = present == 0;
            if s.empty {
                s.pins.removed(&[]);
            }
        }
        let mut seen = self.list_terminals();
        if seen.len() < present {
            self.lock().restart();
            seen = self.list_terminals();
        }
        if seen.len() == present {
            let serials: Option<Vec<String>> = seen.iter().map(|t| self.serial(t.slot)).collect();
            if let Some(serials) = serials {
                self.lock().pins.removed(&serials);
            }
        }
        seen
    }

    /// Kartın seri numarası; kart yoksa None.
    pub fn serial(&self, slot: u64) -> Option<String> {
        self.lock().load(slot).ok().map(|(serial, _)| serial)
    }

    pub fn list_certificates(&self, slot: u64) -> Result<Vec<Arc<Entry>>> {
        let mut s = self.lock();
        match s.load(slot) {
            Ok((_, entries)) => Ok(entries),
            Err(Error::Lost) => {
                s.forget(slot);
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }

    /// Takılı kartlar ve sertifikaları. Okunamayan kart ötekileri gizlemez; hiçbiri okunamazsa hata döner.
    pub fn cards(&self) -> Result<Vec<(Terminal, Vec<Arc<Entry>>)>> {
        let (mut cards, mut failure) = (Vec::new(), None);
        for terminal in self.list_terminals() {
            match self.list_certificates(terminal.slot) {
                Ok(entries) => cards.push((terminal, entries)),
                Err(e) => {
                    println!("Karttaki sertifikalar okunamadı: {e}");
                    failure = Some(e);
                }
            }
        }
        match failure {
            Some(e) if cards.is_empty() => Err(e),
            _ => Ok(cards),
        }
    }

    pub fn sign_cades(
        &self,
        slot: u64,
        serial: &str,
        pin: &str,
        content: &[u8],
        attached: bool,
        signing_time: bool,
    ) -> Result<Vec<u8>> {
        self.sign_cms(slot, serial, pin, content, Format { attached, signing_time, profile: Profile::Standard })
    }

    /// GİB e-Belge isteğindeki imza biçimi.
    pub fn sign_gib(&self, slot: u64, serial: &str, pin: &str, content: &[u8]) -> Result<Vec<u8>> {
        self.sign_cms(slot, serial, pin, content, Format { attached: true, signing_time: true, profile: Profile::Gib })
    }

    /// Türksat girişindeki imza biçimi (politikalı, içerik ekli).
    pub fn sign_policy(&self, slot: u64, serial: &str, pin: &str, content: &[u8]) -> Result<Vec<u8>> {
        self.sign_cms(slot, serial, pin, content, Format { attached: true, signing_time: true, profile: Profile::Policy })
    }

    fn sign_cms(&self, slot: u64, serial: &str, pin: &str, content: &[u8], format: Format) -> Result<Vec<u8>> {
        self.with_key(slot, serial, pin, |signer| {
            let info = &signer.entry.info;
            cms::build(info, content, format, &mut |hash| signer.sign_hash(hash))
        })
    }

    /// İmza atmadan PIN doğrular (aynı yanlış PIN korumasıyla).
    pub fn verify_pin(&self, slot: u64, serial: &str, pin: &str) -> Result<()> {
        self.with_key(slot, serial, pin, |_| Ok(()))
    }

    /// Sayfanın hazırladığı özeti imzalar; özet olmayan veri karta gitmez.
    /// EC sonucu DER SEQUENCE{r,s}: SGK ve Reçetem sunucuları bunu bekler.
    pub fn sign_digest(&self, slot: u64, serial: &str, pin: &str, input: &[u8]) -> Result<Vec<u8>> {
        let Some(digest) = digest(input) else {
            println!("Özet olmayan veri reddedildi: {} bayt", input.len());
            return other("İmzalanacak değer bir özet değil.");
        };
        self.with_key(slot, serial, pin, |signer| match signer.entry.info.ec {
            true => Ok(cms::ecdsa_der(&signer.sign_raw(digest)?)),
            // Sayfanın DigestInfo'su olduğu gibi imzalanır.
            false if input.len() > digest.len() => signer.sign_raw(input),
            false => signer.sign_hash(digest),
        })
    }

    /// Kart bağlantısı işlem sırasında koparsa bir sonraki istek için sürücü yeniden başlatılır; işlem yinelenmez.
    fn with_key<T>(&self, slot: u64, serial: &str, pin: &str, work: impl FnOnce(&mut Signer) -> Result<T>) -> Result<T> {
        if pin.is_empty() {
            return other("PIN boş.");
        }
        let mut s = self.lock();
        let (token, entry) = s.find(slot, serial)?;
        let result = if s.pins.is_blocked(&token) {
            Err(Error::Blocked)
        } else {
            s.login(slot, &token, pin).and_then(|session| work(&mut Signer { entry: &entry, session }))
        };
        if matches!(result, Err(Error::Lost)) {
            s.cache.remove(&slot);
            s.reset();
        }
        let blocked = s.pins.is_blocked(&token);
        drop(s);
        match &result {
            Err(Error::PinLocked) => self.announce(&Error::PinLocked),
            _ if blocked => self.announce(&Error::Blocked),
            _ => {}
        }
        result
    }
}

/// RFC 8017 DigestInfo: SHA-1, SHA-256, SHA-384 veya SHA-512 özeti (uzunluğundan anlaşılır).
fn digest_info(hash: &[u8]) -> Option<Vec<u8>> {
    let sha2 = |kind: u8| vec![0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, kind, 0x05, 0x00];
    let algorithm = match hash.len() {
        20 => vec![0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00],
        32 => sha2(1),
        48 => sha2(2),
        64 => sha2(3),
        _ => return None,
    };
    let length = algorithm.len() + 2 + hash.len();
    Some([&[0x30, length as u8], &algorithm[..], &[0x04, hash.len() as u8], hash].concat())
}

/// Çıplak özet ya da DigestInfo (RFC 8017) içindeki özet; başka veri için None.
fn digest(input: &[u8]) -> Option<&[u8]> {
    let size = match input.len() {
        20 | 32 | 48 | 64 => return Some(input),
        35 => 20,
        51 => 32,
        67 => 48,
        83 => 64,
        _ => return None,
    };
    let (prefix, digest) = input.split_at(input.len() - size);
    (prefix[0] == 0x30 && prefix.ends_with(&[0x04, size as u8])).then_some(digest)
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(data).to_vec()
}

pub fn sha384(data: &[u8]) -> Vec<u8> {
    sha2::Sha384::digest(data).to_vec()
}
