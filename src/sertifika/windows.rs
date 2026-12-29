// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows sertifika deposu (yalnızca geçerli kullanıcı). Anahtar dışa aktarılamaz biçimde Windows'ta üretilir.
//! Güvenilenlere ekleme ve silmede Windows kendi onay penceresini gösterir; düğmeye her zaman kullanıcı basar.
use super::{Current, DAY, LABEL, NAMES, SUBJECT, VALID_DAYS, now};
use crate::tls::Identity;
use crate::wide;
use schannel::RawPointer;
use schannel::cert_context::CertContext;
use schannel::cert_store::{CertAdd, CertStore};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::{FILETIME, HWND, LPARAM, RECT, SYSTEMTIME};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::System::Time::FileTimeToSystemTime;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{BOOL, PWSTR};
use x509_parser::prelude::{FromDer, X509Certificate};

fn open(store: &str) -> Result<CertStore, String> {
    CertStore::open_current_user(store).map_err(|e| e.to_string())
}

fn end(cert: &CertContext) -> Option<i64> {
    Some(X509Certificate::from_der(cert.to_der()).ok()?.1.validity().not_after.timestamp())
}

fn ours(cert: &CertContext) -> bool {
    X509Certificate::from_der(cert.to_der()).is_ok_and(|(_, c)| c.subject().to_string() == format!("CN={SUBJECT}"))
}

fn find() -> Result<(CertContext, i64), String> {
    open("My")?
        .certs()
        .filter(|c| c.friendly_name().is_ok_and(|n| n == LABEL))
        .filter_map(|c| end(&c).map(|e| (c, e)))
        .max_by_key(|(_, end)| *end)
        .ok_or_else(|| "Yerel TLS sertifikası bulunamadı.".into())
}

pub fn newest() -> Result<(Vec<u8>, i64), String> {
    find().map(|(c, end)| (c.to_der().to_vec(), end))
}

/// Güvenilenlerden silinmiş mi. Okunamayan depo silinmiş sayılmaz.
pub fn is_distrusted(der: &[u8]) -> bool {
    open("Root").is_ok_and(|store| !store.certs().any(|c| c.to_der() == der))
}

pub fn load() -> Result<Current, String> {
    let (cert, _) = find()?;
    let der = cert.to_der().to_vec();
    Ok(Current { identity: Identity::new(cert)?, der })
}

fn system_time(unix: i64) -> SYSTEMTIME {
    let ticks = ((unix + 11_644_473_600) * 10_000_000) as u64;
    let file = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: iki yapı da geçerli ve çağrı boyunca yaşar.
    unsafe {
        let mut out: SYSTEMTIME = std::mem::zeroed();
        FileTimeToSystemTime(&file, &mut out);
        out
    }
}

fn names_extension() -> Vec<u8> {
    let list: Vec<u8> = NAMES.iter().flat_map(|n| [&[0x82, n.len() as u8], n.as_bytes()].concat()).collect();
    [&[0x30, list.len() as u8], &list[..]].concat() // toplam 128 bayttan kısa
}

/// Kullanıcının kişisel deposunda anahtarıyla birlikte oluşturur; henüz güvenilenlere eklenmez.
fn create(label: &str) -> Result<CertContext, String> {
    let failed = |step: &str| format!("Sertifika oluşturulamadı ({step}): {}", std::io::Error::last_os_error());
    let container =
        wide(format!("Hokka-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())));
    let subject = wide(format!("CN={SUBJECT}"));
    let (from, to) = (system_time(now() - 600), system_time(now() + VALID_DAYS * DAY));
    let mut values = [
        (szOID_SUBJECT_ALT_NAME2, false, names_extension()),
        (szOID_ENHANCED_KEY_USAGE, false, vec![0x30, 0x0A, 6, 8, 0x2B, 6, 1, 5, 5, 7, 3, 1]),
        (szOID_KEY_USAGE, true, vec![3, 2, 5, 0xA0]),
        (szOID_BASIC_CONSTRAINTS2, true, vec![0x30, 0]),
    ];
    let mut extensions = values.each_mut().map(|(oid, critical, der)| CERT_EXTENSION {
        pszObjId: *oid as *mut u8,
        fCritical: *critical as BOOL,
        Value: CRYPT_INTEGER_BLOB { cbData: der.len() as u32, pbData: der.as_mut_ptr() },
    });
    let list = CERT_EXTENSIONS { cExtension: extensions.len() as u32, rgExtension: extensions.as_mut_ptr() };

    // SAFETY: bütün işaretçiler yukarıdaki yerel değişkenleri gösterir ve çağrılar boyunca geçerlidir; tutamaçlar bırakılır.
    let cert = unsafe {
        let (mut provider, mut key) = (0, 0);
        if NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0) != 0 {
            return Err(failed("saglayici"));
        }
        let length = 2048u32;
        // Dışa aktarma izni verilmez: varsayılan ilke anahtarın çıkarılmasına izin vermez.
        let made = NCryptCreatePersistedKey(provider, &mut key, BCRYPT_RSA_ALGORITHM, container.as_ptr(), 0, 0) == 0
            && NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (&raw const length).cast(), 4, 0) == 0
            && NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) == 0;
        NCryptFreeObject(provider);
        if !made {
            if key != 0 {
                NCryptFreeObject(key);
            }
            return Err(failed("anahtar"));
        }
        let mut name = [0u8; 256];
        let mut size = name.len() as u32;
        let encoded = CertStrToNameW(
            X509_ASN_ENCODING,
            subject.as_ptr(),
            CERT_X500_NAME_STR,
            null(),
            name.as_mut_ptr(),
            &mut size,
            null_mut(),
        );
        let info = CRYPT_KEY_PROV_INFO {
            pwszContainerName: container.as_ptr() as PWSTR,
            pwszProvName: MS_KEY_STORAGE_PROVIDER as PWSTR,
            dwProvType: 0,
            dwFlags: 0,
            cProvParam: 0,
            rgProvParam: null_mut(),
            dwKeySpec: 0,
        };
        let mut algorithm: CRYPT_ALGORITHM_IDENTIFIER = std::mem::zeroed();
        algorithm.pszObjId = szOID_RSA_SHA256RSA as *mut u8;
        let blob = CRYPT_INTEGER_BLOB { cbData: size, pbData: name.as_mut_ptr() };
        let context = if encoded == 0 {
            null_mut()
        } else {
            CertCreateSelfSignCertificate(key, &blob, 0, &info, &algorithm, &from, &to, &list)
        };
        if context.is_null() {
            let error = failed("imza");
            NCryptDeleteKey(key, NCRYPT_SILENT_FLAG); // tutamacı da bırakır
            return Err(error);
        }
        NCryptFreeObject(key);
        CertContext::from_ptr(context.cast())
    };
    cert.set_friendly_name(label).map_err(|e| e.to_string())?;
    open("My")?.add_cert(&cert, CertAdd::ReplaceExisting).map_err(|e| e.to_string())
}

/// Depo, silme bitene kadar açık tutulur; sonuç depo yeniden açılarak doğrulanır (en çok 5 saniye).
fn erase(store: &str, der: &[u8]) -> Result<(), String> {
    let opened = open(store)?;
    if let Some(cert) = opened.certs().find(|c| c.to_der() == der) {
        cert.delete().map_err(|e| e.to_string())?;
    }
    drop(opened);
    for _ in 0..20 {
        if !open(store)?.certs().any(|c| c.to_der() == der) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("Sertifika depodan silinemedi.".into())
}

/// Kişisel depodaki kopyanın adını değiştirir. Eldeki tutamaç üzerinden yapılan değişiklik depoya yazılmayabildiği
/// için depo yeniden açılır ve sonuç okunarak doğrulanır (en çok 5 saniye).
fn rename(der: &[u8], label: &str) -> Result<(), String> {
    let stored = || open("My")?.certs().find(|c| c.to_der() == der).ok_or("Sertifika kişisel depoda bulunamadı.".to_string());
    for _ in 0..20 {
        stored()?.set_friendly_name(label).map_err(|e| e.to_string())?;
        if stored()?.friendly_name().is_ok_and(|n| n == label) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("Sertifikanın adı depoya yazılamadı.".into())
}

/// Kişisel depodaki kopyayı ve özel anahtarını siler.
fn delete(cert: CertContext) -> Result<(), String> {
    // SAFETY: sertifika bağlamı geçerlidir; başarılıysa anahtar NCryptDeleteKey tarafından bırakılır.
    unsafe {
        let (mut key, mut spec, mut free) = (0, 0, 0);
        let flags = CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG;
        if CryptAcquireCertificatePrivateKey(cert.as_ptr() as *const CERT_CONTEXT, flags, null(), &mut key, &mut spec, &mut free)
            != 0
            && NCryptDeleteKey(key, NCRYPT_SILENT_FLAG) != 0
            && free != 0
        {
            NCryptFreeObject(key);
        }
    }
    erase("My", cert.to_der())
}

/// `keep` dışındaki Hokka sertifikalarını güvenilenlerden ve kişisel depodan siler.
fn clean(keep: Option<&[u8]>) -> Result<(), String> {
    let mut result = Ok(());
    for store in ["Root", "My"] {
        for cert in open(store)?.certs().filter(|c| ours(c) && Some(c.to_der()) != keep).collect::<Vec<_>>() {
            // Güvenilenlerden silinemeyen sertifikanın anahtarı yine de silinir: artık kullanılamaz.
            let done = if store == "Root" { erase(store, cert.to_der()) } else { delete(cert) };
            result = result.and(done);
        }
    }
    result
}

/// Asıl ad, sertifika güvenilenlere eklendikten sonra verilir; yarım kalan yenileme kullanılmaz.
pub fn replace() -> Result<(), String> {
    let _front = Front::start();
    let cert = create("hokka-yerel-hazirlaniyor")?;
    let der = cert.to_der().to_vec();
    let trusted =
        CertContext::new(&der).and_then(|c| open("Root").map_err(std::io::Error::other)?.add_cert(&c, CertAdd::ReplaceExisting));
    if trusted.is_err() {
        let _ = delete(cert);
        return Err("Windows'un onay penceresinde \"Evet\" seçilmemiş olabilir.".into());
    }
    rename(&der, LABEL)?;
    if let Err(e) = clean(Some(&der)) {
        println!("Eski yerel sertifika silinemedi: {e}");
    }
    Ok(())
}

pub fn remove_all() -> Result<(), String> {
    let _front = Front::start();
    clean(None)
}

fn message(text: &str, flags: MESSAGEBOX_STYLE) -> i32 {
    let (text, title) = (wide(text), wide("Hokka e-İmza"));
    // SAFETY: iki metin de sıfırla biter ve çağrı boyunca yaşar.
    unsafe { MessageBoxW(null_mut(), text.as_ptr(), title.as_ptr(), flags | MB_SETFOREGROUND | MB_TOPMOST) }
}

pub fn ask(state: &str, question: &str, _yes: &str) -> bool {
    let text = format!(
        "{state}\n\n{question}\n\nYeni sertifika bu bilgisayarda üretilir, internete bağlanılmaz. \
        Ardından Windows, sertifikayı eklemek ve varsa eskisini silmek için onay ister; \"Evet\" seçin.\n\n\
        Kartınızdaki e-imza ve PIN bundan etkilenmez."
    );
    message(&text, MB_YESNO | MB_ICONWARNING) == IDYES
}

pub fn tell(text: &str, error: bool) {
    println!("{text}");
    message(text, MB_OK | if error { MB_ICONERROR } else { MB_ICONINFORMATION });
}

/// Yaşadığı sürece Windows'un onay penceresini one getirir (arkada kalmasın). Düğmeye basmaz.
struct Front(Arc<AtomicBool>);

impl Front {
    fn start() -> Self {
        let run = Arc::new(AtomicBool::new(true));
        let flag = run.clone();
        std::thread::spawn(move || {
            while flag.load(Ordering::SeqCst) {
                // SAFETY: geri çağırma yalnızca bu çağrı süresince kullanılır.
                unsafe { EnumWindows(Some(raise), GetCurrentProcessId() as LPARAM) };
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        Front(run)
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

unsafe extern "system" fn raise(window: HWND, process: LPARAM) -> BOOL {
    // SAFETY: Windows geçerli bir pencere tutamacı verir; tampon boyutu doğrudur.
    unsafe {
        let (mut owner, mut class) = (0u32, [0u16; 16]);
        GetWindowThreadProcessId(window, &mut owner);
        let length = GetClassNameW(window, class.as_mut_ptr(), class.len() as i32) as usize;
        let dialog = String::from_utf16_lossy(&class[..length]) == "#32770";
        let raised = GetWindowLongW(window, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST != 0;
        if owner == process as u32 && dialog && IsWindowVisible(window) != 0 && !raised {
            let mut r: RECT = std::mem::zeroed();
            GetWindowRect(window, &mut r);
            let x = (GetSystemMetrics(SM_CXSCREEN) - (r.right - r.left)) / 2;
            let y = (GetSystemMetrics(SM_CYSCREEN) - (r.bottom - r.top)) / 2;
            SetWindowPos(window, HWND_TOPMOST, x, y, 0, 0, SWP_NOSIZE | SWP_SHOWWINDOW);
            SetForegroundWindow(window);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_trust_is_noticed() {
        let known = open("Root").unwrap().certs().next().unwrap().to_der().to_vec();
        assert!(!is_distrusted(&known) && is_distrusted(b"baska"));
    }

    /// Kişisel depoda geçici sertifika oluşturur, doğrular, siler. Güvenilenlere dokunmaz.
    #[test]
    fn create_and_delete() {
        const TEST: &str = "hokka-deneme";
        let cert = create(TEST).unwrap();
        let der = cert.to_der().to_vec();
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        assert!(ours(&cert));
        assert!(!parsed.is_ca());
        let names = parsed.subject_alternative_name().unwrap().unwrap().value;
        assert_eq!(names.general_names.len(), NAMES.len());
        let days = super::super::days_left(end(&cert).unwrap(), now());
        assert!((VALID_DAYS - 1..=VALID_DAYS).contains(&days), "{days}");
        Identity::new(CertContext::new(&der).unwrap()).err(); // anahtarsız kopya: çökme olmamalı
        let stored = open("My").unwrap().certs().find(|c| c.to_der() == der).expect("depoda");
        assert_eq!(stored.friendly_name().unwrap(), TEST);
        assert!(stored.private_key().silent(true).acquire().is_ok(), "özel anahtar bağlı");
        Identity::new(stored.clone()).unwrap();
        drop(stored);
        rename(&der, "hokka-deneme-2").unwrap();
        assert!(open("My").unwrap().certs().any(|c| c.to_der() == der && c.friendly_name().is_ok_and(|n| n == "hokka-deneme-2")));
        delete(cert).unwrap();
        assert!(!open("My").unwrap().certs().any(|c| c.to_der() == der));
    }
}
