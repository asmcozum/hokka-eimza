// SPDX-License-Identifier: GPL-3.0-or-later
//! AKİS sürücüsü kurulu değilse TÜBİTAK'ın resmî paketinden alınır. Yönetici izni gerekmez, paketteki kurucu
//! çalıştırılmaz. Güven, dosyanın yerine değil içeriğine dayanır: paket ve kitaplık aşağıdaki SHA-256 özetleriyle birebir
//! aynı olmalıdır. Kitaplık her yüklemede yeniden doğrulanır; Windows ve Linux'ta doğrulanan içerik kullanılırken
//! değiştirilemez.
use crate::tepsi::notify;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
mod platform;
mod zip;

pub const VERSION: &str = "6.8.13";
const HOST: &str = "akiskart.bilgem.tubitak.gov.tr";
const LIBRARY_LIMIT: u64 = 32 * 1024 * 1024;

/// Paketten çıkarılanlar.
struct Contents {
    library: Vec<u8>,
    /// Sürücünün ayar dosyası; pakette yoksa boş.
    #[cfg(not(target_os = "linux"))]
    settings: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Idle,
    Working,
    Failed,
    /// Bu işlemci için sürücü yok; yeniden denemek işe yaramaz.
    Unsupported,
}

/// Windows ve Linux paketleri yalnızca x86-64 içindir.
const SUPPORTED: bool = cfg!(any(target_arch = "x86_64", target_os = "macos"));

static STATE: Mutex<State> = Mutex::new(State::Idle);
static DONE: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

pub fn state() -> State {
    *crate::locked(&STATE)
}

/// `done`: sürücü kurulunca veya kurulamayınca çağrılır.
pub fn on_done(done: impl Fn() + Send + Sync + 'static) {
    let _ = DONE.set(Box::new(done));
}

/// İndirmeyi başlatır. Başarısız olduysa yalnızca kullanıcı isteyince (`again`) yeniden denenir.
pub fn start(again: bool) {
    let mut state = crate::locked(&STATE);
    if !SUPPORTED {
        *state = State::Unsupported;
        return crate::uyari::unsupported_processor();
    }
    if *state == State::Working || (*state == State::Failed && !again) {
        return;
    }
    *state = State::Working;
    drop(state);
    notify(&format!(
        "Kart takılı, ama AKİS sürücüsü yok. TÜBİTAK'ın sitesinden indiriliyor ({} MB).",
        platform::SIZE / 1_000_000
    ));
    println!("AKİS sürücüsü indiriliyor: https://{HOST}{}", platform::PATH);
    std::thread::spawn(|| {
        let result = install();
        *crate::locked(&STATE) = if result.is_ok() { State::Idle } else { State::Failed };
        match result {
            Ok(()) => {
                println!("AKİS sürücüsü {VERSION} kuruldu.");
                notify(&format!("AKİS sürücüsü {VERSION} kuruldu. E-imzanız kullanıma hazırlanıyor."));
            }
            Err(e) => {
                println!("AKİS sürücüsü kurulamadı: {e}");
                notify("AKİS sürücüsü kurulamadı. Hokka menüsünden yeniden deneyebilirsiniz; ayrıntı Kayıtlar'da.");
            }
        }
        if let Some(done) = DONE.get() {
            done();
        }
    });
}

fn verified(data: Vec<u8>, expected: &str, what: &str) -> Result<Vec<u8>, String> {
    if crate::hex(&Sha256::digest(&data)) == expected {
        Ok(data)
    } else {
        Err(format!("{what} beklenen dosya değil; kullanılmadı."))
    }
}

fn path() -> Option<PathBuf> {
    let (start, end) = platform::FILE;
    Some(crate::ayar::driver_dir()?.join(format!("{start}-{VERSION}{end}")))
}

/// Paketi indirir, doğrular ve sürücüyü Hokka'nın klasörüne koyar.
pub fn install() -> Result<(), String> {
    if !SUPPORTED {
        return Err("TÜBİTAK bu işlemci için sürücü yayımlamıyor.".into());
    }
    let archive = crate::https::get("TÜBİTAK", HOST, platform::PATH, platform::SIZE + 64 * 1024)?;
    let archive = verified(archive, platform::HASH, "İndirilen paket")?;
    let contents = platform::extract(&archive).ok_or("Paketin içinde sürücü bulunamadı.")?;
    let library = verified(contents.library, platform::LIBRARY_HASH, "Paketteki sürücü")?;
    let path = path().ok_or("Kullanıcı klasörü bulunamadı.")?;
    crate::ayar::write_file(&path, &library).map_err(|e| format!("Sürücü yazılamadı: {}", e.kind()))?;
    #[cfg(not(target_os = "linux"))]
    if let Err(e) = prepare_folder(&contents.settings) {
        println!("Sürücünün ayar klasörü hazırlanamadı: {}", e.kind());
    }
    Ok(())
}

/// Sürücü, ayar ve kayıt klasörünü kullanıcı klasörüne açar; yeri değiştirilemediği için gizlenir. Paketteki ayar dosyası
/// resmî kurulumda olduğu gibi içine konur. Klasör zaten varsa başka bir kurulumundur, dokunulmaz.
#[cfg(not(target_os = "linux"))]
fn prepare_folder(settings: &[u8]) -> std::io::Result<()> {
    let folder = crate::ayar::home().ok_or(std::io::ErrorKind::NotFound)?.join("Akisp11");
    if folder.exists() {
        return Ok(());
    }
    std::fs::create_dir(&folder)?;
    if !settings.is_empty() {
        std::fs::write(folder.join("akisp11.conf"), settings)?;
    }
    platform::hide(&folder)
}

/// Açık dosyanın içeriği, beklenen sürücüyse.
fn read_verified(file: &mut File) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    file.take(LIBRARY_LIMIT).read_to_end(&mut data).map_err(|e| e.to_string())?;
    verified(data, platform::LIBRARY_HASH, "İndirilmiş AKİS sürücüsü")
}

/// İndirilmiş sürücü; her açılışta yeniden doğrulanır. Dönen dosya, sürücü kullanıldığı sürece açık tutulur.
pub fn open_downloaded() -> Option<(PathBuf, File)> {
    let path = path().filter(|p| p.exists())?;
    platform::open(&path).map_err(|e| println!("{e}")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_is_taken_from_package() {
        let package = platform::sample(b"kitaplik");
        let extract = |data: &[u8]| platform::extract(data).map(|c| c.library);
        assert_eq!(extract(&package).unwrap(), b"kitaplik");
        // Kesilmiş ya da bozulmuş paket çökmeye yol açmaz.
        for end in 0..package.len() {
            assert!(extract(&package[..end]).is_none_or(|l| l == b"kitaplik"));
        }
        for i in 0..package.len() {
            let mut bad = package.clone();
            bad[i] ^= 0xFF;
            let _ = extract(&bad);
        }
    }

    #[test]
    fn only_the_known_library_is_accepted() {
        assert!(verified(b"sahte".to_vec(), platform::LIBRARY_HASH, "x").is_err());
        assert!(verified(b"abc".to_vec(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "x").is_ok());
    }
}
