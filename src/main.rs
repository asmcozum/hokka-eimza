// SPDX-License-Identifier: GPL-3.0-or-later
//! Yerel servis. Seçenekler: --kur, --yenile, --kaldir (yerel sertifika), --surum.
#![cfg_attr(windows, windows_subsystem = "windows")]
use hokka::baglanti::{Services, services};
use hokka::erisim::Guarded;
use hokka::kartlar::Cards;
use hokka::pkcs11::Pkcs11Card;
use hokka::sertifika;
use hokka::servis::Service;
use hokka::token::{Card, TokenService};
use hokka::{driver, durum, okuyucu, onay, pwsigner, servis, surum, tepsi, uyari};
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

#[global_allocator]
static MEMORY: hokka::bellek::Wiping = hokka::bellek::Wiping;

macro_rules! println {
    ($($t:tt)*) => { hokka::gunluk::write(format_args!($($t)*)) };
}

#[cfg(windows)]
fn prepare() {
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
    // SAFETY: yalnızca bu sürecin ayarlarıdır.
    let console = unsafe {
        // Sürücü bağımlılıkları yalnızca System32'den yüklensin.
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        !GetStdHandle(STD_OUTPUT_HANDLE).is_null()
    };
    // Konsol penceresi yoktur: çıktı yönlendirilmediyse kayıt dosyasına yazılır.
    if let (false, Some(folder)) = (console, hokka::ayar::data_dir()) {
        let _ = hokka::ayar::create_private_dir(&folder);
        hokka::gunluk::open(folder.join("hokka.log"));
    }
}

/// Beklenmeyen hatanın ileti metni istek verisi içerebilir; yalnızca yeri yazılır.
fn log_panics() {
    std::panic::set_hook(Box::new(|p| {
        if let Some(l) = p.location() {
            println!("Beklenmeyen hata: {}:{}", l.file(), l.line());
        }
    }));
}

/// Terminalden açılmadıysa kayıtlar dosyaya yazılır: masaüstleri çıktıyı kendi dosyalarına yönlendirebilir.
#[cfg(unix)]
fn prepare() {
    use std::io::IsTerminal;
    use std::path::PathBuf;
    // AKİS sürücüsü ayar dosyasını çalışma klasöründe arar: başkasının yazabildiği bir klasör olmasın.
    let _ = std::env::set_current_dir("/");
    let home = |parts: &str| hokka::ayar::home().map(|h| h.join(parts));
    let folder = if cfg!(target_os = "macos") {
        home("Library/Logs")
    } else {
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).or_else(|| home(".local/state")).map(|s| s.join("hokka"))
    };
    if let (false, Some(folder)) = (std::io::stdout().is_terminal(), folder) {
        let _ = hokka::ayar::create_private_dir(&folder);
        hokka::gunluk::open(folder.join("hokka.log"));
    }
    #[cfg(target_os = "linux")]
    if let Some(folder) = hokka::ayar::driver_dir() {
        // SAFETY: programın başıdır, başka iş parçacığı yoktur.
        unsafe { hokka::ayar::keep_driver_files_in(&folder) };
    }
}

fn main() {
    hokka::bellek::harden();
    log_panics();
    let option = std::env::args().nth(1);
    // Çalışan servisin günlüğü ezilmesin: seçenekli çalışmalar günlük açmaz.
    if option.is_none() {
        prepare();
    }
    match option.as_deref() {
        None => run(),
        Some("--kur") => exit(!sertifika::install() as i32),
        Some("--yenile") if cfg!(windows) => sertifika::offer_renewal(),
        Some("--yenile") => exit(!sertifika::renew() as i32),
        Some("--kaldir") => {
            #[cfg(windows)]
            hokka::bildirim::unregister();
            exit(!sertifika::remove() as i32)
        }
        Some("--surum") => println!("Hokka {}", env!("CARGO_PKG_VERSION")),
        Some(_) => {
            println!("Seçenekler: --kur --yenile --kaldir --surum");
            exit(2)
        }
    }
}

/// İkinci kopya kapıları paylaşamaz. Tutamaç süreç boyunca açık kalır.
#[cfg(windows)]
fn already_running() -> bool {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    let name = hokka::wide(r"Local\HokkaEimza");
    // SAFETY: ad NUL ile biter; GetLastError hemen ardından okunur.
    unsafe {
        windows_sys::Win32::System::Threading::CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        GetLastError() == ERROR_ALREADY_EXISTS
    }
}

/// İkinci kopya kapıları paylaşamaz. Kilit süreç bitince kendiliğinden kalkar.
#[cfg(not(windows))]
fn already_running() -> bool {
    static LOCK: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();
    let Some(file) = sertifika::lock_file() else { return false };
    let busy = matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock));
    let _ = LOCK.set(file);
    busy
}

fn run() {
    if already_running() {
        println!("Hokka zaten çalışıyor.");
        return;
    }
    println!("Hokka {} başladı.", env!("CARGO_PKG_VERSION"));
    let Some(credential) = sertifika::open() else {
        // Hata koduyla çıkılmaz: macOS programı yeniden açar ve soru yinelenirdi.
        println!("Yerel sertifika olmadan Hokka açılamaz.");
        return;
    };
    let service = Arc::new(
        TokenService::new(|| {
            let (path, hold) = driver::open_verified()?;
            Ok(Box::new(Pkcs11Card::new(path, Some(hold))?) as Box<dyn Card>)
        })
        .with_status(durum::driver)
        .with_warning(uyari::card),
    );
    let Services { all, pwsigner } = services(&Arc::new(Guarded::new(service.clone(), onay::gate)), &credential);
    // Her açılışta bütün servisler açılır; menüden kapatma yalnızca bu çalışma içindir.
    std::thread::scope(|t| all.iter().for_each(|s| drop(t.spawn(|| s.start()))));

    let cards = Cards::new(service);
    let (reader, installed) = (cards.clone(), cards.clone());
    driver::download::on_done(move || installed.again());
    okuyucu::watch(move |present| reader.changed(present));
    sertifika::watch(credential);
    surum::watch(tepsi::refresh);
    servis::watch(all.clone(), tepsi::refresh);
    let lines = cards.lines();
    std::thread::spawn(move || watch(&pwsigner, &cards));
    #[cfg(windows)]
    hokka::bildirim::register();
    tepsi::run(hokka::menu::Menu { services: all, cards: lines });
    println!("Hokka kapatıldı.");
}

/// Olayla bildirilmeyen değişikliklere arada bakar: PW Signer adresi saatte bir, izin dosyası ve sertifika süresi
/// yarım dakikada bir.
fn watch(pwsigner: &Service, cards: &Cards) {
    loop {
        let checked = hokka::zaman::Moment::now();
        check_address(pwsigner);
        // Uykudan uyanınca beklemeden yeniden bakılır: ağ değişmiş olabilir.
        while checked.elapsed() < Duration::from_secs(3600) {
            onay::check();
            cards.check_expiry();
            std::thread::sleep(Duration::from_secs(30));
        }
    }
}

fn check_address(service: &Service) {
    let warning = pwsigner::is_misdirected().then_some("adresi bu bilgisayarı göstermiyor, PIN girmeyin");
    if service.warn(warning) {
        println!("{}", warning.map_or("PW Signer adresi düzeldi.".into(), |w| format!("PW Signer: {w}")));
        if warning.is_some() {
            uyari::misdirected();
        }
        tepsi::refresh();
    }
}
