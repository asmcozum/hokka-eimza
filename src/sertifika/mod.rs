// SPDX-License-Identifier: GPL-3.0-or-later
//! Yerel TLS sertifikası: kurma, bitiş uyarısı, yenileme ve kaldırma. Sertifika bu bilgisayarda üretilir,
//! CA değildir ve yalnızca NAMES içindeki yerel adlar için geçerlidir.
use crate::tls::Identity;
use crate::zaman::Moment;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(not(windows))]
pub use platform::lock_file;

#[cfg(not(target_os = "macos"))]
const LABEL: &str = "hokka-yerel";
const SUBJECT: &str = "Hokka yerel servis";
const NAMES: [&str; 2] = ["localhost", "local.pwsigner.ark-teknoloji.com"];
const WARN_DAYS: i64 = 60;
const DAY: i64 = 86_400;
/// macOS 825 günden uzun sunucu sertifikalarını kabul etmez.
const VALID_DAYS: i64 = if cfg!(target_os = "macos") { 820 } else { 3652 };

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Bitişe kalan tam gün; süresi geçmişse negatif.
fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(DAY)
}

fn should_warn(not_after: i64, now: i64) -> bool {
    days_left(not_after, now) < WARN_DAYS
}

struct Current {
    identity: Identity,
    der: Vec<u8>,
}

/// Kullanılan sertifika; yenilenince servis yeniden başlatılmadan değişir.
#[derive(Clone)]
pub struct Credential(Arc<Mutex<Current>>);

impl Credential {
    pub fn load() -> Result<Self, String> {
        Ok(Credential(Arc::new(Mutex::new(platform::load()?))))
    }

    pub fn get(&self) -> Identity {
        crate::locked(&self.0).identity.clone()
    }

    fn refresh(&self) {
        let changed = platform::newest().is_ok_and(|(der, _)| der != crate::locked(&self.0).der);
        if let (true, Ok(fresh)) = (changed, platform::load()) {
            *crate::locked(&self.0) = fresh;
            println!("Yeni yerel sertifikaya geçildi.");
        }
    }
}

/// Kurulması veya yenilenmesi gerekiyorsa yapılacak iş.
#[cfg(target_os = "linux")]
fn needed() -> Option<&'static str> {
    match platform::newest() {
        Ok((der, end)) if platform::load().is_ok() => {
            (should_warn(end, now()) || !platform::started(&der)).then_some("yenilendi")
        }
        _ => Some("kuruldu"),
    }
}

/// Linux'ta depolar soru sormaz: eksik, bozuk veya süresi dolmak üzere olan sertifika açılışta kendiliğinden kurulur
/// ve yalnızca kayıtlara yazılır.
/// Yenilenemezse eskisiyle devam edilir; hiç yoksa servis açılamaz.
#[cfg(target_os = "linux")]
pub fn prepare() -> bool {
    if let Some(done) = needed() {
        finish(platform::replace(), done);
    }
    platform::load().is_ok()
}

/// Süreyi ve tarayıcı depolarını izler. Çalışırken `--kaldir` ile silinen sertifika geri kurulmaz.
#[cfg(target_os = "linux")]
pub fn watch(credential: Credential) {
    std::thread::spawn(move || {
        let (mut tried, mut repaired) = (Moment::now(), None::<Moment>);
        loop {
            credential.refresh();
            if platform::newest().is_ok() {
                if let (true, Some(done)) = (tried.elapsed() > Duration::from_secs(DAY as u64), needed()) {
                    finish(platform::replace(), done);
                    tried = Moment::now();
                    continue;
                }
                if repaired.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                    platform::repair();
                    repaired = Some(Moment::now());
                }
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    });
}

/// Bitişe az kala günde en çok bir kez uyarır; bu sırada servis çalışmaya devam eder.
#[cfg(not(target_os = "linux"))]
pub fn watch(credential: Credential) {
    std::thread::spawn(move || {
        let mut asked: Option<Moment> = None;
        loop {
            credential.refresh();
            if platform::newest().is_ok_and(|(_, end)| should_warn(end, now()))
                && asked.is_none_or(|t| t.elapsed() > Duration::from_secs(DAY as u64))
            {
                offer_renewal();
                asked = Some(Moment::now());
                continue;
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    });
}

/// İlk kurulum: geçerli sertifika varsa dokunmaz.
pub fn install() -> bool {
    match platform::newest() {
        Ok((_, end)) if !should_warn(end, now()) => {
            println!("Yerel sertifika zaten kurulu ({} gün geçerli).", days_left(end, now()));
            #[cfg(target_os = "linux")]
            platform::repair();
            true
        }
        _ => finish(platform::replace(), "kuruldu"),
    }
}

pub fn remove() -> bool {
    match platform::remove_all() {
        Ok(()) => println!("Yerel sertifika kaldırıldı."),
        Err(ref e) => println!("Yerel sertifika kaldırılamadı: {e}"),
    }
    platform::newest().is_err()
}

/// Kullanıcıya sorar; kabul ederse yeniler. Pencere olmayan sistemlerde yalnızca uyarır (yenileme: --yenile).
pub fn offer_renewal() {
    let state = match platform::newest().map(|(_, end)| days_left(end, now())) {
        Ok(d) if d < 0 => "süresi doldu. SGK, Reçetem, Türksat ve GİB'de e-imza çalışmıyor.".to_string(),
        Ok(d) => format!("süresinin dolmasına {d} gün kaldı. Süre dolunca SGK, Reçetem, Türksat ve GİB'de e-imza durur."),
        Err(_) => "bulunamadı.".to_string(),
    };
    if platform::ask(&format!("Bu bilgisayardaki yerel bağlantı sertifikasının {state}")) {
        renew();
    } else {
        println!("Sertifika yenileme ertelendi.");
    }
}

pub fn renew() -> bool {
    finish(platform::replace(), "yenilendi")
}

fn finish(result: Result<(), String>, done: &str) -> bool {
    match &result {
        Ok(()) => platform::tell(&format!("Yerel sertifika {done}."), false),
        Err(e) => platform::tell(&format!("Yerel sertifika {done}: hayır. {e}"), true),
    }
    result.is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn warning_window() {
        let now = 1_000 * super::DAY;
        for (days, warn) in [(3650, false), (60, false), (59, true), (0, true), (-1, true)] {
            assert_eq!(super::should_warn(now + days * super::DAY, now), warn, "{days}");
        }
        assert_eq!(super::days_left(now - 1, now), -1);
    }
}
