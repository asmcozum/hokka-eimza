// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux: Chrome/Chromium'un kullanıcı deposu ve Firefox profilleri (NSS). macOS: oturum anahtarlığı.
//! Anahtar yalnızca kullanıcının okuyabildiği bir dosyada durur.
use super::{Current, DAY, NAMES, SUBJECT, VALID_DAYS, now};
#[cfg(target_os = "linux")]
use crate::ayar::home;
use crate::ayar::{command, create_private_dir};
use crate::tls::Identity;
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use x509_parser::prelude::{FromDer, X509Certificate};

fn folder() -> Result<PathBuf, String> {
    crate::ayar::data_dir().ok_or("HOME tanımlı değil.".into())
}

/// İkinci kopyayı anlamak için; program açıkken kilitli tutulur.
pub fn lock_file() -> Option<fs::File> {
    let folder = folder().ok()?;
    create_private_dir(&folder).ok()?;
    fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(folder.join("kilit")).ok()
}

fn end(der: &[u8]) -> Result<i64, String> {
    X509Certificate::from_der(der)
        .map(|(_, c)| c.validity().not_after.timestamp())
        .map_err(|_| "Yerel TLS sertifikası okunamadı.".into())
}

pub fn newest() -> Result<(Vec<u8>, i64), String> {
    let der = fs::read(folder()?.join("yerel.der")).map_err(|_| "Yerel TLS sertifikası bulunamadı. Önce: hokka --kur")?;
    let end = end(&der)?;
    Ok((der, end))
}

/// Başlangıcı gelecekteyse (kurulurken saat yanlışsa) tarayıcı sertifikayı kabul etmez.
#[cfg(target_os = "linux")]
pub fn started(der: &[u8]) -> bool {
    X509Certificate::from_der(der).is_ok_and(|(_, c)| c.validity().not_before.timestamp() <= now())
}

/// Güven kaydı silinmiş veya reddedilmiş mi. Okunamayan kayıt silinmiş sayılmaz.
#[cfg(target_os = "macos")]
pub fn is_distrusted(der: &[u8]) -> bool {
    use security_framework::certificate::SecCertificate;
    use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
    /// errSecItemNotFound, errSecNoTrustSettings
    const MISSING: [i32; 2] = [-25300, -25263];
    SecCertificate::from_der(der).is_ok_and(|cert| {
        match TrustSettings::new(Domain::User).tls_trust_settings_for_certificate(&cert) {
            Ok(found) => matches!(found, Some(TrustSettingsForCertificate::Deny)),
            Err(e) => MISSING.contains(&e.code()),
        }
    })
}

pub fn load() -> Result<Current, String> {
    let (der, _) = newest()?;
    let key = fs::read(folder()?.join("yerel.key")).map_err(|e| format!("Yerel anahtar okunamadı: {}", e.kind()))?;
    Ok(Current { identity: Identity::new(der.clone(), key)?, der })
}

fn generate() -> Result<(Vec<u8>, Vec<u8>, String), String> {
    let text = |e: rcgen::Error| e.to_string();
    let mut params = rcgen::CertificateParams::new(NAMES.map(String::from).to_vec()).map_err(text)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, SUBJECT);
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let at = |t: i64| time::OffsetDateTime::from_unix_timestamp(t).map_err(|e| e.to_string());
    params.not_before = at(now() - 600)?;
    params.not_after = at(now() + VALID_DAYS * DAY)?;
    let key = rcgen::KeyPair::generate().map_err(text)?;
    let cert = params.self_signed(&key).map_err(text)?;
    Ok((cert.der().to_vec(), key.serialize_der(), cert.pem()))
}

fn write(path: &Path, data: &[u8]) -> Result<(), String> {
    crate::ayar::write_file(path, data).map_err(|e| format!("{}: {}", path.display(), e.kind()))
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    match command(program).args(args).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("{program} başarısız ({s}).")),
        Err(_) if program == "certutil" => Err("certutil bulunamadı (Debian/Pardus: libnss3-tools, Fedora: nss-tools).".into()),
        Err(e) => Err(format!("{program}: {}", e.kind())),
    }
}

#[cfg(target_os = "macos")]
mod store {
    use super::*;
    pub fn trust(pem: &str) -> Result<(), String> {
        // macOS burada kullanıcıdan parola ister.
        run("/usr/bin/security", &["add-trusted-cert", "-r", "trustAsRoot", "-p", "ssl", pem])
    }
    pub fn distrust(pem: &str) -> Result<(), String> {
        let _ = run("/usr/bin/security", &["remove-trusted-cert", pem]);
        run("/usr/bin/security", &["delete-certificate", "-c", SUBJECT])
    }
}

/// Her Firefox profilinin kendi deposu vardır. Firefox "P" güvenini saymaz, "C" ister; sertifika CA:FALSE
/// olduğundan Firefox bununla üretilen başka sertifikayı yine reddeder.
#[cfg(target_os = "linux")]
pub mod firefox {
    use super::*;
    use crate::sertifika::LABEL;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn profiles() -> Vec<PathBuf> {
        let Some(home) = home() else { return Vec::new() };
        let config = std::env::var_os("XDG_CONFIG_HOME").map_or(home.join(".config"), PathBuf::from);
        let flatpak = home.join(".var/app/org.mozilla.firefox");
        let roots = [
            home.join(".mozilla/firefox"),
            config.join("mozilla/firefox"),
            home.join("snap/firefox/common/.mozilla/firefox"),
            flatpak.join(".mozilla/firefox"),
            flatpak.join("config/mozilla/firefox"),
        ];
        roots
            .iter()
            .filter_map(|r| fs::read_dir(r).ok())
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.join("cert9.db").is_file())
            .collect()
    }

    /// Ana parola sorulmaz: parolali profilde komut başarısız olur.
    fn certutil(profile: &Path, args: &[&str]) -> Option<Vec<u8>> {
        let output = command("certutil")
            .args(args)
            .args(["-f", "/dev/null", "-d", &format!("sql:{}", profile.display())])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        output.status.success().then_some(output.stdout)
    }

    pub fn has(profile: &Path, der: &[u8]) -> bool {
        certutil(profile, &["-L", "-n", LABEL, "-r"]).is_some_and(|found| found == der)
    }

    /// Sertifikası eksik ya da eski olan profillere ekler; `der` yoksa hepsine yeniden eklenir.
    pub fn trust(pem: &str, der: Option<&[u8]>) {
        static FAILED: AtomicUsize = AtomicUsize::new(0);
        let (mut done, mut failed) = (0, 0);
        for profile in profiles().iter().filter(|p| der.is_none_or(|d| !has(p, d))) {
            certutil(profile, &["-D", "-n", LABEL]);
            if certutil(profile, &["-A", "-t", "C,,", "-n", LABEL, "-i", pem]).is_some() {
                done += 1;
            } else {
                certutil(profile, &["-D", "-n", LABEL]);
                failed += 1;
            }
        }
        if done > 0 {
            println!("Firefox: {done} profile eklendi. Firefox açıksa kapatıp yeniden açın.");
        }
        if FAILED.swap(failed, Ordering::Relaxed) != failed && failed > 0 {
            println!("Firefox: {failed} profile eklenemedi (ana parola kullanılıyor olabilir).");
        }
    }

    pub fn distrust() {
        for profile in profiles() {
            certutil(&profile, &["-D", "-n", LABEL]);
        }
    }
}

/// Kurulu sertifika bir tarayıcı deposunda eksikse (yeni profil, silinmiş depo) ekler.
#[cfg(target_os = "linux")]
pub fn repair() {
    let Ok((folder, (der, _))) = folder().and_then(|f| Ok((f, newest()?))) else { return };
    let pem = folder.join("yerel.pem").to_string_lossy().into_owned();
    if store::missing(&der) {
        match store::add(&pem) {
            Ok(()) => println!("Chrome: yerel sertifika eklendi."),
            Err(e) => println!("{e}"),
        }
    }
    firefox::trust(&pem, Some(&der));
}

#[cfg(target_os = "linux")]
mod store {
    use super::*;
    use crate::sertifika::LABEL;
    fn database() -> Result<String, String> {
        let path = home().ok_or("HOME tanımlı değil.")?.join(".pki/nssdb");
        let name = format!("sql:{}", path.display());
        if !path.join("cert9.db").exists() {
            create_private_dir(&path).map_err(|e| e.to_string())?;
            run("certutil", &["-N", "-d", &name, "--empty-password"])?;
        }
        Ok(name)
    }
    pub fn missing(der: &[u8]) -> bool {
        database().is_ok_and(|d| !firefox::has(Path::new(d.trim_start_matches("sql:")), der))
    }
    pub fn add(pem: &str) -> Result<(), String> {
        // "P": yalnızca bu sunucu sertifikasına güvenilir; başka sertifika onaylayamaz.
        run("certutil", &["-A", "-d", &database()?, "-t", "P,,", "-n", LABEL, "-i", pem])
    }
    pub fn trust(pem: &str) -> Result<(), String> {
        add(pem)?;
        firefox::trust(pem, None);
        Ok(())
    }
    pub fn distrust(_: &str) -> Result<(), String> {
        firefox::distrust();
        run("certutil", &["-D", "-d", &database()?, "-n", LABEL])
    }
}

/// Yenisine güvenilemezse eskisi geri konur.
pub fn replace() -> Result<(), String> {
    let folder = folder()?;
    create_private_dir(&folder).map_err(|e| e.to_string())?;
    let (der, key, pem) = generate()?;
    let path = |n: &str| folder.join(n);
    write(&path("yeni.pem"), pem.as_bytes())?;
    if path("yerel.pem").exists() {
        let _ = store::distrust(&path("yerel.pem").to_string_lossy());
    }
    if let Err(e) = store::trust(&path("yeni.pem").to_string_lossy()) {
        let _ = fs::remove_file(path("yeni.pem"));
        if path("yerel.pem").exists() {
            let _ = store::trust(&path("yerel.pem").to_string_lossy());
        }
        return Err(e);
    }
    write(&path("yeni.key"), &key)?;
    write(&path("yeni.der"), &der)?;
    for ext in ["key", "pem", "der"] {
        fs::rename(path(&format!("yeni.{ext}")), path(&format!("yerel.{ext}"))).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn remove_all() -> Result<(), String> {
    let folder = folder()?;
    let pem = folder.join("yerel.pem");
    let result = if pem.exists() { store::distrust(&pem.to_string_lossy()) } else { Ok(()) };
    for name in ["yerel.der", "yerel.key", "yerel.pem"] {
        let _ = fs::remove_file(folder.join(name));
    }
    result
}

pub fn ask(text: &str, question: &str, yes: &str) -> bool {
    println!("{text} Yenilemek için: hokka --yenile");
    #[cfg(target_os = "macos")]
    return crate::tepsi::choose("Hokka e-İmza", &format!("{text} {question}"), yes, "Sonra", || true) == Some(true);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (question, yes);
        false
    }
}

pub fn tell(text: &str, _error: bool) {
    println!("{text}");
    // Terminalden çalıştırılınca pencere açılmaz.
    #[cfg(target_os = "macos")]
    if crate::gunluk::path().is_some() {
        crate::tepsi::notify(text);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn generated_certificate_serves_tls() {
        let (der, key, _) = super::generate().unwrap();
        assert!(super::end(&der).unwrap() > super::now() + 800 * super::DAY);
        super::Identity::new(der, key).unwrap();
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn missing_trust_is_noticed() {
        assert!(super::is_distrusted(&super::generate().unwrap().0));
        assert!(!super::is_distrusted(b"bozuk"), "okunamayan sertifika silinmiş sayılmaz");
    }
}
