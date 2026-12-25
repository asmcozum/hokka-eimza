// SPDX-License-Identifier: GPL-3.0-or-later
//! Hokka'nın kullandığı klasörler ve dosya yazma.
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Kullanıcı klasörü. HOME yerine bu kullanılır: Linux'ta HOME sürücü için değiştirilmiştir.
pub fn home() -> Option<PathBuf> {
    if cfg!(windows) {
        return std::env::var_os("USERPROFILE").map(PathBuf::from);
    }
    #[cfg(target_os = "linux")]
    if let Some(home) = HOME.get() {
        return Some(home.clone());
    }
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Sertifika, kilit ve indirilen sürücü. Windows: %LOCALAPPDATA%\Hokka, macOS: ~/Library/Application Support/Hokka,
/// Linux: ~/.local/share/hokka
pub fn data_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Hokka"))
    } else if cfg!(target_os = "macos") {
        home().map(|h| h.join("Library/Application Support/Hokka"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".local/share")))
            .map(|p| p.join("hokka"))
    }
}

/// İndirilen AKİS sürücüsünün klasörü.
pub fn driver_dir() -> Option<PathBuf> {
    data_dir().map(|f| f.join("surucu"))
}

/// Unix'te yalnızca kullanıcının girebildiği klasör.
pub fn create_private_dir(folder: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder)
}

/// Dosyanın bütününü değiştirir: yarım kalan yazma ya da elektrik kesintisi eski içeriği bozmaz.
pub fn write_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        create_private_dir(folder)?;
    }
    let fresh = path.with_extension("yeni");
    let _ = std::fs::remove_file(&fresh); // yarım kalmış önceki yazma
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&fresh)?;
    std::io::Write::write_all(&mut file, data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&fresh, path)
}

/// AKİS sürücüsü günlük ve ayar klasörünü (Akisp11) HOME altına açar; `folder` verilince oraya açar.
///
/// # Safety
/// Başka iş parçacığı başlamadan çağrılmalıdır.
#[cfg(target_os = "linux")]
pub unsafe fn keep_driver_files_in(folder: &Path) {
    let Some(home) = home() else { return };
    if folder.is_absolute() && create_private_dir(folder).is_ok() && HOME.set(home).is_ok() {
        // SAFETY: çağıran, tek iş parçacığı olduğunu garanti eder.
        unsafe { std::env::set_var("HOME", folder) };
    }
}

/// Açılan programlar gerçek kullanıcı klasörünü görür.
#[cfg(unix)]
pub fn command(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    if let Some(home) = home() {
        command.env("HOME", home);
    }
    command
}

/// Windows: %APPDATA%\Hokka, macOS: ~/Library/Application Support/Hokka, Linux: ~/.config/hokka
pub fn config_dir() -> Option<PathBuf> {
    let home = |parts: &str| home().map(|h| h.join(parts));
    if cfg!(windows) {
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("Hokka"))
    } else if cfg!(target_os = "macos") {
        home("Library/Application Support/Hokka")
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(|p| PathBuf::from(p).join("hokka")).or_else(|| home(".config/hokka"))
    }
}
