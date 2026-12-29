// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux ve macOS'ta DLL imzasına denk bir denetim yoktur. Bunun yerine sürücünün ve bulunduğu bütün klasörlerin
//! yalnızca root tarafından değiştirilebilir olması istenir: sıradan bir program sürücüyü değiştiremez.
use crate::token::{Error, Result};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const NAME: &str = if cfg!(target_os = "macos") { "libakisp11.dylib" } else { "libakisp11.so" };
/// TÜBİTAK'ın Linux paketi sürücüyü /usr/lib klasörüne kopyalar.
const FOLDERS: &[&str] = if cfg!(target_os = "macos") {
    &["/usr/local/lib", "/Library/Akis", "/usr/lib"]
} else {
    &["/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu"]
};

/// `path` sembolik bağlantıları çözülmüş tam yol olmalıdır.
pub fn is_trusted(path: &Path) -> bool {
    path.is_absolute() && path.ancestors().all(|p| p.metadata().is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
}

pub fn open_verified() -> Result<(PathBuf, File)> {
    for path in FOLDERS.iter().filter_map(|f| Path::new(f).join(NAME).canonicalize().ok()) {
        if !is_trusted(&path) {
            println!("Sürücü root dışında bir kullanıcı tarafından değiştirilebilir, yüklenmedi: {}", path.display());
            continue;
        }
        if let Ok(file) = File::open(&path) {
            return Ok((path, file));
        }
    }
    if let Some(downloaded) = super::download::open_downloaded() {
        return Ok(downloaded);
    }
    Err(Error::Other(format!("Güvenilir AKİS sürücüsü ({NAME}) bulunamadı.")))
}
