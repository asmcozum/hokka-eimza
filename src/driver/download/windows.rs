// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows paketi: zip içinde kurucu, onun sonunda dosyaları taşıyan ikinci bir zip.
use super::{Contents, LIBRARY_LIMIT, read_verified, zip};
use std::fs::File;
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const PATH: &str = "/wp-content/uploads/sites/33/2026/10/Akia_windows-x64_6_8_13.exe_.zip";
pub const SIZE: u64 = 64_915_448;
pub const HASH: &str = "190317a8270a86e5add36e48519c2e79225ff2494bc18e332beedcba11ad4ce4";
/// Kurucunun içindeki arşivde 64 bitlik sürücü ve sürücünün ayar dosyası.
pub const LIBRARY: &str = ".i4j_external_229/akisp11.dll";
pub const SETTINGS: &str = ".i4j_external_123/Akisp11/akisp11.conf";
pub const LIBRARY_HASH: &str = "901d2977fc6cd15726783e71313f071c6d7b2a08b3a3df16c9589ce25eb13241";
/// İndirilen sürücünün dosya adı: baş ve son, arasında sürüm.
pub const FILE: (&str, &str) = ("akisp11", ".dll");

pub fn extract(archive: &[u8]) -> Option<Contents> {
    let mut installer = Vec::new();
    zip::entry(archive, ".exe")?.take(4 * LIBRARY_LIMIT).read_to_end(&mut installer).ok()?;
    let file = |name: &str| {
        // Yerel zip başlığı 30 bayttır ve addan hemen önce gelir.
        let start = installer.windows(name.len()).position(|w| w == name.as_bytes())?.checked_sub(30)?;
        let mut out = Vec::new();
        zip::entry(&installer[start..], name)?.take(LIBRARY_LIMIT).read_to_end(&mut out).ok()?;
        Some(out)
    };
    Some(Contents { library: file(LIBRARY)?, settings: file(SETTINGS)? })
}

/// Özetin yanında imzası da doğrulanır; dosya açık kaldığı sürece değiştirilemez.
pub fn open(path: &Path) -> Result<(PathBuf, File), String> {
    let mut options = File::options();
    options.read(true).share_mode(1 /* yalnızca okuma paylaşımı */);
    let mut file = options.open(path).map_err(|e| e.to_string())?;
    read_verified(&mut file)?;
    if !crate::driver::is_trusted(path) {
        return Err("İndirilmiş AKİS sürücüsünün imzası geçersiz; kullanılmadı.".into());
    }
    Ok((path.into(), file))
}

/// Klasörü Dosya Gezgini'nde gizler.
pub fn hide(folder: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, SetFileAttributesW};
    let path = crate::wide(folder.as_os_str());
    // SAFETY: yol NUL ile biter.
    unsafe { SetFileAttributesW(path.as_ptr(), FILE_ATTRIBUTE_HIDDEN) };
    Ok(())
}

#[cfg(test)]
pub fn sample(library: &[u8]) -> Vec<u8> {
    let archive =
        zip::sample(&[("x/", b""), (SETTINGS, b"ayar"), (".i4j_external_199/akisp11.dll", b"32 bit"), (LIBRARY, library)]);
    zip::sample(&[("a.exe/", b""), ("a.exe/a.exe", &[b"MZ kurucu", &archive[..]].concat())])
}
