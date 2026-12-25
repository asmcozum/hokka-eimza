// SPDX-License-Identifier: GPL-3.0-or-later
//! Hokka: akıllı karttaki nitelikli sertifikayla yerel imza servisi.
/// Bütün kayıtlar tek yerden geçer (gunluk.rs).
macro_rules! println {
    ($($t:tt)*) => { $crate::gunluk::write(format_args!($($t)*)) };
}

pub mod ayar;
pub mod baglanti;
pub mod bellek;
#[cfg(windows)]
pub mod bildirim;
pub mod cms;
pub mod driver;
pub mod durum;
pub mod erisim;
pub mod gib;
pub mod gunluk;
mod http;
pub mod https;
pub mod karsi;
pub mod kartlar;
pub mod menu;
mod muhur;
#[cfg_attr(unix, path = "okuyucu_unix.rs")]
pub mod okuyucu;
pub mod onay;
pub mod pkcs11;
pub mod pwsigner;
pub mod sertifika;
pub mod servis;
pub mod surum;
#[cfg_attr(target_os = "linux", path = "tepsi_linux.rs")]
#[cfg_attr(target_os = "macos", path = "tepsi_macos.rs")]
pub mod tepsi;
pub mod tls;
pub mod tobb;
pub mod token;
pub mod turksat;
pub mod uyap;
pub mod uyari;
mod websocket;
pub mod zaman;

use std::sync::{Mutex, MutexGuard};

pub use http::is_site;

/// Onaltılık yazım.
pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Windows işlevlerinin beklediği, NUL ile biten metin.
#[cfg(windows)]
pub fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(text.as_ref()).chain([0]).collect()
}

/// Bir iş parçacığı çökerse kilit kullanılmaya devam eder.
pub fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
