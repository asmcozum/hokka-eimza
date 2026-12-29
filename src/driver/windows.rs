// SPDX-License-Identifier: GPL-3.0-or-later
//! PIN sürücü DLL'ine verilir: DLL yalnızca geçerli TÜBİTAK BILGEM imzasıyla yüklenir.
use crate::token::{Error, Result};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::Cryptography::{CERT_X500_NAME_STR, CertNameToStrW, X509_ASN_ENCODING};
use windows_sys::Win32::Security::WinTrust::*;

const SIGNER: &str = "T\u{dc}B\u{130}TAK B\u{130}LGEM";

fn installed() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("SystemRoot")?).join(r"System32\akisp11.dll");
    path.is_file().then_some(path)
}

/// Dönen dosya açık kaldığı sürece sürücü değiştirilemez (doğrulama-yükleme yarışı olmaz).
pub fn open_verified() -> Result<(PathBuf, File)> {
    if let Some(path) = installed()
        && let Ok(hold) = OpenOptions::new().read(true).share_mode(1 /* yalnızca okuma paylaşımı */).open(&path)
    {
        if is_trusted(&path) {
            return Ok((path, hold));
        }
        println!("Sürücü imzası geçersiz, yüklenmedi: {}", path.display());
    }
    if let Some(downloaded) = super::download::open_downloaded() {
        return Ok(downloaded);
    }
    Err(Error::Other("İmzası doğrulanmış AKİS sürücüsü bulunamadı.".into()))
}

pub fn is_trusted(path: &Path) -> bool {
    signer(path).is_some_and(|n| n.contains(SIGNER))
}

/// Geçerli imzası varsa imzayı atanın adı.
pub(crate) fn signer(path: &Path) -> Option<String> {
    let wide = crate::wide(path.as_os_str());
    // SAFETY: yapılar sıfırlanıp boyutları verilir; işaretçiler çağrılar boyunca geçerlidir.
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let window = -1isize as _;
        let status = WinVerifyTrust(window, &mut action, &mut data as *mut _ as *mut _);
        let name = if status == 0 { signer_name(&data) } else { None };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, &mut data as *mut _ as *mut _);
        name
    }
}

/// İmzayı atan sertifikanın konusu (dosyadaki rastgele bir sertifika değil, doğrulanan zincirin yaprağı).
unsafe fn signer_name(data: &WINTRUST_DATA) -> Option<String> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let subject = &(*(*(*cert).pCert).pCertInfo).Subject;
        let mut buffer = [0u16; 1024];
        let n = CertNameToStrW(X509_ASN_ENCODING, subject, CERT_X500_NAME_STR, buffer.as_mut_ptr(), buffer.len() as u32);
        Some(String::from_utf16_lossy(&buffer[..(n as usize).saturating_sub(1)]))
    }
}
