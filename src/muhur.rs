// SPDX-License-Identifier: GPL-3.0-or-later
//! Hokka'nın yazdığı dosyanın dışarıdan değiştirildiğini anlamak için mühür. Windows'ta veri kullanıcının sistem
//! anahtarıyla şifrelenir. Linux ve macOS'ta bu bilgisayara ve kullanıcıya bağlı bir doğrulama kodu eklenir; kod gizli
//! bir anahtara dayanmadığı için Hokka'yı özellikle hedefleyen bir programı durdurmaz.

#[cfg(windows)]
mod platform {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    const PURPOSE: &[u8] = b"hokka-izinler-1";

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() }
    }

    fn run(data: &[u8], seal: bool) -> Option<Vec<u8>> {
        let (input, purpose, mut out) = (blob(data), blob(PURPOSE), CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() });
        // SAFETY: girdiler çağrı boyunca yaşar ve değiştirilmez; çıktı kopyalanıp LocalFree ile bırakılır.
        unsafe {
            let done = if seal {
                CryptProtectData(&input, null(), &purpose, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, null_mut(), &purpose, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            if done == 0 || out.pbData.is_null() {
                return None;
            }
            let result = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData.cast());
            Some(result)
        }
    }

    pub fn seal(data: &[u8]) -> Option<Vec<u8>> {
        run(data, true)
    }

    pub fn open(sealed: &[u8]) -> Option<Vec<u8>> {
        run(sealed, false)
    }
}

#[cfg(unix)]
mod platform {
    use crate::token::sha256;

    fn machine() -> Vec<u8> {
        #[cfg(target_os = "macos")]
        {
            let (mut id, wait) = ([0u8; 16], libc::timespec { tv_sec: 5, tv_nsec: 0 });
            // SAFETY: alan 16 bayttır, süre çağrı boyunca yaşar.
            unsafe { libc::gethostuuid(id.as_mut_ptr(), &wait) };
            id.to_vec()
        }
        #[cfg(not(target_os = "macos"))]
        std::fs::read("/etc/machine-id").unwrap_or_default()
    }

    /// HMAC-SHA256.
    fn code(data: &[u8]) -> Vec<u8> {
        // SAFETY: yalnızca kullanıcı numarasını döndürür.
        let user = unsafe { libc::getuid() };
        let key = sha256(&[b"hokka-izinler-1".as_slice(), &user.to_le_bytes(), &machine()].concat());
        let pad = |with: u8| (0..64).map(|i| key.get(i).unwrap_or(&0) ^ with).collect::<Vec<u8>>();
        sha256(&[pad(0x5c), sha256(&[&pad(0x36), data].concat())].concat())
    }

    pub fn seal(data: &[u8]) -> Option<Vec<u8>> {
        Some([&code(data), data].concat())
    }

    pub fn open(sealed: &[u8]) -> Option<Vec<u8>> {
        let (found, data) = sealed.split_at_checked(32)?;
        (found == code(data)).then(|| data.to_vec())
    }
}

pub use platform::{open, seal};

#[cfg(test)]
mod tests {
    /// Windows içeriği etkilemeyen birkaç başlık baytını denetlemez; önemli olan başka içeriğin kabul edilmemesidir.
    #[test]
    fn content_cannot_be_changed() {
        let sealed = super::seal(b"deneme").unwrap();
        assert_eq!(super::open(&sealed).as_deref(), Some(b"deneme".as_slice()));
        let mut refused = 0;
        for i in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[i] ^= 1;
            match super::open(&changed) {
                Some(data) => assert_eq!(data, b"deneme", "{i}"),
                None => refused += 1,
            }
        }
        assert!(refused * 2 > sealed.len());
        for bad in [&b""[..], b"{}", &sealed[..sealed.len() - 1]] {
            assert!(super::open(bad).is_none());
        }
    }
}
