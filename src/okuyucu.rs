// SPDX-License-Identifier: GPL-3.0-or-later
//! Kart ve okuyucu tak-çıkar olayları (Windows akıllı kart servisi). Bekleme sırasında işlemci kullanmaz.
use std::time::Duration;
use windows_sys::Win32::Foundation::{SCARD_E_NO_READERS_AVAILABLE, SCARD_E_TIMEOUT, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Credentials::*;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

/// Okuyucu eklenip çıkarılınca haber veren özel ad.
const PNP: &str = r"\\?PnP?\Notification";
/// Değişiklik olmasa da bekleyiş arada yenilenir (olay kaçarsa toparlansın).
const RECHECK: u32 = 10 * 60 * 1000;
/// Hizmetin kayıt defterindeki başlangıç türü.
const SERVICE_DISABLED: u32 = 4;

struct Context(usize);

impl Context {
    fn open() -> Option<Self> {
        let mut handle = 0;
        // SAFETY: çıktı işaretçisi geçerlidir; ayrılmış işaretçiler NULL olmalıdır.
        let code = unsafe { SCardEstablishContext(SCARD_SCOPE_USER, std::ptr::null(), std::ptr::null(), &mut handle) };
        (code == 0).then_some(Context(handle))
    }

    /// Okuyucu yoksa boş liste; servis hatasında `None`.
    fn readers(&self) -> Option<Vec<Vec<u16>>> {
        let mut size = 0u32;
        // SAFETY: önce gereken uzunluk sorulur, sonra o uzunlukta alan verilir.
        let (code, text) = unsafe {
            let mut code = SCardListReadersW(self.0, std::ptr::null(), std::ptr::null_mut(), &mut size);
            let mut text = vec![0u16; size as usize];
            if code == 0 {
                code = SCardListReadersW(self.0, std::ptr::null(), text.as_mut_ptr(), &mut size);
            }
            (code, text)
        };
        match code {
            0 => Some(text.split(|&c| c == 0).filter(|n| !n.is_empty()).map(|n| [n, &[0]].concat()).collect()),
            SCARD_E_NO_READERS_AVAILABLE => Some(Vec::new()),
            _ => None,
        }
    }

    fn wait(&self, states: &mut [SCARD_READERSTATEW], timeout: u32) -> i32 {
        // SAFETY: dizideki ad işaretçileri çağıranın tuttuğu, NUL ile biten metinlerdir.
        unsafe { SCardGetStatusChangeW(self.0, timeout, states.as_mut_ptr(), states.len() as u32) }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: tutamaç bu yapıya aittir ve bir kez bırakılır.
        unsafe { SCardReleaseContext(self.0) };
    }
}

fn state(name: &[u16], current: u32) -> SCARD_READERSTATEW {
    // SAFETY: yalnızca sayı ve işaretçi içeren C yapısı; sıfır geçerli değer.
    let mut s: SCARD_READERSTATEW = unsafe { std::mem::zeroed() };
    s.szReader = name.as_ptr();
    s.dwCurrentState = current;
    s
}

/// (okuyucu adı, tak-çıkar sayacı, kart takılı mı). Kartı kullanan program değişince aynı kalır.
type Seen = Vec<(Vec<u16>, u32, bool)>;

/// Bağlantı kopana kadar izler. `changed`, ilk durumda ve her değişiklikte takılı kart sayısıyla çağrılır.
fn follow(context: &Context, last: &mut Option<Seen>, changed: &dyn Fn(usize)) -> Option<()> {
    let pnp: Vec<u16> = PNP.encode_utf16().chain([0]).collect();
    loop {
        let names = context.readers()?;
        let mut states: Vec<_> = names.iter().map(|n| state(n, SCARD_STATE_UNAWARE)).collect();
        if !states.is_empty() && context.wait(&mut states, 0) != 0 {
            return None;
        }
        let seen: Seen = names
            .iter()
            .zip(&states)
            .map(|(n, s)| (n.clone(), s.dwEventState >> 16, s.dwEventState & SCARD_STATE_PRESENT != 0))
            .collect();
        if last.as_ref() != Some(&seen) {
            changed(seen.iter().filter(|s| s.2).count());
            *last = Some(seen);
        }
        for s in &mut states {
            s.dwCurrentState = s.dwEventState & !SCARD_STATE_CHANGED;
        }
        // Üst 16 bit: bilinen okuyucu sayısı.
        states.push(state(&pnp, (names.len() as u32) << 16));
        match context.wait(&mut states, RECHECK) {
            0 | SCARD_E_TIMEOUT => {}
            _ => return None,
        }
    }
}

/// Akıllı Kart hizmeti devre dışı mı. Hizmetin çalışmaması olağandır: Windows onu okuyucu takılınca başlatır.
fn is_disabled() -> bool {
    let (key, name) = (crate::wide(r"SYSTEM\CurrentControlSet\Services\SCardSvr"), crate::wide("Start"));
    let (mut start, mut size) = (0u32, 4u32);
    // SAFETY: metinler NUL ile biter; çıktı alanı bildirilen boyuttadır.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut start).cast(),
            &mut size,
        )
    };
    code == 0 && start == SERVICE_DISABLED
}

pub fn watch(changed: impl Fn(usize) + Send + 'static) {
    std::thread::spawn(move || {
        let mut last: Option<Seen> = None;
        loop {
            if let Some(context) = Context::open() {
                follow(&context, &mut last, &changed);
            }
            // Okuyuculardan biri çıkarılırken de hata alınabilir: ötekilerdeki kartlar çıkarılmış sayılmaz.
            if Context::open().and_then(|c| c.readers()).is_some_and(|r| !r.is_empty()) {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            if is_disabled() {
                crate::uyari::reader_service();
            }
            // Son okuyucu çıkarılınca Windows akıllı kart servisini durdurur.
            if last.as_ref() != Some(&Seen::new()) {
                last = Some(Seen::new());
                changed(0);
            }
            std::thread::sleep(Duration::from_secs(1));
            // SAFETY: olay tutamacı sisteme aittir, yalnızca beklenir ve bırakılır.
            unsafe {
                let started = SCardAccessStartedEvent();
                if started.is_null() || WaitForSingleObject(started, INFINITE) != WAIT_OBJECT_0 {
                    std::thread::sleep(Duration::from_secs(5));
                }
                SCardReleaseStartedEvent();
            }
        }
    });
}
