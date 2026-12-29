// SPDX-License-Identifier: GPL-3.0-or-later
//! Kart ve okuyucu tak-çıkar olayları (Linux: pcscd, macOS: sistemin akıllı kart servisi).
use pcsc::{Context, Error, ReaderState, Scope, State};
use std::ffi::CString;
use std::time::Duration;

/// Değişiklik olmasa da bekleyiş arada yenilenir (olay kaçarsa toparlansın). macOS yeni okuyucuyu haber vermez; sık bakılır.
const RECHECK: Duration = Duration::from_secs(if cfg!(target_os = "macos") { 2 } else { 60 });

/// (okuyucu adı, tak-çıkar sayacı, kart takılı mı). Kartı kullanan program değişince aynı kalır.
type Seen = Vec<(CString, u32, bool)>;

fn wait(context: &Context, states: &mut [ReaderState], timeout: Duration) -> Result<(), Error> {
    match context.get_status_change(timeout, states) {
        Err(Error::Timeout) => Ok(()),
        other => other,
    }
}

/// Bağlantı kopana kadar izler. `changed`, ilk durumda ve her değişiklikte takılı kart sayısıyla çağrılır.
fn follow(context: &Context, last: &mut Option<Seen>, changed: &dyn Fn(usize)) -> Result<(), Error> {
    loop {
        let names = match context.list_readers_owned() {
            Err(Error::NoReadersAvailable) => Vec::new(),
            other => other?,
        };
        let mut states: Vec<_> = names.iter().map(|n| ReaderState::new(n.clone(), State::UNAWARE)).collect();
        if !states.is_empty() {
            wait(context, &mut states, Duration::ZERO)?;
        }
        let seen: Seen =
            names.into_iter().zip(&states).map(|(n, s)| (n, s.event_count(), s.event_state().contains(State::PRESENT))).collect();
        if last.as_ref() != Some(&seen) {
            changed(seen.iter().filter(|s| s.2).count());
            *last = Some(seen);
        }
        states.iter_mut().for_each(ReaderState::sync_current_state);
        #[cfg(target_os = "linux")]
        states.push(ReaderState::new(pcsc::PNP_NOTIFICATION(), State::UNAWARE));
        if states.is_empty() {
            std::thread::sleep(RECHECK);
        } else {
            wait(context, &mut states, RECHECK)?;
        }
    }
}

/// Servis bu kadar denemede (5 saniyede bir) açılmazsa kullanıcıya söylenir: yeniden başlıyor olabilir.
const PATIENCE: u32 = 3;

pub fn watch(changed: impl Fn(usize) + Send + 'static) {
    std::thread::spawn(move || {
        let mut last: Option<Seen> = None;
        let mut reported = None;
        let mut failures = 0;
        // macOS, hiç okuyucu takılmamışken de hata verir: orada ancak görülmüş bir okuyucu kaybolduysa söylenir.
        let mut expected = !cfg!(target_os = "macos");
        loop {
            let context = Context::establish(Scope::User);
            failures = if context.is_ok() { 0 } else { failures + 1 };
            let error = context.and_then(|c| follow(&c, &mut last, &changed)).err();
            expected |= last.as_ref().is_some_and(|seen| !seen.is_empty());
            if failures == PATIENCE && expected {
                crate::uyari::reader_service();
            }
            if error != reported {
                println!("Akıllı kart servisi kullanılamıyor: {error:?}");
                reported = error;
            }
            // Okuyuculardan biri çıkarılırken de hata alınabilir: ötekilerdeki kartlar çıkarılmış sayılmaz.
            if Context::establish(Scope::User).and_then(|c| c.list_readers_owned()).is_ok_and(|r| !r.is_empty()) {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            if last.as_ref() != Some(&Seen::new()) {
                last = Some(Seen::new());
                changed(0);
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}
