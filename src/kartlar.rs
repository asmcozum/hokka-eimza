// SPDX-License-Identifier: GPL-3.0-or-later
//! Takılı kartların menüdeki satırları ve simgenin kart durumu.
use crate::driver::{self, download};
use crate::token::TokenService;
use crate::{durum, locked, tepsi, uyari};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

/// Menü satırları; `None`: kart okunuyor.
pub type Lines = Arc<Mutex<Option<Vec<String>>>>;

#[derive(Default)]
struct Seen {
    /// Okuyucuların bildirdiği takılı kart sayısı.
    present: usize,
    /// Geçerli sertifikalardan ilk dolacak olanın bitişi.
    expires: Option<OffsetDateTime>,
    /// Kartların en son dolacak sertifikalarının bitişi.
    ends: Vec<OffsetDateTime>,
}

pub struct Cards {
    service: Arc<TokenService>,
    lines: Lines,
    /// Okuma boyunca kilitlidir: aynı anda gelen iki olay birbirinin sonucunu ezmez.
    seen: Mutex<Seen>,
}

impl Cards {
    pub fn new(service: Arc<TokenService>) -> Arc<Self> {
        Arc::new(Cards { service, lines: Lines::default(), seen: Mutex::default() })
    }

    pub fn lines(&self) -> Lines {
        self.lines.clone()
    }

    /// Kart takıldı veya çıkarıldı.
    pub fn changed(&self, present: usize) {
        let mut seen = locked(&self.seen);
        seen.present = present;
        self.read(&mut seen);
    }

    /// Sürücü kuruldu veya kurulamadı: aynı kart yeniden okunur.
    pub fn again(&self) {
        self.read(&mut locked(&self.seen));
    }

    /// Takılı kartın sertifikası bu arada dolduysa durumu yeniler, bitişi yaklaştıysa haber verir.
    pub fn check_expiry(&self) {
        let mut seen = locked(&self.seen);
        if seen.expires.is_some_and(|end| end < OffsetDateTime::now_utc()) {
            self.read(&mut seen);
        }
        seen.ends.iter().copied().for_each(uyari::expiry);
    }

    fn show(&self, lines: Option<Vec<String>>) {
        *locked(&self.lines) = lines;
        tepsi::refresh();
    }

    fn read(&self, seen: &mut Seen) {
        if seen.present == 0 {
            durum::card(false);
        }
        self.show(None);
        seen.expires = None;
        seen.ends.clear();
        let mut lines = Vec::new();
        for terminal in self.service.refresh(seen.present) {
            let entries = self.service.list_certificates(terminal.slot);
            let end = entries.iter().flatten().filter(|e| !e.info.is_expired()).map(|e| e.info.not_after).min();
            let state = match (end, &entries) {
                (Some(_), _) => "geçerli",
                (None, Err(_)) => "okunamadı",
                (None, Ok(list)) if list.is_empty() => "imza sertifikası yok",
                (None, Ok(_)) => "süresi dolmuş",
            };
            lines.push(format!("{} ({state})", terminal.name));
            seen.expires = seen.expires.into_iter().chain(end).min();
            // Yenilenen kartta eski sertifika da durabilir: en geç dolana bakılır.
            seen.ends.extend(entries.iter().flatten().map(|e| e.info.not_after).max());
        }
        println!("Kart durumu: {} takılı, {} tanınan e-imza.", seen.present, lines.len());
        if seen.present > 0 && lines.is_empty() && driver::open_verified().is_err() {
            lines.push(missing_driver().into());
        }
        self.show(Some(lines));
        durum::card(seen.expires.is_some());
        seen.ends.iter().copied().for_each(uyari::expiry);
    }
}

/// Sürücü yoksa resmi paketten indirilmeye başlanır; sonucu bildirimle haber verilir.
fn missing_driver() -> &'static str {
    download::start(false);
    match download::state() {
        download::State::Failed => "Kart takılı, AKİS sürücüsü kurulamadı",
        download::State::Unsupported => "Kart takılı, bu işlemci için AKİS sürücüsü yok",
        _ => "AKİS sürücüsü indiriliyor…",
    }
}
