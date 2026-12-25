// SPDX-License-Identifier: GPL-3.0-or-later
//! Kullanıcının bir şey yapması gereken durumlar. Metinler ve yinelenme aralıkları burada durur; gösterim `tepsi::notify`
//! iledir ve bütün sistemlerde aynıdır. Kişisel veri yazılmaz.
use crate::locked;
use crate::onay::ending;
use crate::token::Error;
use crate::zaman::Moment;
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;

/// Sayfanın kendiliğinden yinelediği istek üst üste bildirim çıkarmaz.
const REPEAT: Duration = Duration::from_secs(3);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
/// Kartın bitişine bu kadar gün kala uyarılır.
const EXPIRY_DAYS: i64 = 30;

/// Windows bildirimi en çok 4 satır (yaklaşık 120 harf) gösterir, kalanını keser.
#[cfg(test)]
pub(crate) const LIMIT: usize = 110;
/// Metinde geçen site veya program adının en uzun hali.
const NAME: usize = 40;

/// Son gösterilen metinler.
#[derive(Default)]
struct Said(Vec<(String, Moment)>);

impl Said {
    /// Metin son `quiet` içinde gösterilmediyse sırayı alır.
    fn claim(&mut self, text: &str, quiet: Duration) -> bool {
        self.0.retain(|(_, at)| at.elapsed() < DAY);
        if self.0.iter().any(|(t, at)| t == text && at.elapsed() < quiet) {
            return false;
        }
        self.note(text);
        true
    }

    fn note(&mut self, text: &str) {
        self.0.retain(|(t, _)| t != text);
        self.0.push((text.into(), Moment::now()));
    }
}

static SAID: Mutex<Said> = Mutex::new(Said(Vec::new()));

fn say(text: String, quiet: Duration) {
    if locked(&SAID).claim(&text, quiet) {
        println!("Bildirim: {text}");
        // Testler ekrana bildirim çıkarmaz.
        if !cfg!(test) {
            std::thread::spawn(move || crate::tepsi::notify(&text));
        }
    }
}

fn card_text(error: &Error) -> String {
    match error {
        Error::Blocked => {
            "Art arda yanlış PIN girildi. Kartı çıkarıp takın. Dikkat: yine yanlış girerseniz kart kilitlenebilir.".into()
        }
        Error::PinLocked => "Kartınızın PIN'i kilitli; çıkarıp takmak açmaz. Kartı aldığınız kuruma başvurun.".into(),
        Error::PinIncorrect => "PIN yanlış, imza atılmadı. Denetleyip yeniden deneyin.".into(),
        Error::PinLength => "PIN uzunluğu geçersiz, karta gönderilmedi. Denetleyip yeniden deneyin.".into(),
        Error::Lost => "Kart bağlantısı koptu. Kartı çıkarıp takın, sayfayı yenileyip yeniden deneyin.".into(),
        Error::Other(reason) => {
            let reason: String = reason.chars().take(70).collect();
            format!("İmza atılmadı: {reason} Sayfayı yenileyin.")
        }
    }
}

/// İmza atılamadı ve sayfa nedenini göstermiyor.
pub fn card(error: &Error) {
    static LAST: Mutex<Option<Moment>> = Mutex::new(None);
    let urgent = matches!(error, Error::Blocked | Error::PinLocked);
    let mut last = locked(&LAST);
    // İkinci yanlış PIN hem korumayı hem "PIN yanlış" hatasını doğurur: yalnızca önemlisi gösterilir.
    if urgent || last.is_none_or(|t| t.elapsed() >= REPEAT) {
        *last = Some(Moment::now());
        say(card_text(error), REPEAT);
    }
}

fn denied_text(site: &str) -> String {
    format!("{} engellendi: izin vermemiştiniz. İzin için: Hokka menüsü > Siteler", ending(site, NAME))
}

/// Daha önce reddedilmiş site yeniden istedi.
pub fn denied(site: &str) {
    say(denied_text(site), HOUR);
}

/// Kullanıcı siteyi şimdi reddetti: aynı şey hemen ardından söylenmez.
pub fn just_denied(site: &str) {
    locked(&SAID).note(&denied_text(site));
}

/// İzin, istek yanıtsız kaldıktan sonra verildi.
pub fn allowed_late(name: &str, program: bool) {
    let next = if program { "Programda işlemi yeniden deneyin." } else { "Sayfayı yenileyip yeniden deneyin." };
    say(format!("{} için izin verildi. {next}", ending(name, NAME)), REPEAT);
}

fn expiry_text(end: OffsetDateTime, now: OffsetDateTime) -> Option<String> {
    let days = (end - now).whole_days();
    if end <= now {
        Some("Kartınızın e-imza süresi dolmuş, imza atılamaz. Yenilemek için kartı aldığınız kuruma başvurun.".into())
    } else if days < EXPIRY_DAYS {
        let left = if days == 0 { "bugün doluyor".into() } else { format!("{days} gün sonra doluyor") };
        Some(format!("Kartınızın e-imza süresi {left}. Yenilemek için kartı aldığınız kuruma başvurun."))
    } else {
        None
    }
}

/// Takılı kartın süresi doldu veya dolmak üzere; günde bir kez söylenir.
pub fn expiry(end: OffsetDateTime) {
    if let Some(text) = expiry_text(end, OffsetDateTime::now_utc()) {
        say(text, DAY);
    }
}

pub fn misdirected() {
    say("PIN girmeyin! PW Signer adresi (SGK, OGN, Reçetem) başka bilgisayara gidiyor. Ağ ayarlarını denetleyin.".into(), HOUR);
}

/// Kart okuyuculara ulaşan sistem servisi çalışmıyor.
pub fn reader_service() {
    let text = if cfg!(windows) {
        "Akıllı Kart hizmeti devre dışı. services.msc'de başlangıç türünü \"El ile\" yapıp başlatın."
    } else if cfg!(target_os = "macos") {
        "Kart okuyucuya ulaşılamıyor. Okuyucuyu çıkarıp takın; düzelmezse bilgisayarı yeniden başlatın."
    } else {
        "pcscd servisi çalışmıyor, kart görünmez. Terminalde: sudo systemctl enable --now pcscd.socket"
    };
    say(text.into(), DAY);
}

/// İzin dosyası dışarıdan değiştirilmiş.
pub fn permissions_reset() {
    say("İzin dosyası Hokka dışında değiştirilmiş. İzinler sıfırlandı; siteler ve programlar yeniden sorulacak.".into(), REPEAT);
}

pub fn unsupported_processor() {
    say("TÜBİTAK bu bilgisayarın işlemcisi için AKİS sürücüsü yayımlamıyor. Kart burada kullanılamaz.".into(), DAY);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_text_waits() {
        let mut said = Said::default();
        assert!(said.claim("a", HOUR) && !said.claim("a", HOUR) && said.claim("b", HOUR));
        said.0[0].1 = Moment::slept(HOUR);
        assert!(said.claim("a", HOUR), "süre dolunca yeniden");
        said.note("c");
        assert!(!said.claim("c", HOUR), "bilinen şey söylenmez");
        said.0.iter_mut().for_each(|s| s.1 = Moment::slept(DAY));
        assert!(said.claim("d", HOUR) && said.0.len() == 1, "eskiler birikmez");
    }

    #[test]
    fn expiry_is_told_in_time() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let text = |days: i64| expiry_text(now + time::Duration::days(days), now);
        assert!(text(31).is_none() && text(30).is_none());
        assert!(text(29).unwrap().contains("29 gün sonra"));
        assert!(expiry_text(now + time::Duration::hours(3), now).unwrap().contains("bugün"));
        assert!(text(0).unwrap().contains("dolmuş") && text(-400).unwrap().contains("dolmuş"));
    }

    #[test]
    fn texts_fit() {
        let errors = [
            Error::Blocked,
            Error::PinLocked,
            Error::PinIncorrect,
            Error::PinLength,
            Error::Lost,
            Error::Other("Sertifikaya ait özel anahtar yok.".into()),
        ];
        errors.iter().for_each(|e| say(card_text(e), REPEAT));
        denied(&"a".repeat(71));
        allowed_late(&"a".repeat(71), true);
        allowed_late(&"a".repeat(71), false);
        let now = OffsetDateTime::now_utc();
        [-1, 0, 29].iter().for_each(|d| expiry(now + time::Duration::days(*d)));
        [misdirected, reader_service, permissions_reset, unsupported_processor].iter().for_each(|show| show());
        let said = locked(&SAID);
        assert!(said.0.len() >= 14);
        for (text, _) in &said.0 {
            assert!(text.chars().count() <= LIMIT, "{} harf: {text}", text.chars().count());
        }
    }
}
