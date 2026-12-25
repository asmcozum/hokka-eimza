// SPDX-License-Identifier: GPL-3.0-or-later
//! Kullanıcının bir şey yapması gereken durumlar. Metinler ve yinelenme aralıkları burada durur; gösterim `tepsi::notify`
//! iledir ve bütün sistemlerde aynıdır. Kişisel veri yazılmaz.
use crate::locked;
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
            "Art arda yanlış PIN girildi; kart kilitlenmesin diye imza durduruldu. Kartı çıkarıp yeniden takın ve doğru PIN'i \
             girin. Tek deneme hakkınız olur; yine yanlış girerseniz kart kilitlenebilir."
                .into()
        }
        Error::PinLocked => "Kartınızın PIN'i kilitli. Çıkarıp takmak kilidi açmaz; kartı aldığınız kuruma başvurun.".into(),
        Error::PinIncorrect => "PIN yanlış, imza atılmadı. PIN'inizi denetleyip yeniden deneyin.".into(),
        Error::PinLength => {
            "Girdiğiniz PIN'in uzunluğu geçersiz; karta gönderilmedi. PIN'inizi denetleyip yeniden deneyin.".into()
        }
        Error::Lost => "Kart bağlantısı koptu, imza atılmadı. Kartı çıkarıp takın, sayfayı yenileyip yeniden deneyin.".into(),
        Error::Other(reason) => {
            let reason: String = reason.chars().take(120).collect();
            format!("İmza atılmadı: {reason} Sayfayı yenileyip yeniden deneyin.")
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
    format!(
        "{site} e-imzanıza erişemedi: bu siteye izin vermemiştiniz. Kullanmak istiyorsanız Hokka menüsündeki Siteler bölümünden izin verin."
    )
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
    say(format!("{name} için izin verildi. {next}"), REPEAT);
}

fn expiry_text(end: OffsetDateTime, now: OffsetDateTime) -> Option<String> {
    let days = (end - now).whole_days();
    if end <= now {
        Some(
            "Takılı kartın e-imza süresi dolmuş; bu kartla imza atılamaz. Yenilemek için kartı aldığınız kuruma başvurun.".into(),
        )
    } else if days < EXPIRY_DAYS {
        let left = if days == 0 { "bugün doluyor".into() } else { format!("{days} gün sonra doluyor") };
        Some(format!("Takılı kartın e-imza süresi {left}. Yenilemek için kartı aldığınız kuruma başvurun."))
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
    say(
        "PW Signer adresi bu bilgisayarı göstermiyor. SGK, OGN ve Reçetem sayfalarında PIN girmeyin; ağ ve hosts ayarlarını \
         denetleyin."
            .into(),
        HOUR,
    );
}

/// Kart okuyuculara ulaşan sistem servisi çalışmıyor.
pub fn reader_service() {
    let text = if cfg!(windows) {
        "Windows'un Akıllı Kart hizmeti devre dışı; e-imza kartınız görünmez. Hizmetler (services.msc) penceresinde bu hizmetin \
         başlangıç türünü \"El ile\" yapıp başlatın."
    } else if cfg!(target_os = "macos") {
        "Kart okuyucuya ulaşılamıyor; e-imza kartınız görünmez. Okuyucuyu çıkarıp takın, düzelmezse bilgisayarı yeniden başlatın."
    } else {
        "Akıllı kart servisi (pcscd) kullanılamıyor; e-imza kartınız görünmez. Başlatmak için terminalde: \
         sudo systemctl enable --now pcscd.socket"
    };
    say(text.into(), DAY);
}

pub fn unsupported_processor() {
    say(
        "Kart takılı, ama TÜBİTAK bu bilgisayarın işlemcisi için AKİS sürücüsü yayımlamıyor. E-imzanızı başka bir bilgisayarda \
         kullanın."
            .into(),
        DAY,
    );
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

    /// Windows bildirimi 255 birimden uzun metni keser.
    #[test]
    fn texts_fit() {
        let errors =
            [Error::Blocked, Error::PinLocked, Error::PinIncorrect, Error::PinLength, Error::Lost, Error::Other("ş".repeat(500))];
        let texts = errors.iter().map(card_text).chain([denied_text(&"a".repeat(71))]);
        for text in texts {
            assert!(text.encode_utf16().count() <= 255, "{text}");
        }
    }
}
