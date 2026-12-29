// SPDX-License-Identifier: GPL-3.0-or-later
//! Uykuda geçen süreyi de sayan zaman ölçüsü ve tarih yazımı.
use std::time::{Duration, Instant, SystemTime};
use time::{OffsetDateTime, UtcOffset};

/// `Instant` Linux ve macOS'ta uykuda durur, sistem saati ise geri alınabilir: ikisinden uzun olanı geçerlidir.
#[derive(Clone, Copy)]
pub struct Moment(Instant, SystemTime);

impl Moment {
    pub fn now() -> Self {
        Self(Instant::now(), SystemTime::now())
    }

    pub fn elapsed(&self) -> Duration {
        self.0.elapsed().max(self.1.elapsed().unwrap_or_default())
    }

    /// Bilgisayar bu kadar uyumuş gibi.
    #[cfg(test)]
    pub fn slept(time: Duration) -> Self {
        Self(Instant::now(), SystemTime::now() - time)
    }
}

/// Türkiye saati her zaman UTC+3'tür.
pub fn turkey(time: OffsetDateTime) -> OffsetDateTime {
    time.to_offset(UtcOffset::from_hms(3, 0, 0).unwrap_or(UtcOffset::UTC))
}

/// Yıl, ay, gün, saat, dakika, saniye; yıl dört, ötekiler iki haneli.
pub fn parts(time: OffsetDateTime) -> [String; 6] {
    let two = |n: u8| format!("{n:02}");
    let (month, day) = (two(time.month().into()), two(time.day()));
    [format!("{:04}", time.year()), month, day, two(time.hour()), two(time.minute()), two(time.second())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_sleep() {
        let hour = Duration::from_secs(3600);
        assert!(Moment::slept(hour).elapsed() >= hour);
        assert!(Moment(Instant::now(), SystemTime::now() + hour).elapsed() < hour);
        assert!(Moment::now().elapsed() < hour);
    }

    #[test]
    fn local_date_may_be_the_next_day() {
        // 2026-12-31 23:59:59 UTC
        let time = OffsetDateTime::from_unix_timestamp(1_798_761_599).unwrap();
        assert_eq!(parts(time).join(" "), "2026 12 31 23 59 59");
        assert_eq!(parts(turkey(time)).join(" "), "2027 01 01 02 59 59");
    }
}
