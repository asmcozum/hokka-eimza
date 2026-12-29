// SPDX-License-Identifier: GPL-3.0-or-later
//! Yeni sürüm denetimi. Yalnızca GitHub'daki son sürüm numarası okunur; hiçbir şey indirilmez, kurulmaz.
use std::sync::Mutex;
use std::time::Duration;

use crate::zaman::Moment;

const HOST: &str = "api.github.com";
const LATEST: &str = "/repos/asmcozum/hokka-eimza/releases/latest";
pub const PAGE: &str = "https://github.com/asmcozum/hokka-eimza/releases";
const EVERY: Duration = Duration::from_secs(6 * 3600);
const RECENT: Duration = Duration::from_secs(600);
const RETRY: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Unknown,
    Current,
    Newer(String),
}

static STATE: Mutex<State> = Mutex::new(State::Unknown);
/// Son denetim.
static CHECKED: Mutex<Option<Moment>> = Mutex::new(None);

pub fn state() -> State {
    crate::locked(&STATE).clone()
}

/// "v1.2.3" -> [1, 2, 3]. Başka her biçim (ön sürümler dahil) yok sayılır.
fn parse(text: &str) -> Option<[u32; 3]> {
    let mut parts = text.strip_prefix('v').unwrap_or(text).split('.').map(|p| p.parse().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

fn compare(own: &str, reply: &[u8]) -> State {
    let latest = serde_json::from_slice::<serde_json::Value>(reply).ok().and_then(|v| parse(v.get("tag_name")?.as_str()?));
    match (parse(own), latest) {
        (Some(own), Some(latest)) if latest > own => State::Newer(latest.map(|n| n.to_string()).join(".")),
        (Some(_), Some(_)) => State::Current,
        _ => State::Unknown,
    }
}

fn check() {
    let found = match crate::https::get("GitHub", HOST, LATEST, 512 * 1024) {
        Ok(reply) => compare(env!("CARGO_PKG_VERSION"), &reply),
        Err(e) => {
            println!("Sürüm denetlenemedi: {e}");
            State::Unknown
        }
    };
    let mut state = crate::locked(&STATE);
    // Bulunmuş yeni sürüm, sonraki denetim yanıtsız kaldı diye unutulmaz.
    if found != State::Unknown || !matches!(*state, State::Newer(_)) {
        *state = found;
    }
}

/// Son denetim `age` kadar eskiyse sırayı alır; böylece menü ve zamanlayıcı aynı denetimi yinelemez.
fn claim(age: Duration) -> bool {
    let mut last = crate::locked(&CHECKED);
    let due = last.is_none_or(|t| t.elapsed() >= age);
    if due {
        *last = Some(Moment::now());
    }
    due
}

/// Menü açıldı: gösterilen bilgi eskiyse arka planda yenilenir.
pub fn opened(changed: fn()) {
    recheck(RECENT, changed);
}

/// Kullanıcı istedi: beklemeden denetlenir.
pub fn requested(changed: fn()) {
    recheck(Duration::ZERO, changed);
}

fn recheck(age: Duration, changed: fn()) {
    if claim(age) {
        std::thread::spawn(move || {
            check();
            changed();
        });
    }
}

/// Açılışta ve `EVERY` aralığıyla. Ağ oturumdan sonra bağlanabilir: sonuç alınana kadar aralık ikiye katlanır.
/// Uykuda geçen süre iş parçacığının beklemesine sayılmaz; bu yüzden kısa aralıklarla bakılır.
pub fn watch(changed: fn()) {
    std::thread::spawn(move || {
        let (mut wait, mut retry) = (Duration::ZERO, RETRY);
        loop {
            if claim(wait) {
                check();
                changed();
                (wait, retry) = if state() == State::Unknown { (retry, (retry * 2).min(EVERY)) } else { (EVERY, RETRY) };
            }
            std::thread::sleep(TICK);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        let reply = |tag: &str| format!(r#"{{"tag_name":"{tag}"}}"#).into_bytes();
        assert_eq!(compare("0.1.0", &reply("v0.1.0")), State::Current);
        assert_eq!(compare("0.10.0", &reply("v0.9.9")), State::Current);
        assert_eq!(compare("0.9.0", &reply("v0.10.0")), State::Newer("0.10.0".into()));
        for bad in ["", "v1", "v1.2.3.4", "v1.2.3-beta", "v1.2.x"] {
            assert_eq!(compare("0.1.0", &reply(bad)), State::Unknown, "{bad}");
        }
        assert_eq!(compare("0.1.0", b"bozuk"), State::Unknown);
    }

    #[test]
    fn rechecks_after_sleep() {
        assert!(claim(EVERY));
        assert!(!claim(RECENT));
        *crate::locked(&CHECKED) = Some(Moment::slept(EVERY / 2));
        assert!(!claim(EVERY));
        *crate::locked(&CHECKED) = Some(Moment::slept(EVERY));
        assert!(claim(EVERY));
        assert!(claim(Duration::ZERO));
    }
}
