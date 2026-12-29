// SPDX-License-Identifier: GPL-3.0-or-later
//! Tepsi simgesinin rengi. Yeşil: geçerli e-imza takılı, sürücü çalışıyor ve açık bırakılan e-imza servisleri çalışıyor.
use crate::servis::Service;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

static CARD: AtomicBool = AtomicBool::new(false);
static DRIVER: AtomicBool = AtomicBool::new(true);

fn set(flag: &AtomicBool, value: bool) {
    if flag.swap(value, SeqCst) != value {
        crate::tepsi::refresh();
    }
}

/// Süresi dolmamış imza sertifikası olan bir kart takılı mı.
pub fn card(ready: bool) {
    set(&CARD, ready);
}

/// Sürücü son isteğe yanıt verdi mi.
pub fn driver(works: bool) {
    set(&DRIVER, works);
}

pub fn ready(services: &[Arc<Service>]) -> bool {
    CARD.load(SeqCst) && DRIVER.load(SeqCst) && services.iter().any(|s| s.is_on()) && !services.iter().any(|s| s.is_blocked())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn green_needs_card_driver_and_a_service() {
        let services: Vec<_> = (0..2).map(|_| Arc::new(Service::new("Deneme", vec!["127.0.0.1:0".into()], 1, |_| {}))).collect();
        card(true);
        driver(true);
        assert!(!ready(&services), "hiçbir servis açık değil");
        assert!(services[0].start() && services[1].start());
        assert!(ready(&services));
        services[0].toggle();
        assert!(ready(&services), "biri açık kaldı");
        services[1].warn(Some("uyarı"));
        assert!(!ready(&services), "uyarısı olan servis");
        services[1].warn(None);
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let blocked = Arc::new(Service::new("Deneme", vec![taken.local_addr().unwrap().to_string()], 1, |_| {}));
        assert!(!blocked.start());
        assert!(!ready(&[services[1].clone(), blocked.clone()]), "kapı başka programda");
        assert!(blocked.toggle().is_some() && blocked.toggle().is_none());
        assert!(ready(&[services[1].clone(), blocked]), "kullanıcının kapattığı servis sayılmaz");
        driver(false);
        assert!(!ready(&services), "sürücü koptu");
        driver(true);
        card(false);
        assert!(!ready(&services), "kart çıktı");
        card(true);
        services[1].toggle();
        assert!(!ready(&services), "hepsi kapandı");
    }
}
