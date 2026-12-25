// SPDX-License-Identifier: GPL-3.0-or-later
//! Beş servisin kapıları: bağlanan program denetlenir, TLS kurulur ve istek ilgili arayüze verilir.
use crate::erisim::Guarded;
use crate::sertifika::Credential;
use crate::servis::{Service, Timed};
use crate::tls::Stream;
use crate::{gib, pwsigner, tobb, turksat, uyap};
use std::sync::Arc;

/// Sayfanın kullandığı ad genel DNS'te 127.0.0.1'e çözülür. 127.0.0.2, hosts dosyasında
/// bu adrese yönlendirilmiş bilgisayarlar içindir (macOS'ta tanımlı değildir).
const PWSIGNER: &[&str] = if cfg!(target_os = "macos") { &["127.0.0.1:16357"] } else { &["127.0.0.2:16357", "127.0.0.1:16357"] };

pub struct Services {
    /// Menüdeki sırayla.
    pub all: Vec<Arc<Service>>,
    /// Adresi DNS'ten çözülen tek servis; yanlış yönlendirmeye karşı ayrıca izlenir.
    pub pwsigner: Arc<Service>,
}

pub fn services(guard: &Arc<Guarded>, credential: &Credential) -> Services {
    let addresses = PWSIGNER.iter().map(|a| a.to_string()).collect();
    let pwsigner = Arc::new(Service::new("PW Signer (SGK / OGN / Reçetem…)", addresses, 32, {
        let (guard, credential) = (guard.clone(), credential.clone());
        move |timed| secure(timed, &credential, |tls| report("pwsigner", pwsigner::handle(tls, &guard)))
    }));
    // UYAP ve TOBB sayfaları bu adresleri düz çağırır; yalnızca bu bilgisayardan erişilir.
    let uyap = Service::new("UYAP e-İmza Servisi", local(uyap::PORT), 16, {
        let guard = guard.clone();
        move |timed| plain(timed, |timed| report("uyap", uyap::handle(timed, &guard, &uyap::request_challenge)))
    });
    let turksat = Service::new("Türksat İmza Servisi", local(turksat::PORT), 16, {
        let (guard, credential) = (guard.clone(), credential.clone());
        move |timed| secure(timed, &credential, |tls| report("turksat", turksat::handle(tls, &guard)))
    });
    let tobb = Service::new("TOBB e-İmza Servisi", local(tobb::PORT), 16, {
        let guard = guard.clone();
        move |timed| plain(timed, |timed| report("tobb", tobb::handle(timed, &guard)))
    });
    let gib = Service::new("GİB e-İmza Servisi", local(gib::PORT), 16, {
        let (guard, credential) = (guard.clone(), credential.clone());
        move |timed| {
            let idle = timed.idle();
            let opened = || idle.set(Some(gib::IDLE));
            secure(timed, &credential, |tls| report("gib", gib::handle(tls, &guard, &gib::post, &opened)));
        }
    });
    Services { all: vec![pwsigner.clone(), Arc::new(uyap), Arc::new(turksat), Arc::new(tobb), Arc::new(gib)], pwsigner }
}

fn local(port: u16) -> Vec<String> {
    vec![format!("127.0.0.1:{port}"), format!("[::1]:{port}")]
}

fn report(name: &str, result: std::io::Result<()>) {
    if let Err(e) = result {
        println!("Bağlantı hatası ({name}): {:?}", e.kind());
    }
}

/// Bağlanan, bu kullanıcının tarayıcısı veya izin verdiği bir program mı.
fn known(timed: &mut Timed) -> bool {
    let known = timed.ends().is_ok_and(|(here, there)| crate::karsi::trusted(here, there, || timed.has_data()));
    timed.renew();
    known
}

fn plain(mut timed: Timed, work: impl FnOnce(&mut Timed)) {
    if known(&mut timed) {
        timed.begin_request();
        work(&mut timed);
    }
}

fn secure(mut timed: Timed, credential: &Credential, work: impl FnOnce(&mut Stream<Timed>)) {
    if !known(&mut timed) {
        return;
    }
    match Stream::accept(credential.get(), timed) {
        Ok(mut tls) => {
            tls.get_mut().begin_request();
            work(&mut tls);
            tls.shutdown();
        }
        Err(_) => println!("TLS el sıkışması başarısız."),
    }
}
