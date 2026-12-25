// SPDX-License-Identifier: GPL-3.0-or-later
//! Kapıların açılıp kapanması ve başka programa bırakılması.
use std::sync::Arc;

#[test]
fn service_switch() {
    use hokka::servis::Service;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let echo = |address: String| {
        Service::new("deneme", vec![address], 2, |mut t| {
            let mut b = [0u8; 1];
            while t.read_exact(&mut b).is_ok() && t.write_all(&b).is_ok() {}
        })
    };
    let s = echo("127.0.0.1:0".into());
    assert!(!s.is_on() && s.start() && s.start() && s.is_on());
    let address = s.local_addresses()[0];
    let ask = |c: &mut TcpStream| {
        let mut b = [0u8; 1];
        c.write_all(b"x").and_then(|_| c.read_exact(&mut b)).is_ok()
    };
    let connect = || {
        let c = TcpStream::connect(address).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        c
    };
    let (mut one, mut two, mut three) = (connect(), connect(), connect());
    assert!(ask(&mut one) && ask(&mut two));
    assert!(!ask(&mut three), "sınır aşılınca reddedilir");
    let started = std::time::Instant::now();
    s.toggle();
    assert!(started.elapsed().as_secs() < 2 && !s.is_on());
    assert!(!ask(&mut one) && !ask(&mut two), "süren bağlantılar kesilir");
    // Kapı gerçekten boşaldı; başkası tutarken açılmaz, bırakınca yeniden açılır.
    let taken = TcpListener::bind(address).expect("kapı boşalmalı");
    let again = echo(address.to_string());
    assert!(!again.start() && !again.is_on());
    drop(taken);
    assert!(again.start());
    assert!(ask(&mut connect()));
    let mut open = connect();
    assert!(ask(&mut open));
    again.disconnect();
    assert!(!ask(&mut open) && again.is_on(), "yalnızca bağlantı kesilir");
    assert!(ask(&mut connect()));
    again.toggle();
}

/// Başka imza programı çalışırken Hokka çekilir; program kapanınca yalnızca açık bırakılan servis devreye girer.
#[test]
fn yields_to_another_service() {
    use hokka::servis::{Mode, Service, watch};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let idle = |addresses: Vec<String>| Arc::new(Service::new("Deneme", addresses, 2, |_| {}));
    let other = |address: &str| {
        let l = TcpListener::bind(address).unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    };
    let (first, a) = other("127.0.0.1:0");
    let (second, b) = other("127.0.0.1:0");
    let (third, c) = other("127.0.0.1:0");
    let yielded = idle(vec![format!("[::1]:{a}"), format!("127.0.0.1:{a}")]);
    let chosen = idle(vec![format!("127.0.0.1:{b}")]);
    let closed = idle(vec![format!("127.0.0.1:{c}")]);

    assert!(!yielded.start() && yielded.mode() == Mode::Yielded);
    assert!(TcpListener::bind(format!("[::1]:{a}")).is_ok(), "adreslerden biri doluysa öteki de alınmaz");
    assert!(yielded.label().contains("kullanıyor)") && yielded.is_blocked());
    assert!(yielded.label().contains("arayuzler-"), "kapıyı tutan programın adı: {}", yielded.label());
    assert!(
        chosen.toggle().is_some_and(|m| m.contains("başka bir program") && m.chars().count() <= 110),
        "kullanıcı açınca uyarılır"
    );
    assert!(chosen.mode() == Mode::Waiting && !chosen.is_on());
    // Açılışta çekilen servise tıklamak da açma isteğidir; ikinci tıklama vazgeçmektir.
    assert!(!closed.start() && closed.toggle().is_some() && closed.toggle().is_none());
    assert_eq!(closed.mode(), Mode::Off);

    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    watch(vec![yielded.clone(), chosen.clone(), closed.clone()], move || {
        seen.fetch_add(1, Ordering::SeqCst);
    });
    drop((first, second, third));
    let end = std::time::Instant::now() + std::time::Duration::from_secs(12);
    while !(yielded.is_on() && chosen.is_on()) && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(yielded.is_on() && chosen.is_on(), "kapı boşalınca devreye girer");
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(closed.mode(), Mode::Off, "kullanıcının kapattığı servis denetlenmez");
    assert_eq!(chosen.label(), "Deneme");
    assert!(chosen.toggle().is_none() && chosen.mode() == Mode::Off);
}
