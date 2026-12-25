// SPDX-License-Identifier: GPL-3.0-or-later
//! Bellek koruması bütün sürece uygulandığı için ayrı bir test programıdır.
use hokka::servis::Service;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

/// Korunan süreç bağlantı kabul eder, karşı ucu tanır ve servisi kapatabilir.
#[test]
fn hardened_process_still_serves() {
    hokka::bellek::harden();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let service = Arc::new(Service::new("Deneme", vec![format!("127.0.0.1:{port}")], 4, |mut timed| {
        let (here, there) = timed.ends().unwrap();
        assert!(!hokka::karsi::trusted(here, there, || false), "test programı tarayıcı değildir");
        assert_ne!(here, there);
        let mut byte = [0];
        timed.read_exact(&mut byte).unwrap();
        timed.write_all(&byte).unwrap();
    }));
    assert!(service.start());
    for _ in 0..3 {
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.write_all(b"x").unwrap();
        let mut answer = [0];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"x");
    }
    assert!(service.toggle().is_none());
    assert!(!service.is_on());
}
