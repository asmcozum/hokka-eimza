// SPDX-License-Identifier: GPL-3.0-or-later
//! Yalnızca güvenilir kart sürücüsü yüklenir.

/// Kullanıcının değiştirebildiği dosya reddedilir, root'a ait sistem kitaplığı kabul edilir.
#[cfg(unix)]
#[test]
fn driver_ownership() {
    let system = ["/usr/lib/libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/bin/true"]
        .iter()
        .find_map(|p| std::path::Path::new(p).canonicalize().ok())
        .unwrap();
    assert!(hokka::driver::is_trusted(&system), "{}", system.display());
    let own = std::env::temp_dir().join(format!("hokka-surucu-{}", std::process::id()));
    std::fs::write(&own, b"x").unwrap();
    assert!(!hokka::driver::is_trusted(&own.canonicalize().unwrap()), "root dışında sahip");
    std::fs::remove_file(&own).unwrap();
}

#[cfg(windows)]
#[test]
fn driver_signature() {
    let path = std::path::Path::new(&std::env::var("SystemRoot").unwrap()).join(r"System32\akisp11.dll");
    if path.exists() {
        assert!(hokka::driver::is_trusted(&path), "gerçek sürücü");
    }
    assert!(!hokka::driver::is_trusted(&std::env::current_exe().unwrap()), "imzasız exe");
    let microsoft = std::path::Path::new(r"C:\Windows\explorer.exe");
    assert!(!hokka::driver::is_trusted(microsoft), "başka imzacı reddedilir");
}
