// SPDX-License-Identifier: GPL-3.0-or-later
//! Süreçlerin açık soketleri (libproc) ve programın Apple kod imzası.
use super::same;
use libc::{c_int, c_void, pid_t};
use security_framework::os::macos::code_signing::{Flags, GuestAttributes, SecCode, SecRequirement};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering::Relaxed};

/// (imza kimliği, imzalayanın Apple takım numarası). Chromium tabanlılarda bağlantıyı `.helper` süreci kurar.
const BROWSERS: &[(&str, &str)] = &[
    ("com.google.Chrome", "EQHXZ8M8AV"),
    ("com.microsoft.edgemac", "UBF8T346G9"),
    ("org.mozilla.firefox", "43AQ936H96"),
    ("com.brave.Browser", "KL8N8XSYF4"),
    ("com.operasoftware.Opera", "A2P9LX4JPN"),
    ("com.vivaldi.Vivaldi", "4XF3XNRN6Y"),
];
/// Safari'nin bağlantılarını kuran sistem süreci; başka uygulamalar da kullandığı için sahibine bakılır.
const WEBKIT: &str = "com.apple.WebKit.Networking";

// Apple'ın sys/proc_info.h dosyasındaki sabitler ve `socket_fdinfo` içindeki yerler.
const PROC_UID_ONLY: u32 = 4;
const PROC_PIDFDSOCKETINFO: c_int = 3;
const SOCKINFO_TCP: i32 = 2;
const LISTENING: i32 = 1;
const IPV4: u8 = 1;
const SIZE: usize = 792;
const KIND: usize = 256;
const REMOTE_PORT: usize = 264;
const LOCAL_PORT: usize = 268;
const VERSION: usize = 288;
const REMOTE: usize = 296;
const LOCAL: usize = 312;
const STATE: usize = 344;

pub struct Program {
    pub path: PathBuf,
    pid: pid_t,
}

struct Socket {
    local: SocketAddr,
    remote: SocketAddr,
    state: i32,
}

fn socket(info: &[u8; SIZE]) -> Option<Socket> {
    let number = |at: usize| i32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    let address = |at: usize, port: usize| {
        let b: [u8; 16] = info[at..at + 16].try_into().ok()?;
        let ip = if info[VERSION] & IPV4 != 0 {
            IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15]))
        } else {
            IpAddr::V6(Ipv6Addr::from(b)).to_canonical()
        };
        Some(SocketAddr::new(ip, u16::from_be_bytes([info[port], info[port + 1]])))
    };
    (number(KIND) == SOCKINFO_TCP).then_some(())?;
    Some(Socket { local: address(LOCAL, LOCAL_PORT)?, remote: address(REMOTE, REMOTE_PORT)?, state: number(STATE) })
}

/// Listenin boyu önce sorulur; arada büyüyebileceği için pay bırakılır.
fn listed<T: Copy>(empty: T, call: impl Fn(*mut c_void, c_int) -> c_int) -> Vec<T> {
    let wanted = usize::try_from(call(std::ptr::null_mut(), 0)).unwrap_or(0);
    if wanted == 0 {
        return Vec::new();
    }
    let mut list = vec![empty; wanted / size_of::<T>() + 64];
    let written = call(list.as_mut_ptr().cast(), (list.len() * size_of::<T>()) as c_int);
    list.truncate(usize::try_from(written).unwrap_or(0) / size_of::<T>());
    list
}

fn holds(pid: pid_t, wanted: &impl Fn(&Socket) -> bool) -> bool {
    let empty = libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 };
    // SAFETY: alanın boyutu verilir; işlev bundan fazlasını yazmaz.
    let files = listed(empty, |to, size| unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, to, size) });
    files.iter().filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32).any(|f| {
        let mut info = [0u8; SIZE];
        // SAFETY: yukarıdaki gibi.
        let written =
            unsafe { libc::proc_pidfdinfo(pid, f.proc_fd, PROC_PIDFDSOCKETINFO, info.as_mut_ptr().cast(), SIZE as c_int) };
        written == SIZE as c_int && socket(&info).is_some_and(|s| wanted(&s))
    })
}

/// Yalnızca bu kullanıcının süreçlerine bakılır. Tarayıcının ağ süreci değişmediği için önce son bulunan denenir.
fn find(wanted: impl Fn(&Socket) -> bool) -> Option<pid_t> {
    static LAST: AtomicI32 = AtomicI32::new(0);
    // SAFETY: getuid yalnızca numara döndürür; listenin alan boyutu verilir.
    let own: Vec<pid_t> = listed(0, |to, size| unsafe { libc::proc_listpids(PROC_UID_ONLY, libc::getuid(), to, size) });
    let last = LAST.load(Relaxed);
    let first = own.iter().copied().filter(|p| *p == last);
    let pid = first.chain(own.iter().copied()).filter(|p| *p > 0).find(|p| holds(*p, &wanted))?;
    LAST.store(pid, Relaxed);
    Some(pid)
}

fn path(pid: pid_t) -> Option<PathBuf> {
    let mut name = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: alanın boyutu verilir; işlev yazdığı uzunluğu döndürür.
    let length = unsafe { libc::proc_pidpath(pid, name.as_mut_ptr().cast(), name.len() as u32) };
    name.truncate(usize::try_from(length).ok().filter(|n| *n > 0)?);
    Some(std::ffi::OsString::from_vec(name).into())
}

/// Sistem sürecini çalıştıran uygulama. İşlev Apple belgelerinde yoktur; bulunamazsa `None`.
fn owner(pid: pid_t) -> Option<pid_t> {
    // SAFETY: ad NUL ile biter; işlevin türü bütün sürümlerde `pid_t (pid_t)` biçimindedir.
    let found = unsafe {
        let f = libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_get_pid_responsible_for_pid".as_ptr());
        if f.is_null() {
            return None;
        }
        std::mem::transmute::<*mut c_void, unsafe extern "C" fn(pid_t) -> pid_t>(f)(pid)
    };
    (found > 0).then_some(found)
}

fn program(pid: pid_t) -> Option<Program> {
    let found = path(pid)?;
    // /System klasörünü sistem korur: buradaki dosyanın adı değiştirilemez.
    if found.starts_with("/System") && found.file_name().is_some_and(|n| n == WEBKIT) {
        let pid = owner(pid)?;
        return Some(Program { path: path(pid)?, pid });
    }
    Some(Program { path: found, pid })
}

pub fn connected(here: SocketAddr, there: SocketAddr) -> Result<Program, &'static str> {
    find(|s| same(s.local, there) && same(s.remote, here)).and_then(program).ok_or("Bağlanan program belirlenemedi.")
}

fn requirement() -> String {
    let others: String = BROWSERS.iter().map(|(name, team)| format!(
        " or (anchor apple generic and certificate leaf[subject.OU] = \"{team}\" and (identifier \"{name}\" or identifier \"{name}.helper\"))"
    )).collect();
    format!("(anchor apple and identifier \"com.apple.Safari\"){others}")
}

/// Çalışan sürecin imzası sistemden sorulur; dosya adına güvenilmez.
pub fn is_browser(program: &Program) -> bool {
    let mut who = GuestAttributes::new();
    who.set_pid(program.pid);
    requirement()
        .parse::<SecRequirement>()
        .and_then(|r| SecCode::copy_guest_with_attribues(None, &who, Flags::NONE)?.check_validity(Flags::NONE, &r))
        .is_ok()
}

/// İzin dosyanın içeriğine bağlanır.
pub fn publisher(_: &Path) -> Option<String> {
    None
}

pub fn listening(address: SocketAddr) -> Option<PathBuf> {
    let found = find(|s| {
        s.state == LISTENING
            && s.local.port() == address.port()
            && (s.local.ip() == address.ip() || s.local.ip().is_unspecified())
    });
    match found {
        Some(pid) => path(pid),
        // Başka kullanıcının süreci görünmez; kapının dolu olduğu bağlanarak anlaşılır.
        None => std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(200))
            .ok()
            .map(|_| Path::new("başka bir kullanıcı").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_layout() {
        let mut info = [0u8; SIZE];
        assert!(socket(&info).is_none(), "TCP olmayan soket");
        info[KIND..KIND + 4].copy_from_slice(&SOCKINFO_TCP.to_ne_bytes());
        info[VERSION] = IPV4;
        info[LOCAL_PORT..LOCAL_PORT + 2].copy_from_slice(&5975u16.to_be_bytes());
        info[LOCAL + 12..LOCAL + 16].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(socket(&info).unwrap().local, "127.0.0.1:5975".parse().unwrap());
    }

    /// Koşul geçerli yazılmış olmalı ve Apple'ın tarayıcı olmayan bir programını kapsamamalıdır.
    #[test]
    fn signatures() {
        assert!(requirement().parse::<SecRequirement>().is_ok());
        let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let sleep = program(child.id() as pid_t);
        let browser = sleep.as_ref().is_some_and(is_browser);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(sleep.is_some() && !browser);
    }

    /// Kurulu tarayıcıların imzası listedeki takım ve adla eşleşir.
    #[test]
    fn installed_browsers() {
        use core_foundation::url::CFURL;
        use security_framework::os::macos::code_signing::SecStaticCode;
        let rule: SecRequirement = requirement().parse().unwrap();
        for app in ["Safari", "Google Chrome", "Microsoft Edge", "Firefox", "Brave Browser", "Opera", "Vivaldi"] {
            let folder = PathBuf::from(format!("/Applications/{app}.app"));
            if folder.exists() {
                let code = SecStaticCode::from_path(&CFURL::from_path(&folder, true).unwrap(), Flags::NONE).unwrap();
                let light = Flags::DO_NOT_VALIDATE_EXECUTABLE | Flags::DO_NOT_VALIDATE_RESOURCES;
                assert!(code.check_validity(light, &rule).is_ok(), "{app}");
                println!("Tarayıcı imzası tanındı: {app}");
            }
        }
    }
}
