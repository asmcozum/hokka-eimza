// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows bağlantı tablosu, sürecin sahibi ve dosyasının imzası.
use super::{Checked, same};
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_CONNECTIONS,
    TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

/// (dosya adı, imzasındaki yayımcı).
const BROWSERS: &[(&str, &str)] = &[
    ("chrome.exe", "Google LLC"),
    ("msedge.exe", "Microsoft Corporation"),
    ("firefox.exe", "Mozilla Corporation"),
    ("brave.exe", "Brave Software"),
    ("opera.exe", "Opera Norway"),
    ("vivaldi.exe", "Vivaldi Technologies"),
];
/// Programların içindeki sayfaları gösteren Edge bileşeni; her program kullanabildiği için onu açan programa bakılır.
const WEBVIEW: (&str, &str) = ("msedgewebview2.exe", "Microsoft Corporation");
/// Sorulmadan tanınan öteki programlar: aile hekimliği programı (AHBS). Kurulduğu klasöre herkes yazabildiği için yoluna
/// değil imzasına bakılır.
const PROGRAMS: &[(&str, &str)] = &[("sbahbs.exe", "T.C. Sağlık Bakanlığı"), ("sbahbsbrowser.exe", "T.C. Sağlık Bakanlığı")];
const SYSTEM: &str = "S-1-5-18";

pub struct Program {
    pub path: PathBuf,
}

/// (yerel uç, karşı uç, süreç numarası).
type Row = (SocketAddr, SocketAddr, u32);

fn port(network: u32) -> u16 {
    u16::from_be(network as u16)
}

/// `T` satır türüdür; tablo, satır sayısıyla başlar.
unsafe fn table<T: Copy>(family: u16, class: TCP_TABLE_CLASS, convert: impl Fn(T) -> Row) -> Vec<Row> {
    let mut size = 32 * 1024u32;
    for _ in 0..4 {
        let mut buffer = vec![0u32; size as usize / 4 + 1];
        // SAFETY: alanın boyutu verilir; yetmezse işlev gereken boyutu yazar ve yeniden denenir.
        let code = unsafe { GetExtendedTcpTable(buffer.as_mut_ptr().cast(), &mut size, 0, family as u32, class, 0) };
        if code == 0 {
            let first = buffer[1..].as_ptr().cast::<T>();
            let room = (buffer.len() - 1) * 4 / size_of::<T>();
            // SAFETY: satırlar 4 bayt hizalıdır ve sayı alanın boyutunu aşamaz.
            return (0..(buffer[0] as usize).min(room)).map(|i| convert(unsafe { first.add(i).read() })).collect();
        }
        size += 8 * 1024;
    }
    Vec::new()
}

fn rows(v6: bool, class: TCP_TABLE_CLASS) -> Vec<Row> {
    let four = |ip: u32, p: u32| SocketAddr::from((Ipv4Addr::from(ip.to_ne_bytes()), port(p)));
    let six = |ip: [u8; 16], p: u32| SocketAddr::from((Ipv6Addr::from(ip), port(p)));
    // SAFETY: satır türleri istenen aile ve sınıfın belgelenmiş türleridir.
    unsafe {
        if v6 {
            table(AF_INET6, class, |r: MIB_TCP6ROW_OWNER_PID| {
                (six(r.ucLocalAddr, r.dwLocalPort), six(r.ucRemoteAddr, r.dwRemotePort), r.dwOwningPid)
            })
        } else {
            table(AF_INET, class, |r: MIB_TCPROW_OWNER_PID| {
                (four(r.dwLocalAddr, r.dwLocalPort), four(r.dwRemoteAddr, r.dwRemotePort), r.dwOwningPid)
            })
        }
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: tutamaç bu yapıya aittir ve bir kez bırakılır.
        unsafe { CloseHandle(self.0) };
    }
}

/// Sürecin kullanıcısı (S-1-5-…).
fn user(process: HANDLE) -> Option<String> {
    // SAFETY: tutamaçlar geçerlidir; alan TOKEN_USER için hizalı ve yeterince büyüktür, metin LocalFree ile bırakılır.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let token = Handle(token);
        let (mut buffer, mut size) = ([0u64; 32], 0);
        if GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast::<c_void>(), size_of_val(&buffer) as u32, &mut size)
            == 0
        {
            return None;
        }
        let mut text = null_mut();
        if ConvertSidToStringSidW((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text) == 0 {
            return None;
        }
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Some(sid)
    }
}

pub fn own_user() -> Option<String> {
    // SAFETY: geçerli sürecin sözde tutamacı her zaman geçerlidir.
    user(unsafe { GetCurrentProcess() })
}

fn open(pid: u32) -> Option<Handle> {
    // SAFETY: dönen tutamaç boş değilse sahiplenilir.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!handle.is_null()).then_some(Handle(handle))
}

fn image(process: &Handle) -> Option<PathBuf> {
    let mut name = vec![0u16; 32 * 1024];
    let mut length = name.len() as u32;
    // SAFETY: alanın uzunluğu verilir; işlev yazdığı uzunluğu bildirir.
    let done = unsafe { QueryFullProcessImageNameW(process.0, 0, name.as_mut_ptr(), &mut length) } != 0;
    done.then(|| std::ffi::OsString::from_wide(&name[..length as usize]).into())
}

/// Süreci açan süreç. Numarası sonradan başka programa verilmişse (açtığından yeniyse) `None`.
fn parent(pid: u32, process: &Handle) -> Option<(u32, Handle)> {
    // SAFETY: yapının boyutu verilir; görüntünün tutamacı bırakılır.
    let above = unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if list == INVALID_HANDLE_VALUE {
            return None;
        }
        let list = Handle(list);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(list.0, &mut entry);
        while more != 0 && entry.th32ProcessID != pid {
            more = Process32NextW(list.0, &mut entry);
        }
        (more != 0).then_some(entry.th32ParentProcessID)?
    };
    let found = open(above)?;
    (started(&found)? <= started(process)?).then_some((above, found))
}

fn started(process: &Handle) -> Option<u64> {
    let mut times = [FILETIME::default(); 4];
    let [created, ended, kernel, user] = &mut times;
    // SAFETY: tutamaç geçerlidir ve dört alan da yazılabilir.
    let done = unsafe { GetProcessTimes(process.0, created, ended, kernel, user) } != 0;
    done.then_some((created.dwHighDateTime as u64) << 32 | created.dwLowDateTime as u64)
}

pub fn connected(here: SocketAddr, there: SocketAddr) -> Result<Program, &'static str> {
    const UNKNOWN: &str = "Bağlanan program belirlenemedi.";
    let mut pid = rows(there.is_ipv6(), TCP_TABLE_OWNER_PID_CONNECTIONS)
        .into_iter()
        .find(|r| same(r.0, there) && same(r.1, here))
        .ok_or(UNKNOWN)?
        .2;
    let mut process = open(pid).ok_or(UNKNOWN)?;
    // WebView2'nin ağ süreci, ana süreci ve onu açan program.
    for _ in 0..4 {
        let owner = user(process.0);
        if owner.is_none() || owner != own_user() && owner.as_deref() != Some(SYSTEM) {
            return Err("Başka bir kullanıcının programı reddedildi.");
        }
        let path = image(&process).ok_or(UNKNOWN)?;
        if !is_signed(&path, &[WEBVIEW]) {
            return Ok(Program { path });
        }
        (pid, process) = parent(pid, &process).ok_or("WebView2'yi açan program belirlenemedi.")?;
    }
    Err(UNKNOWN)
}

fn signed_by(path: &Path, publisher: &str) -> bool {
    crate::driver::signer(path).is_some_and(|s| is_from(&s, publisher))
}

/// Sertifika konusundaki kuruluş adı bu yayımcının mı.
fn is_from(subject: &str, publisher: &str) -> bool {
    subject.contains(&format!("O={publisher}")) || subject.contains(&format!("O=\"{publisher}"))
}

/// Bilinen ada ve o programın yayımcısının imzasına bakılır.
fn is_signed(path: &Path, programs: &[(&str, &str)]) -> bool {
    static KNOWN: Mutex<Checked<bool>> = Mutex::new(Checked(None));
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let Some((_, publisher)) = programs.iter().find(|(n, _)| *n == name) else { return false };
    crate::locked(&KNOWN).get(path, || signed_by(path, publisher)).unwrap_or(false)
}

/// Sorulmadan tanınan program mı.
pub fn is_browser(program: &Program) -> bool {
    is_signed(&program.path, BROWSERS) || is_signed(&program.path, PROGRAMS)
}

/// Geçerli imzayı atan.
pub fn publisher(path: &Path) -> Option<String> {
    crate::driver::signer(path)
}

pub fn listening(address: SocketAddr) -> Option<PathBuf> {
    let pid = rows(address.is_ipv6(), TCP_TABLE_OWNER_PID_LISTENER)
        .into_iter()
        .find(|r| r.0.port() == address.port() && (r.0.ip() == address.ip() || r.0.ip().is_unspecified()))?
        .2;
    open(pid).and_then(|p| image(&p)).or_else(|| Some("başka bir kullanıcı".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ad yetmez: imzasız ya da başka yayımcının imzaladığı aynı adlı dosya tanınmaz.
    #[test]
    fn name_alone_is_not_enough() {
        let folder = std::env::temp_dir().join(format!("hokka-ad-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let edge = Path::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        for (name, _) in PROGRAMS {
            let path = folder.join(name);
            std::fs::write(&path, "x").unwrap();
            assert!(!is_browser(&Program { path: path.clone() }), "imzasız {name}");
            if edge.exists() {
                std::fs::copy(edge, &path).unwrap();
                assert!(publisher(&path).is_some() && !is_browser(&Program { path }), "başka yayımcı {name}");
            }
        }
        std::fs::remove_dir_all(&folder).unwrap();
        let subject = "C=TR, S=Ankara, L=Çankaya, O=T.C. Sağlık Bakanlığı, CN=T.C. Sağlık Bakanlığı";
        assert!(is_from(subject, PROGRAMS[0].1) && !is_from("C=TR, O=Başka, CN=T.C. Sağlık Bakanlığı", PROGRAMS[0].1));
    }
}
