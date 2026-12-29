// SPDX-License-Identifier: GPL-3.0-or-later
//! Çekirdeğin bağlantı tablosu ve /proc.
use super::same;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// Dosya adı bunlardan biri olmalı ve dosyayı yalnızca root değiştirebilmelidir (paketten kurulmuş tarayıcı).
const BROWSERS: &[&str] = &[
    "chrome",
    "chromium",
    "chromium-browser",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "msedge",
    "brave",
    "opera",
    "vivaldi-bin",
    "librewolf",
    "waterfox",
];
const LISTENING: &str = "0A";

pub struct Program {
    pub path: PathBuf,
    protected: bool,
}

struct Row {
    local: SocketAddr,
    remote: SocketAddr,
    state: String,
    user: u32,
    socket: u64,
}

/// "0100007F:1757": adres 32 bitlik sözcükler halinde makine sırasıyla, kapı onaltılıktır.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let words: Option<Vec<u8>> = (0..ip.len() / 8)
        .map(|i| u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_ne_bytes))
        .collect::<Option<Vec<_>>>()
        .map(|w| w.concat());
    let ip = match words?.as_slice() {
        b if b.len() == 4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?)),
        b => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?)),
    };
    Some(SocketAddr::new(ip.to_canonical(), u16::from_str_radix(port, 16).ok()?))
}

fn row(line: &str) -> Option<Row> {
    let f: Vec<&str> = line.split_whitespace().collect();
    Some(Row {
        local: address(f.get(1)?)?,
        remote: address(f.get(2)?)?,
        state: f.get(3)?.to_string(),
        user: f.get(7)?.parse().ok()?,
        socket: f.get(9)?.parse().ok()?,
    })
}

fn find(wanted: impl Fn(&Row) -> bool) -> Option<Row> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|t| std::fs::read_to_string(t).ok())
        .find_map(|t| t.lines().skip(1).filter_map(row).find(&wanted))
}

/// Soketi açık tutan süreç. Tarayıcının ağ süreci değişmediği için önce son bulunana bakılır.
fn holder(socket: u64) -> Option<u32> {
    static LAST: AtomicU32 = AtomicU32::new(0);
    let link = PathBuf::from(format!("socket:[{socket}]"));
    let holds = |pid: &u32| {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .is_ok_and(|d| d.flatten().any(|f| std::fs::read_link(f.path()).is_ok_and(|l| l == link)))
    };
    let all = std::fs::read_dir("/proc").ok()?.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok());
    let pid = Some(LAST.load(Relaxed)).filter(|p| *p != 0).into_iter().chain(all).find(holds)?;
    LAST.store(pid, Relaxed);
    Some(pid)
}

fn program(pid: u32) -> Option<Program> {
    let link = format!("/proc/{pid}/exe");
    let file = std::fs::metadata(&link).ok()?;
    let path = std::fs::read_link(&link).ok()?;
    // Tarayıcı açıkken güncellenirse eski dosya silinmiş görünür.
    let path = path.to_str().and_then(|p| p.strip_suffix(" (deleted)")).map(PathBuf::from).unwrap_or(path);
    Some(Program { path, protected: file.uid() == 0 && file.mode() & 0o022 == 0 })
}

pub fn connected(here: SocketAddr, there: SocketAddr) -> Result<Program, &'static str> {
    let row = find(|r| same(r.local, there) && same(r.remote, here)).ok_or("Bağlanan program belirlenemedi.")?;
    // SAFETY: yalnızca kullanıcı numarasını döndürür.
    if row.user != unsafe { libc::getuid() } {
        return Err("Başka bir kullanıcının programı reddedildi.");
    }
    holder(row.socket).and_then(program).ok_or("Bağlanan program belirlenemedi.")
}

pub fn is_browser(program: &Program) -> bool {
    program.protected && program.path.file_name().and_then(|n| n.to_str()).is_some_and(|n| BROWSERS.contains(&n))
}

/// İzin dosyanın içeriğine bağlanır.
pub fn publisher(_: &Path) -> Option<String> {
    None
}

pub fn listening(address: SocketAddr) -> Option<PathBuf> {
    let row = find(|r| {
        r.state == LISTENING
            && r.local.port() == address.port()
            && (r.local.ip() == address.ip() || r.local.ip().is_unspecified())
    })?;
    holder(row.socket).and_then(program).map(|p| p.path).or_else(|| Some(Path::new("başka bir kullanıcı").into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn addresses() {
        #[cfg(target_endian = "little")]
        for (text, expected) in [
            ("0100007F:1757", "127.0.0.1:5975"),
            ("00000000000000000000000001000000:2329", "[::1]:9001"),
            ("0000000000000000FFFF00000100007F:3A66", "127.0.0.1:14950"),
        ] {
            assert_eq!(super::address(text), Some(expected.parse().unwrap()));
        }
        assert!(super::address("x").is_none() && super::row("").is_none());
    }
}
