// SPDX-License-Identifier: GPL-3.0-or-later
//! Bağlantının öteki ucundaki program. Bu kullanıcının açtığı bilinen tarayıcılar sorulmaz; öteki programlar için
//! kullanıcıya sorulur.
use crate::onay;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::BufRead;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

#[cfg(windows)]
#[path = "karsi_windows.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "karsi_linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "karsi_macos.rs"]
mod platform;

#[cfg(windows)]
pub(crate) use platform::own_user;

/// Aynı satır bu süre içinde yinelenmez.
const QUIET: Duration = Duration::from_secs(60);

fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

/// Dosya değişmedikçe bir kez yapılan denetimin sonucu.
struct Checked<T>(Option<HashMap<PathBuf, (SystemTime, u64, T)>>);

impl<T: Clone> Checked<T> {
    fn get(&mut self, path: &Path, check: impl FnOnce() -> T) -> Option<T> {
        let file = std::fs::metadata(path).ok()?;
        let (time, size) = (file.modified().ok()?, file.len());
        let known = self.0.get_or_insert_default();
        if let Some((t, s, result)) = known.get(path)
            && (*t, *s) == (time, size)
        {
            return Some(result.clone());
        }
        let result = check();
        known.insert(path.into(), (time, size, result.clone()));
        Some(result)
    }
}

/// İznin bağlandığı kimlik: yayımcının geçerli imzası, yoksa dosyanın içeriği.
fn identity(path: &Path) -> Option<String> {
    static KNOWN: Mutex<Checked<Option<String>>> = Mutex::new(Checked(None));
    crate::locked(&KNOWN).get(path, || {
        let mut hash = Sha256::new();
        let kind = match platform::publisher(path) {
            Some(name) => {
                hash.update(name);
                "yayimci"
            }
            None => {
                // Büyük dosya belleğe alınmaz.
                let mut file = std::io::BufReader::with_capacity(256 * 1024, std::fs::File::open(path).ok()?);
                loop {
                    let part = file.fill_buf().ok()?;
                    if part.is_empty() {
                        break;
                    }
                    hash.update(part);
                    let read = part.len();
                    file.consume(read);
                }
                "dosya"
            }
        };
        Some(format!("{kind}:{}", crate::hex(&hash.finalize())))
    })?
}

/// Tanınmayan programın izni; `ask` soru sorulup sorulmayacağını söyler.
fn permitted(path: &Path, ask: impl Fn() -> bool) -> bool {
    let Some(name) = path.to_str().filter(|n| !n.contains(char::is_control)) else { return false };
    identity(path).is_some_and(|id| onay::decide(onay::program(name, &id), false, ask) == Some(true))
}

/// `here`: bağlantının bu programdaki ucu, `there`: karşı uç.
pub fn trusted(here: SocketAddr, there: SocketAddr, ask: impl Fn() -> bool) -> bool {
    let reason = match platform::connected(here, there) {
        Ok(program) if platform::is_browser(&program) || permitted(&program.path, ask) => return true,
        Ok(program) => format!("Tanınmayan program reddedildi: {}", program.path.display()),
        Err(reason) => reason.to_string(),
    };
    static LAST: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    let mut last = crate::locked(&LAST);
    if last.as_ref().is_none_or(|(text, at)| *text != reason || at.elapsed() > QUIET) {
        println!("{reason}");
        *last = Some((reason, Instant::now()));
    }
    false
}

/// Bu adresi dinleyen programın dosya adı.
pub fn listener(address: SocketAddr) -> Option<String> {
    let path: PathBuf = platform::listening(address)?;
    Some(crate::http::clean(&path.file_name()?.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn programs_are_identified() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let (server, there) = listener.accept().unwrap();
        let program = platform::connected(server.local_addr().unwrap(), there).expect("karşı uç bulunur");
        let own = std::env::current_exe().unwrap();
        assert_eq!(program.path.file_name(), own.file_name());
        assert!(!platform::is_browser(&program) && !trusted(address, there, || false), "tarayıcı olmayan program reddedilir");
        assert_eq!(super::listener(address).as_deref(), own.file_name().and_then(|n| n.to_str()));
        drop(client);
        let nobody: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(platform::connected(address, nobody).is_err() && super::listener(nobody).is_none());
    }

    #[test]
    fn identity_follows_content() {
        let file = std::env::temp_dir().join(format!("hokka-kimlik-{}", std::process::id()));
        std::fs::write(&file, "bir").unwrap();
        let first = identity(&file).unwrap();
        assert_eq!(identity(&file).as_ref(), Some(&first));
        std::fs::write(&file, "ikinci").unwrap();
        assert_ne!(identity(&file).unwrap(), first);
        std::fs::remove_file(&file).unwrap();
        assert!(first.starts_with("dosya:") && identity(&file).is_none());
    }
}
