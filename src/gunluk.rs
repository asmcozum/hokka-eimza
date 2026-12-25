// SPDX-License-Identifier: GPL-3.0-or-later
//! Tek kayıt dosyası. Boyut veya yaş sınırı aşılınca dosya boşaltılıp baştan başlanır.
//! `open` çağrılmadıkça (terminalden açılış, seçenekli çalışmalar) kayıtlar standart çıktıya gider.
use std::fmt::Arguments;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const EOL: &str = if cfg!(windows) { "\r\n" } else { "\n" };
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_AGE: Duration = Duration::from_secs(30 * 86_400);

static TARGET: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Bundan sonraki kayıtlar bu dosyanın sonuna yazılır.
pub fn open(path: PathBuf) {
    *crate::locked(&TARGET) = Some(path);
}

pub fn path() -> Option<PathBuf> {
    crate::locked(&TARGET).clone()
}

pub fn write(line: Arguments<'_>) {
    let target = crate::locked(&TARGET);
    match target.as_deref() {
        Some(path) => drop(append(path, &format!("{}{line}{EOL}", stamp()), MAX_BYTES, MAX_AGE)),
        None => std::println!("{line}"),
    }
}

/// Dosya her satırda açılır: kullanıcı çalışırken silerse sonraki satırda yeniden oluşur.
fn append(path: &Path, line: &str, max_bytes: u64, max_age: Duration) -> std::io::Result<()> {
    let mut file = options().open(path)?;
    let info = file.metadata()?;
    let old = info.created().ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age > max_age);
    if info.len() > 0 && (old || info.len() + line.len() as u64 > max_bytes) {
        file = restart(file, path)?;
        file.write_all(format!("(Eski kayıtlar silindi.){EOL}").as_bytes())?;
    }
    file.seek(SeekFrom::End(0))?;
    file.write_all(line.as_bytes())
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

#[cfg(windows)]
fn restart(file: File, _: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::FileTimesExt;
    file.set_len(0)?;
    let _ = file.set_times(std::fs::FileTimes::new().set_created(std::time::SystemTime::now()));
    Ok(file)
}

/// Oluşturma zamanı burada değiştirilemez: dosya yeniden oluşturulur.
#[cfg(not(windows))]
fn restart(_: File, path: &Path) -> std::io::Result<File> {
    std::fs::remove_file(path)?;
    options().open(path)
}

#[cfg(windows)]
fn stamp() -> String {
    // SAFETY: yapı sıfırlanmış olarak verilir, işlev yalnızca onu doldurur.
    let t = unsafe {
        let mut t = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
        t
    };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

#[cfg(not(windows))]
fn stamp() -> String {
    // SAFETY: yapı sıfırlanmış olarak verilir, işlev yalnızca onu doldurur.
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        let now = libc::time(std::ptr::null_mut());
        libc::localtime_r(&now, &mut t);
        t
    };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} ", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_under_limit() {
        let path = std::env::temp_dir().join(format!("hokka-gunluk-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        for i in 0..200 {
            append(&path, &format!("satır {i}\r\n"), 500, MAX_AGE).unwrap();
            assert!(std::fs::metadata(&path).unwrap().len() <= 500 + 40);
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("(Eski kayıtlar silindi.)") && text.ends_with("satır 199\r\n"));
        std::fs::remove_file(&path).unwrap();
        append(&path, "silinince yeniden oluşur\r\n", 500, MAX_AGE).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        append(&path, "yeni\r\n", 500, Duration::from_millis(1)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("(Eski kayıtlar silindi.){EOL}yeni\r\n"));
        std::fs::remove_file(&path).unwrap();
    }
}
