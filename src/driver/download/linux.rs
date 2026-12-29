// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux paketi: zip içinde deb (ar), onun içinde data.tar.gz.
use super::zip::{self, skip};
use super::{Contents, LIBRARY_LIMIT, read_verified};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const PATH: &str = "/wp-content/uploads/sites/33/2026/10/Akia_linux_6_8_13.deb_.zip";
pub const SIZE: u64 = 65_670_047;
pub const HASH: &str = "74a0cbcbe6d6bcdfabcb62a25cb4e8f291ba44d986cc8c5734a4e3d3245992a5";
pub const LIBRARY: &str = "/libakisp11.so";
pub const LIBRARY_HASH: &str = "6669ba29dfed14d14b04dcf63adc20f0455e6c7b77985e36ddf19b7957076579";
/// İndirilen sürücünün dosya adı: baş ve son, arasında sürüm.
pub const FILE: (&str, &str) = ("libakisp11", ".so");

pub fn extract(archive: &[u8]) -> Option<Contents> {
    from_deb(zip::entry(archive, ".deb")?).map(|library| Contents { library })
}

fn from_deb(mut deb: impl Read) -> Option<Vec<u8>> {
    let mut magic = [0; 8];
    deb.read_exact(&mut magic).ok()?;
    if &magic != b"!<arch>\n" {
        return None;
    }
    loop {
        let mut head = [0; 60];
        deb.read_exact(&mut head).ok()?;
        let size: u64 = std::str::from_utf8(&head[48..58]).ok()?.trim().parse().ok()?;
        if head.starts_with(b"data.tar.gz") {
            return from_tar(flate2::read::GzDecoder::new(deb.take(size)));
        }
        skip(&mut deb, size.checked_add(size % 2)?)?;
    }
}

fn from_tar(mut tar: impl Read) -> Option<Vec<u8>> {
    loop {
        let mut head = [0; 512];
        tar.read_exact(&mut head).ok()?;
        let digits = |c: &u8| !matches!(c, 0 | b' ');
        let size: Vec<u8> = head[124..136].iter().copied().filter(digits).collect();
        let size = u64::from_str_radix(std::str::from_utf8(&size).ok()?, 8).ok()?;
        let name = head[..100].split(|&b| b == 0).next()?;
        if name.ends_with(LIBRARY.as_bytes()) && matches!(head[156], 0 | b'0') && size <= LIBRARY_LIMIT {
            let mut out = Vec::new();
            tar.take(size).read_to_end(&mut out).ok()?;
            return (out.len() as u64 == size).then_some(out);
        }
        skip(&mut tar, size.checked_next_multiple_of(512)?)?;
    }
}

/// Doğrulanan içerik, yazmaya kapatılmış bellek dosyasından açılır.
pub fn open(path: &Path) -> Result<(PathBuf, File), String> {
    let library = read_verified(&mut File::open(path).map_err(|e| e.to_string())?)?;
    sealed(&library).map_err(|e| format!("Sürücü belleğe alınamadı: {}", e.kind()))
}

fn sealed(data: &[u8]) -> std::io::Result<(PathBuf, File)> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let create = |flags| {
        // SAFETY: ad NUL ile biter; dönen tutamaç yalnızca başarılıysa sahiplenilir.
        let fd = unsafe { libc::memfd_create(c"akisp11".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | flags) };
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { File::from_raw_fd(fd) }) }
    };
    // MFD_EXEC eski çekirdeklerde yoktur.
    let mut file = create(libc::MFD_EXEC).or_else(|_| create(0))?;
    file.write_all(data)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: tutamaç açık; işlev yalnızca mühürleri ekler.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((format!("/proc/self/fd/{}", file.as_raw_fd()).into(), file))
}

#[cfg(test)]
pub fn sample(library: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let tar = |name: &str, data: &[u8]| {
        let mut head = [0u8; 512];
        head[..name.len()].copy_from_slice(name.as_bytes());
        head[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        head[156] = b'0';
        let mut out = [&head[..], data].concat();
        out.resize(out.len().next_multiple_of(512), 0);
        out
    };
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&[tar("opt/deneme/once", &[7; 700]), tar("opt/deneme/libakisp11.so", library)].concat()).unwrap();
    let mut deb = b"!<arch>\n".to_vec();
    for (name, data) in [("debian-binary", b"2.0".to_vec()), ("data.tar.gz", gz.finish().unwrap())] {
        deb.extend(format!("{name:<48}{:<10}`\n", data.len()).bytes());
        deb.extend(&data);
        deb.extend(vec![b'\n'; data.len() % 2]);
    }
    zip::sample(&[("a.deb/", b""), ("a.deb/a.deb", &deb)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_copy_cannot_be_changed() {
        let (path, mut file) = sealed(b"kitaplik").unwrap();
        assert!(file.write_all(b"degistir").is_err(), "mühürlü");
        assert!(std::fs::OpenOptions::new().write(true).open(&path).and_then(|mut f| f.write_all(b"x")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"kitaplik");
    }
}
