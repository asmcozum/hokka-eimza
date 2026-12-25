// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS paketi: zip içinde pkg (xar), onun içinde gzip'li cpio.
use super::zip::{self, skip};
use super::{Contents, LIBRARY_LIMIT, read_verified};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Kitaplık iki mimariyi de içerir; Intel Mac'lerde de bu paket kullanılır.
pub const PATH: &str = "/wp-content/uploads/sites/33/2026/11/Akia_macos_arm_6.8.13.pkg_.zip";
pub const SIZE: u64 = 57_380_608;
pub const HASH: &str = "d35cbe5498650722ec17f4f2696ce03436b9d364eff00e69ae6fb6667fde7d3a";
pub const LIBRARY: &str = "/libakisp11.dylib";
pub const LIBRARY_HASH: &str = "40ae3d325c3166ceec1e91ea613d7b32b4fef6f37928435110795459adef0bbe";
/// İndirilen sürücünün dosya adı: baş ve son, arasında sürüm.
pub const FILE: (&str, &str) = ("libakisp11", ".dylib");

pub fn extract(archive: &[u8]) -> Option<Contents> {
    from_pkg(zip::entry(archive, ".pkg")?).map(|library| Contents { library, settings: Vec::new() })
}

/// Pkg (xar): başlık, sıkıştırılmış dosya listesi, sonra dosyalar. Payload, gzip'li cpio arşividir.
fn from_pkg(mut pkg: impl Read) -> Option<Vec<u8>> {
    let mut head = [0; 28];
    pkg.read_exact(&mut head).ok()?;
    if !head.starts_with(b"xar!") {
        return None;
    }
    skip(&mut pkg, u64::from(u16::from_be_bytes([head[4], head[5]])).checked_sub(head.len() as u64)?)?;
    let mut list = flate2::read::ZlibDecoder::new((&mut pkg).take(u64::from_be_bytes(head[8..16].try_into().ok()?)));
    let mut text = String::new();
    (&mut list).take(LIBRARY_LIMIT).read_to_string(&mut text).ok()?;
    std::io::copy(list.get_mut(), &mut std::io::sink()).ok()?;
    let payload = text.split("<file ").find(|f| f.contains("<name>Payload</name>"))?;
    let offset = payload.split_once("<offset>")?.1.split_once('<')?.0.parse().ok()?;
    skip(&mut pkg, offset)?;
    from_cpio(flate2::read::GzDecoder::new(pkg))
}

fn from_cpio(mut cpio: impl Read) -> Option<Vec<u8>> {
    loop {
        let mut head = [0; 76];
        cpio.read_exact(&mut head).ok()?;
        if !head.starts_with(b"070707") {
            return None;
        }
        let number = |at: usize, size: usize| u64::from_str_radix(std::str::from_utf8(&head[at..at + size]).ok()?, 8).ok();
        let mut name = vec![0; number(59, 6)? as usize];
        cpio.read_exact(&mut name).ok()?;
        let size = number(65, 11)?;
        // Aynı klasördeki "._" dosyaları kitaplığın kendisi değildir; ad "/" ile birlikte aranır.
        if name.strip_suffix(b"\0")?.ends_with(LIBRARY.as_bytes()) && size <= LIBRARY_LIMIT {
            let mut out = Vec::new();
            cpio.take(size).read_to_end(&mut out).ok()?;
            return (out.len() as u64 == size).then_some(out);
        }
        skip(&mut cpio, size)?;
    }
}

pub fn open(path: &Path) -> Result<(PathBuf, File), String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    read_verified(&mut file)?;
    Ok((path.into(), file))
}

/// Klasörü Finder'da gizler.
pub fn hide(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(folder.as_os_str().as_bytes())?;
    // SAFETY: yol NUL ile biter.
    unsafe { libc::chflags(path.as_ptr(), libc::UF_HIDDEN) };
    Ok(())
}

#[cfg(test)]
pub fn sample(library: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut cpio = Vec::new();
    for (name, data) in
        [("./usr", &b""[..]), ("./usr/local/lib/._libakisp11.dylib", b"ek"), ("./usr/local/lib/libakisp11.dylib", library)]
    {
        cpio.extend(format!("070707{:053o}{:06o}{:011o}{name}\0", 0, name.len() + 1, data.len()).bytes());
        cpio.extend(data);
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&cpio).unwrap();
    let mut list = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    list.write_all(
        b"<xar><file id=\"1\"><name>Bom</name><data><offset>0</offset></data></file>\
                     <file id=\"2\"><data><offset>3</offset></data><name>Payload</name></file></xar>",
    )
    .unwrap();
    let list = list.finish().unwrap();
    let mut pkg =
        [&b"xar!"[..], &28u16.to_be_bytes(), &1u16.to_be_bytes(), &(list.len() as u64).to_be_bytes(), &[0; 12]].concat();
    pkg.extend([&list[..], b"bom", &gz.finish().unwrap()].concat());
    zip::sample(&[("a.pkg", &pkg)])
}
