// SPDX-License-Identifier: GPL-3.0-or-later
//! Paketlerin açılmasında ortak olan parçalar.
use std::io::Read;

/// Zip'te adı `name` ile biten ilk sıkıştırılmış dosya.
pub fn entry<'a>(zip: &'a [u8], name: &str) -> Option<impl Read + use<'a>> {
    let number = |at: usize, size: usize| zip.get(at..at + size).map(|b| b.iter().rev().fold(0, |n, &x| n << 8 | x as usize));
    let mut at = 0;
    loop {
        if zip.get(at..at + 4)? != b"PK\x03\x04" {
            return None;
        }
        let (method, packed) = (number(at + 8, 2)?, number(at + 18, 4)?);
        let found = zip.get(at + 30..at + 30 + number(at + 26, 2)?)?;
        let start = at + 30 + found.len() + number(at + 28, 2)?;
        let data = zip.get(start..start.checked_add(packed)?)?;
        if found.ends_with(name.as_bytes()) && method == 8 {
            return Some(flate2::read::DeflateDecoder::new(data));
        }
        at = start + packed;
    }
}

#[cfg(unix)]
pub fn skip(from: &mut impl Read, size: u64) -> Option<()> {
    (std::io::copy(&mut from.take(size), &mut std::io::sink()).ok()? == size).then_some(())
}

#[cfg(test)]
pub fn sample(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    for (name, data) in files {
        let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        packed.write_all(data).unwrap();
        let packed = packed.finish().unwrap();
        let (method, packed) = if name.ends_with('/') { (0u16, &[][..]) } else { (8, &packed[..]) };
        let mut head = b"PK\x03\x04".to_vec();
        head.resize(30, 0);
        head[8..10].copy_from_slice(&method.to_le_bytes());
        head[18..22].copy_from_slice(&(packed.len() as u32).to_le_bytes());
        head[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend([&head[..], name.as_bytes(), packed].concat());
    }
    out
}
