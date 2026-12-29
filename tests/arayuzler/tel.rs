// SPDX-License-Identifier: GPL-3.0-or-later
//! Bellekteki bağlantı ve WebSocket çerçeveleri.

pub struct Wire(pub std::io::Cursor<Vec<u8>>, pub Vec<u8>);

impl std::io::Read for Wire {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(b)
    }
}

impl std::io::Write for Wire {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn frame(text: &str) -> Vec<u8> {
    let mut out = vec![0x81];
    if text.len() < 126 {
        out.push(0x80 | text.len() as u8);
    } else {
        out.push(0x80 | 126);
        out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(text.as_bytes());
    out
}

pub fn replies(mut data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while data.len() >= 2 {
        let (mut len, mut head) = (data[1] as usize, 2);
        if len == 126 {
            len = u16::from_be_bytes([data[2], data[3]]) as usize;
            head = 4;
        }
        out.push(String::from_utf8_lossy(&data[head..head + len]).into_owned());
        data = &data[head + len..];
    }
    out
}
