// SPDX-License-Identifier: GPL-3.0-or-later
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=packaging/windows/hokka.ico");
    println!("cargo:rerun-if-changed=packaging/windows/hokka-hazir.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|o| o == "linux") {
        for name in ["hokka", "hokka-hazir"] {
            println!("cargo:rerun-if-changed=packaging/{name}.png");
            tray_icon(name, 32);
            tray_icon(name, 64);
        }
    }
    if std::env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }
    // exe'nin doğrudan bağımlılıkları da yalnızca System32'den yüklensin; exe'nin yanına konan DLL yüklenmez.
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let mut resource = winresource::WindowsResource::new();
    // Sürüm alanları Cargo.toml sürümünden doldurulur.
    resource
        .set_language(0x041F)
        .set("ProductName", "Hokka e-Imza")
        .set("FileDescription", "Hokka e-İmza servisi")
        .set("CompanyName", "Hokka e-İmza (açık kaynak)")
        .set("LegalCopyright", "© 2026 Hokka e-İmza katkıda bulunanları, GPL-3.0-or-later")
        .set("InternalName", "hokka")
        .set("OriginalFilename", "hokka.exe")
        .set_icon("packaging/windows/hokka.ico")
        .set_icon_with_id("packaging/windows/hokka-hazir.ico", "2") // tepsi: kart hazır
        .set_manifest(MANIFEST);
    resource.compile().expect("Windows kaynakları derlenemedi");
}

/// Linux tepsisi ham ARGB ister. Simge derlemede küçültülür, programa PNG çözücü girmez.
fn tray_icon(name: &str, size: usize) {
    let source = &format!("packaging/{name}.png");
    let file = std::io::BufReader::new(std::fs::File::open(source).expect(source));
    let mut reader = png::Decoder::new(file).read_info().expect(source);
    let mut pixels = vec![0; reader.output_buffer_size().expect(source)];
    let info = reader.next_frame(&mut pixels).expect(source);
    let (width, step) = (info.width as usize, info.width as usize / size);
    assert!(
        info.color_type == png::ColorType::Rgba && info.width == info.height && width == step * size,
        "{source}: kare RGBA olmalı"
    );
    let mut out = Vec::with_capacity(size * size * 4);
    for i in 0..size * size {
        let (x0, y0) = (i % size * step, i / size * step);
        // Renkler saydamlıkla ağırlıklanır; yoksa kenarlarda koyu iz kalır.
        let (mut alpha, mut color) = (0u32, [0u32; 3]);
        for p in (0..step * step).map(|k| ((y0 + k / step) * width + x0 + k % step) * 4) {
            let a = pixels[p + 3] as u32;
            alpha += a;
            (0..3).for_each(|c| color[c] += pixels[p + c] as u32 * a);
        }
        out.push((alpha / (step * step) as u32) as u8);
        out.extend(color.map(|c| (c / alpha.max(1)) as u8));
    }
    let folder = std::env::var("OUT_DIR").expect("OUT_DIR");
    std::fs::write(format!("{folder}/{name}-{size}.argb"), out).expect("tepsi simgesi yazılamadı");
}

/// Yönetici izni istenmez.
const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
    <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
  </application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
  </windowsSettings></application>
</assembly>"#;
