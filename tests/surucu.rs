// SPDX-License-Identifier: GPL-3.0-or-later
//! TÜBİTAK'ın paketi hâlâ yerinde ve bu sistemde çalışıyor mu. İnternet gerekir; haftalık denetimde çalışır.
use hokka::{driver::download, pkcs11::Pkcs11Card};

#[test]
#[ignore = "resmî paketi indirir"]
fn official_package_works() {
    let home = std::env::temp_dir().join(format!("hokka-resmi-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    // SAFETY: bu dosyada tek deneme vardır, başka iş parçacığı ortamı okumaz.
    unsafe {
        for name in ["HOME", "USERPROFILE", "LOCALAPPDATA", "XDG_DATA_HOME"] {
            std::env::set_var(name, &home);
        }
    }
    download::install().unwrap();
    let (path, file) = download::open_downloaded().expect("indirilen sürücü doğrulanır");
    drop(Pkcs11Card::new(path, Some(file)).expect("sürücü yüklenir"));
    // Windows'ta sürücü ortam değişkenine bakmaz, gerçek kullanıcı klasörünü kullanır.
    if cfg!(unix) {
        assert!(home.join("Akisp11/AkisLog").is_dir(), "sürücünün klasörü");
    }
    #[cfg(target_os = "macos")]
    assert_ne!(
        std::os::macos::fs::MetadataExt::st_flags(&home.join("Akisp11").metadata().unwrap()) & libc::UF_HIDDEN,
        0,
        "gizli"
    );
    #[cfg(windows)]
    assert_ne!(std::os::windows::fs::MetadataExt::file_attributes(&home.join("Akisp11").metadata().unwrap()) & 2, 0, "gizli");
}
