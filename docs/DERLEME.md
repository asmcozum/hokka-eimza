# Derleme

[Rust](https://rustup.rs) ve şunlar gerekir:

- **Windows:** Visual Studio C++ derleme araçları
- **Debian, Ubuntu, Pardus:** `gcc pkg-config libpcsclite-dev libnss3-tools`
- **Arch:** `base-devel pcsclite ccid nss`
- **macOS:** Xcode komut satırı araçları

```sh
cargo build --release    # target/release/hokka
```

## Denetimler

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                                             # kart gerekmez
sh scripts/uctan-uca.sh target/release/hokka           # Linux
node scripts/lisanslar.js x86_64-pc-windows-msvc       # kitaplık lisansları
node scripts/surucu-denetimi.js                        # yeni AKİS sürücüsü var mı
cargo test --test surucu -- --ignored                  # resmî sürücü paketini indirip dener
```

Windows'ta `create_and_delete` testi kişisel sertifika deponuzda geçici bir sertifika oluşturup siler. Atlamak için:
`cargo test -- --skip create_and_delete`
