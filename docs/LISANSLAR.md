# Lisanslar

## Hokka

Bu depodaki kod, betikler, belgeler ve simgeler **GNU Genel Kamu Lisansı 3 veya sonrası (GPL-3.0-or-later)** ile lisanslanır:
[LICENSE](../LICENSE). Hokka'yı kullanabilir, değiştirebilir ve dağıtabilirsiniz; dağıttığınız sürümün kaynak kodunu da aynı lisansla
vermeniz gerekir. Hokka, yasaların izin verdiği ölçüde **garantisiz** sunulur (LICENSE, madde 15 ve 16).

Kapalı kaynaklı kart sürücüleriyle birlikte kullanılıp dağıtılabilmesi için GPL'nin 7. maddesine göre bir
[ek izin](../LICENSE-EXCEPTION) verilir. Bu izin yalnızca PKCS#11 arayüzüyle erişilen sürücüyü kapsar.

## Programa giren kitaplıklar

Kitaplıklar kendi lisanslarında kalır; hepsi GPL-3.0 ile uyumludur. Bütün listeyi ve lisans metinlerini paketlerdeki
`THIRD-PARTY-LICENSES.txt` içerir.

| Lisans | Başlıca kitaplıklar | Sistem |
|---|---|---|
| MIT veya Apache-2.0 | `base64`, `serde_json`, `sha2`, `x509-parser`, `zeroize`, Rust standart kitaplığı | hepsi |
| | `windows`, `windows-sys` | Windows |
| | `rcgen`, `time`, `libc` | Linux, macOS |
| | `flate2` | Linux |
| | `security-framework`, `core-foundation`, `objc2-app-kit` | macOS |
| MIT | `schannel` | Windows |
| | `pcsc` | Linux, macOS |
| | `zbus` | Linux |
| | `objc2`, `objc2-foundation` | macOS |
| Apache-2.0 | `cryptoki`, `cryptoki-sys` | hepsi |
| ISC | `libloading` | hepsi |
| | `rustls-webpki`, `untrusted` | Linux, macOS |
| Apache-2.0, ISC veya MIT | `rustls`, `rustls-native-certs` | Linux, macOS |
| Apache-2.0 ve ISC | `ring` | Linux, macOS |
| BSD-3-Clause | `subtle` | Linux, macOS |
| Unlicense | `ksni` | Linux |

## Ayrı yazılımlar

- **AKİS sürücüsü** kapalı kaynaklıdır ve TÜBİTAK'ın kendi koşullarına tabidir. Hokka paketlerinde bulunmaz.
- **Windows kurulum dosyası** [Inno Setup](https://jrsoftware.org/files/is/license.txt) ile hazırlanır ve onun kurulum modülünü içerir.
- **Linux paketleri** `pcsc-lite`, `ccid`, NSS araçları, `libnotify` ve `xdg-utils` paketlerini sistemden ister; bunlar Hokka ile dağıtılmaz.

Kurum ve ürün adları yalnızca uyumluluğu belirtmek için geçer; hakları sahiplerine aittir.
