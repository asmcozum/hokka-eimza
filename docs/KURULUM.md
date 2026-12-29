# Kurulum

Yalnızca AKİS kartları desteklenir. AKİS sürücüsü kurulu değilse
[Hokka indirir](#kart-sürücüsü).

Paketler [sürümler sayfasındadır](https://github.com/asmcozum/hokka-eimza/releases):

| Sistem | Dosya | Kurulum |
|---|---|---|
| Windows 10/11 x64 | `…-windows-x64-kurulum.exe` | Çalıştırın, sertifika sorusuna **Evet** deyin |
| Windows taşınabilir | `…-windows-x64.zip` | Açın, `hokka.exe --kur` çalıştırıp **Evet** deyin, sonra `hokka.exe`'yi başlatın |
| Debian, Ubuntu, Pardus x64 | `…-linux-x64.deb` | `sudo apt install ./hokka-*.deb` |
| Fedora ve benzeri x64 | `…-linux-x64.rpm` | `sudo dnf install ./hokka-*.rpm` |
| Arch ve türevleri x64 | `hokka-…-x86_64.pkg.tar.zst` | `sudo pacman -U ./hokka-*.pkg.tar.zst` |
| macOS 11 ve sonrası | `…-macos-universal.tar.gz` | Açıp `./kur.sh` çalıştırın |

**Linux:**

- Paket, kart servisi (`pcscd`) gibi gereksinimleri birlikte kurar. Servis kapalıysa: `sudo systemctl enable --now pcscd.socket`
- Kurulumdan sonra uygulama menüsünden **Hokka e-İmza**'yı açın; açık tarayıcıyı kapatıp açın. Sonraki oturumlarda Hokka kendiliğinden başlar.
- KDE, XFCE ve Cinnamon simgeyi doğrudan gösterir; GNOME'da AppIndicator eklentisi gerekir.

**macOS:** Betik **Hokka** uygulamasını *Uygulamalar* klasörüne koyar ve başlatır; **Çıkış** dedikten sonra oradan yeniden açabilirsiniz. Paket Apple onaylı (notarized) değildir; ilk açılışta engellenirse
Sistem Ayarları > Gizlilik ve Güvenlik bölümünden izin verin.

## Tarayıcılar

Şu tarayıcılar için onay istenmez:

- **Windows:** Chrome, Edge, Firefox, Brave, Opera, Vivaldi
- **Linux:** paket yöneticisiyle kurulmuş Chrome, Chromium, Firefox, Edge, Brave, Opera, Vivaldi, LibreWolf, Waterfox
- **macOS:** Safari, Chrome, Edge, Firefox, Brave, Opera, Vivaldi

Başka bir tarayıcı veya masaüstü programı kartınıza ilk kez erişmek isteyince **Onayla / Reddet** sorusu çıkar. Sayfaları Windows'un
WebView2 bileşeniyle açan programlar kendi adlarıyla sorulur. Yanıtınız saklanır; menüdeki **Programlar** bölümünden
değiştirebilirsiniz. Program dosyası değişirse yeniden sorulur; Windows'ta yayımcı imzası geçerli programlar güncellenince sorulmaz.

Windows'ta T.C. Sağlık Bakanlığı imzalı AHBS (`SBAHBS.exe`, `SBAhbsBrowser.exe`) için de onay istenmez. İzin verdiğiniz program, izinli siteler adına kartınıza erişebilir;
**yalnızca kendi kurduğunuz ve güvendiğiniz programa izin verin.**

## Dosyayı doğrulama

<table><tr><td>

### ⚠️ UYARI: YALNIZCA BU GITHUB SAYFASINDAN İNDİRİN

**Windows dosyaları dijital olarak imzalı değildir;** "bilinmeyen yayımcı" uyarısı görüntülenebilir.

</td></tr></table>

Dosyanın bu depodaki koddan GitHub üzerinde derlendiğini doğrulamak için:

```sh
gh attestation verify <dosya> --repo asmcozum/hokka-eimza
```

Ya da özetini sürüm sayfasındaki `SHA256SUMS` ile karşılaştırın: `Get-FileHash <dosya>` (Windows), `sha256sum <dosya>` (Linux),
`shasum -a 256 <dosya>` (macOS).

## Sistemde ne değişir?

Hokka yönetici izni olmadan çalışır. `hosts` dosyası ve güvenlik duvarı değiştirilmez.

### Yerel sertifika

Siteler bu bilgisayardaki servise şifreli bağlandığı için bilgisayarınızda `hokka-yerel` adlı bir sunucu sertifikası üretilir ve
**güvenilen sertifikalar arasına eklenir.** E-imza sertifikanızla ilgisi yoktur. Yalnızca `localhost` ve
`local.pwsigner.ark-teknoloji.com` adları için geçerlidir; başka site veya program onaylayamaz. Özel anahtarı bilgisayarınızdan çıkmaz.
Süresi 10 yıldır (macOS'ta 820 gün).

| | Windows | Linux | macOS |
|---|---|---|---|
| Nereye | Kullanıcının *Kişisel* ve *Güvenilen Kök Sertifika Yetkilileri* depoları | `~/.pki/nssdb` ve Firefox profilleri | Oturum anahtarlığı |
| Özel anahtar | Windows deposunda, dışa aktarılamaz | Yalnızca kullanıcının okuyabildiği dosya | Yalnızca kullanıcının okuyabildiği dosya |
| Kurulum | Windows onay ister | Hokka açılınca kendisi kurar | macOS parola ister |
| Yenileme | Bitişe 60 gün kala sorar | Kendisi yeniler, Kayıtlar'a yazar | Bitişe 60 gün kala sorar |
| Silinirse | Yeniden kurmayı önerir | Kendisi ekler | Yeniden kurmayı önerir |

Linux'ta sonradan açılan Firefox profilleri en geç bir saat içinde eklenir; ana parola (primary password) kullanan profillere eklenemez.

Elle yönetmek için: `hokka --kur`, `hokka --yenile`, `hokka --kaldir`.

### Kart sürücüsü

Sürücü kurulu değilse Hokka, kart takılınca TÜBİTAK'ın resmî paketini indirir (yaklaşık 60 MB), doğrular ve içinden
yalnızca sürücü dosyasını alır. Paketteki kurucu çalıştırılmaz, yönetici izni istenmez, sistem klasörlerine dokunulmaz. Windows ve Linux'ta
yalnızca x64. Kurulu bir AKİS sürücüsü varsa o kullanılır.

| | Sürücü | Sürücünün `Akisp11` klasörü (ayar ve hata kayıtları) |
|---|---|---|
| Windows | `%LOCALAPPDATA%\Hokka\surucu` | Kullanıcı klasöründe, gizli |
| Linux | `~/.local/share/hokka/surucu` | Aynı klasörde |
| macOS | `~/Library/Application Support/Hokka/surucu` | Kullanıcı klasöründe, gizli |

Yeni AKİS sürücüsü, denendikten sonra Hokka'nın yeni sürümüyle gelir. Kartla Windows oturumu açmak veya kartı başka programlarda kullanmak için TÜBİTAK'ın kurulumu yine gerekir.

### Otomatik başlatma ve bildirim

- **Windows:** otomatik başlatma kurulumda seçenektir (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `Hokka` değeri). Onay
  bildirimi için `HKCU\Software\Classes\AppUserModelId\Hokka.eImza` anahtarı eklenir.
- **Linux:** `/etc/xdg/autostart/hokka.desktop` paketle gelir; masaüstünün başlangıç uygulamaları ayarından kapatılabilir.
- **macOS:** `kur.sh`, `~/Library/LaunchAgents` klasörüne ekler.

## Kaldırma

**Windows:** Ayarlar > Uygulamalar > *Hokka e-İmza* > Kaldır. Sertifikanın silinmesi için çıkan soruya **Evet** deyin. Taşınabilir sürümde
programı kapatıp `hokka.exe --kaldir` çalıştırın, sonra dosyaları silin.

**Linux:** menüden **Çıkış** deyin, `hokka --kaldir` çalıştırın, sonra paketi kaldırın (`sudo apt remove hokka`,
`sudo dnf remove hokka` veya `sudo pacman -R hokka`).

**macOS:** paketteki `./kaldir.sh` betiğini çalıştırın.

İzin dosyası (`izinler.dat`) ve kayıtlar silinmez; isterseniz klasörleri kendiniz silin:

| Sistem | İzinler | Kayıtlar |
|---|---|---|
| Windows | `%APPDATA%\Hokka` | `%LOCALAPPDATA%\Hokka` (taşınabilir sürümde indirilen sürücü de buradadır) |
| Linux | `~/.config/hokka` | `~/.local/state/hokka` (indirilen sürücü: `~/.local/share/hokka`) |
| macOS | `~/Library/Application Support/Hokka` | `~/Library/Logs/hokka.log` |
