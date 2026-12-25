<p align="center">
  <img src="packaging/hokka.png" width="112" alt="Hokka logosu"><br>
  <b>Hokka e-İmza</b><br>
  E-imza kartınızı web sitelerine bağlayan bağımsız, açık kaynaklı yerel servis
</p>

<p align="center">
  <a href="https://github.com/asmcozum/hokka-eimza/releases">İndir</a> ·
  <a href="docs/KURULUM.md">Kurulum</a> ·
  <a href="docs/SITELER.md">Siteler</a> ·
  <a href="docs/GIZLILIK.md">Gizlilik</a> ·
  <a href="SECURITY.md">Güvenlik</a> ·
  <a href="#english">English</a>
</p>

[![Test](https://github.com/asmcozum/hokka-eimza/actions/workflows/ci.yml/badge.svg)](https://github.com/asmcozum/hokka-eimza/actions/workflows/ci.yml)
[![Lisans: GPL-3.0-or-later](https://img.shields.io/badge/lisans-GPL--3.0--or--later-blue)](LICENSE)

Hokka, sitelerin imza isteklerini AKİS e-imza kartınıza ileten ve sonucu siteye döndüren; SGK, OGN, Reçetem, UYAP, Türksat
EBYS, TOBB ve GİB sayfalarını tek programla destekleyen; Windows, Linux ve macOS için Rust tabanlı, açık kaynaklı bir e-imza aracı yazılımıdır.
Tarayıcı eklentisi ve Java gerektirmez, reklam ve telemetri içermez.

## Yasal uyarı

<table><tr><td>

### 🛑 DİKKAT: HOKKA YALNIZCA BİR BAĞLANTI ARAYÜZÜDÜR

- **Güvenli elektronik imza oluşturma aracı değildir.** İmzayı kartınız oluşturur; Hokka site ile kart arasında aracılık eder.
  Elektronik sertifika hizmet sağlayıcısı (ESHS) da değildir.
- **Hiçbir kurum veya şirketle ilişkisi yoktur,** hiçbir kurum tarafından onaylanmamıştır.
- **Kurum bilgisayarında kullanımı,** ilgili kurumun Siber Güvenlik Daire Başkanlığının, yoksa bilgi işlem biriminin gözetimine tabidir.
- **Erişim sınırlıdır.** Hokka; tanıdığı tarayıcılar ve resmî siteler ile sizin izin verdikleriniz dışında hiçbir programa ve siteye
  e-imza erişimi vermez. İstek sınırlama, PIN deneme sınırı ve bellek koruması gibi
  [güvenlik katmanları](SECURITY.md) içerir.
- **Sorumluluk kullanıcıya aittir.** Bu önlemlere rağmen e-imza kullanımından doğan hukuki sorunların sorumluluğu tamamen
  kullanıcınındır. Hokka garantisiz sunulur, imzanın hukuki geçerliliğini garanti etmez.

</td></tr></table>

## Kullanmadan önce

<table><tr><td>

### ⚠️ UYARI: PIN YALNIZCA GÜVENİLİR SİTELERDE GİRİLMELİDİR

- **Neyin imzalanacağını PIN'i girdiğiniz site belirler.** Hokka belgeyi göstermez, imzadan önce ayrıca onay sormaz.
- **İzinli siteler, kart takılıyken adınızı ve T.C. kimlik numaranızı PIN sormadan okuyabilir.** Kullanmadığınızda kartı çıkarın.
- **PIN'i girdiğiniz site görür.** Hokka PIN'i diske kaydetmez, internete göndermez. Özel anahtar karttan çıkmaz.

</td></tr></table>

## Başlarken

1. [Hokka'yı indirip kurun](docs/KURULUM.md).
2. Kartınızı takın. Simge yeşile dönünce e-imzanız hazırdır.
3. Siteyi açın. Chrome yerel ağa erişim izni isterse **İzin ver** deyin.
4. Hokka [tanımadığı bir site](docs/SITELER.md#site-izni) için onay isterse ve siteyi siz açtıysanız **Onayla** deyin.

## Tepsi menüsü

Menü bütün sistemlerde aynıdır. Simge Windows ve Linux'ta saatin yanında, macOS'ta menü çubuğundadır; geçerli bir e-imza takılıysa ve açık servislerin hepsi çalışıyorsa **yeşil**, değilse **kırmızıdır**. Menüde şunlar bulunur:

- **Sürüm:** yeni sürüm varsa gösterir; tıklayınca indirme sayfası açılır.
- **Takılı e-imzalar:** okuyucu adı ve sertifikanın geçerliliği.
- **e-İmza servisleri:** tıklayarak kapatıp açabilirsiniz. Hokka yeniden başlayınca hepsi açılır.
- **Siteler:** kartınıza erişmek isteyen siteler. Tıklayarak izin verebilir veya izni kaldırabilirsiniz.
- **Programlar:** kartınıza erişmek isteyen programlar; bilinen tarayıcılar listelenmez.
- **Kayıtlar** ve **Çıkış**.

### Başka bir imza programı kuruluysa

Sitelerin kendi imza programları Hokka ile aynı yerel kapıları kullanır; aynı anda yalnızca biri çalışır.

| Menüde görünen | Anlamı |
|---|---|
| ✓ Servis adı | Hokka'nın servisi çalışıyor |
| Servis adı | Servisi siz kapattınız |
| Servis adı (*program* kullanıyor) | Adı yazan program açık; kapanınca Hokka devreye girer |
| Servis adı (sırada bekliyor, *program* kullanıyor) | Servisi siz açtınız, öteki programın kapanması bekleniyor. Vazgeçmek için tıklayın |
| Servis adı (adresi bu bilgisayarı göstermiyor) | Sitenin çağırdığı adres başka bir bilgisayara yönlendirilmiş. PIN girmeyin; ağ ve `hosts` ayarlarını denetleyin |

**Adı yazan programı tanımıyorsanız PIN girmeyin.** Öteki programı kullanacaksanız Hokka'nın ilgili servisini menüden kapatın.

## Sorun giderme

Önce menüde kartınızın **geçerli** göründüğünden emin olun.

- **Site kartı görmüyor:** adres çubuğunun solundaki simgeden site ayarlarını açın, yerel ağa erişime izin verin ve sayfayı yenileyin.
- **Kayıtlar'da "Reddedilen origin" yazıyor:** sayfanın adresi `https` değildir veya o servisi yalnızca [belirli siteler](docs/SITELER.md) kullanabilir.
- **Kayıtlar'da "Tanınmayan program reddedildi" yazıyor:** programa güveniyorsanız menüdeki **Programlar** bölümünden
  [izin verin](docs/KURULUM.md#tarayıcılar).
- **Siteyi yanlışlıkla reddettiniz:** menüdeki **Siteler** bölümünden izin verip sayfayı yenileyin.
- **`xdg-open` sorusu çıkıyor (Linux):** site Hokka'ya ulaşamamıştır. Soruyu iptal edip yerel ağ iznini verin.
- **Sertifika yenilendikten sonra site açılmıyor:** tarayıcıyı kapatıp açın.

Sorun sürerse [kayıt açın](https://github.com/asmcozum/hokka-eimza/issues). **PIN, KİMLİK NUMARASI VEYA SERTİFİKA PAYLAŞMAYIN.**

## Belgeler

[Kurulum ve kaldırma](docs/KURULUM.md) · [Siteler ve izinler](docs/SITELER.md) · [Gizlilik](docs/GIZLILIK.md) · [Güvenlik](SECURITY.md) ·
[Lisanslar](docs/LISANSLAR.md) · [Derleme](docs/DERLEME.md) · [Katkı](CONTRIBUTING.md) · [Değişiklikler](CHANGELOG.md)

## English

Hokka e-İmza is an independent local service that connects Turkish AKİS e-signature smart cards to government websites on
Windows, Linux and macOS, without a browser extension or Java. It is free software under GPL-3.0-or-later. No ads, no telemetry.
The card driver is proprietary and not included.

<table><tr><td>

### 🛑 CAUTION: HOKKA IS ONLY A CONNECTION INTERFACE

- **It is not a secure signature creation device** or a certificate provider. Your card creates the signature.
- **It is not affiliated with or endorsed by** any public body or vendor.
- **Use on institutional computers** is subject to the oversight of that institution's cybersecurity or IT department.
- **Access is limited** to recognised browsers, supported official sites, and the programs and sites you allow.
- **The site decides what is signed;** Hokka shows no preview. Allowed sites can read the name and national ID in your certificate
  without a PIN while the card is inserted.
- **You are solely responsible** for legal issues arising from the use of your e-signature. Hokka comes with no warranty and does not
  guarantee the legal validity of a signature.

</td></tr></table>
