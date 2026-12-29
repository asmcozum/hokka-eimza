# Siteler ve izinler

Her servis, sitelerin çağırdığı bir yerel adresi karşılar.

| Servis | Yerel adres | Sayfalar | İşlemler |
|---|---|---|---|
| PW Signer | `https`, 16357 | SGK, OGN, Reçetem, e-Rapor, ÜTS ve aynı betiği kullanan öteki `gov.tr` sayfaları | sertifika listesi, CAdES-BES imza, özet imzası |
| UYAP | `http`, 5975 | UYAP giriş ekranları | sertifika listesi, girişte imza |
| Türksat | `https`, 9001 | Türksat EBYS giriş sayfaları (MEB, GSB, OGM, VGM, Tarım ve Orman gibi) | sertifika listesi, e-imzalı giriş |
| TOBB | `ws`, 14950 | `eimza.tobb.org.tr` | kart ve sertifika listesi, PIN doğrulama, CAdES-BES imza |
| GİB | `wss`, 8543 | e-Belge Başvuru | karta giriş, iptal ve itiraz taleplerini listeleme |
| | | e-Fatura, e-Bilet, e-Defter | karta giriş, imzalı giriş |
| | | e-Arşiv | karta giriş, giriş metnini imzalama |

## Site izni

Şu siteler izinlidir, onay istenmez:

- `saglik.gov.tr`, `enabiz.gov.tr`, `sgk.gov.tr` ve alt adları
- `ebysegitim.meb.gov.tr`, `e-belge.tarim.gov.tr`
- UYAP, GİB ve TOBB servislerinin [kendi sayfaları](GIZLILIK.md#hangi-sayfa-hangi-veriyi-alır)

Başka bir `https` sitesi kartınıza ilk kez erişmek isteyince **Onayla / Reddet** sorusu çıkar; adres `gov.tr` ile bitmiyorsa soruda
belirtilir. **Yalnızca kendi açtığınız ve güvendiğiniz siteyi onaylayın.** Yanıtınız saklanır; menüdeki **Siteler** bölümünden değiştirebilirsiniz. Reddettiğiniz site kart bilgilerini okuyamaz ve imza isteyemez.
Site en çok bir dakika bekler; daha geç yanıtlarsanız sayfayı yenileyin.

## Kayıtlı izinler

Site ve [program](KURULUM.md#tarayıcılar) izinleri tek bir mühürlü dosyada durur ve yalnızca menüden değiştirilir. Dosya Hokka dışında
değiştirilir veya silinirse Hokka uyarır, izinleri sıfırlar ve öntanımlılar dışındaki her siteyi ve programı yeniden sorar.

## Desteklenmeyenler

- XAdES, PAdES (e-Rapor'da imzayı PDF'e sitenin kendisi yerleştirir), zaman damgalı imza, seri ve paralel imza, e-Yazışma paketi
- Türksat EBYS'de belge imzalama
- GİB'de talep oluşturma, onaylama, reddetme ve silme
- Dosyadaki anahtarlar (PKCS#12) ve AKİS dışındaki kartlar
- İsteklerini `Origin` başlığı olmadan gönderen eski sayfalar
- e-Devlet'in e-imza girişi: kendi Java uygulamasını kullanır, Hokka gerekmez

Bir site yerel arayüzünü değiştirirse Hokka'nın güncellenmesi gerekebilir.
