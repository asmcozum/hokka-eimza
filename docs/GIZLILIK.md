# Gizlilik

Hokka geliştiriciye hiçbir veri iletmez. Açtığınız sayfaların isteklerini yanıtlar ve yalnızca aşağıdaki sunuculara bağlanır.

## Hangi sayfa hangi veriyi alır?

**Sertifika bilgisi:** ad soyad, T.C. kimlik numarası, sertifikanın seri numarası, veren kurum, geçerlilik tarihleri ve kart okuyucunun adı.

| Sayfa | PIN girilmeden | PIN girip işlem yapınca |
|---|---|---|
| [İzinli](SITELER.md#site-izni) `https` sayfaları (PW Signer, Türksat ve TOBB servisleri); `giris.tobb.org.tr`, `medos.tobb.org.tr`, `sanayi.org.tr` (PW Signer); `eimza.tobb.org.tr` (TOBB) | Sertifika bilgisi | İmza ve içindeki sertifika |
| `uyap.gov.tr`, `adalet.gov.tr`, `yargitay.gov.tr`, `danistay.gov.tr` ve alt adları (UYAP) | Sertifika bilgisi | İmza ve içindeki sertifika |
| GİB'in `ebelgebasvuru`, `edefter`, `portal.efatura`, `earsivportal` sayfaları ve test ortamları (GİB) | Hiçbir şey | Sertifika bilgisi; e-Arşiv'de ayrıca imza |

Verinin kullanımı ilgili sitenin gizlilik koşullarına tabidir.

## Hokka hangi sunuculara bağlanır?

Bağlantılar TLS ile yapılır ve sunucu sertifikası doğrulanır. Sunucu, IP adresinizi ve `Hokka/<sürüm>` bilgisini görür.

| Sunucu | Ne zaman | Gönderilen |
|---|---|---|
| `bedesten.adalet.gov.tr` | UYAP'ta PIN girip imzalayınca | Sertifikanız (ad ve T.C. kimlik numarası dahil) |
| `ebelgebasvuru.gib.gov.tr`; test: `ebelgebasvurutest.gib.gov.tr`, `test.efatura.gov.tr` | e-Belge taleplerini listeleyince | İmzalı liste isteği: tarih aralığı, imza saati, sertifika |
| `portal.efatura.gov.tr`, `edefter.gib.gov.tr`; test: `test.efatura.gov.tr`, `uygtest.edefter.gov.tr` | e-Fatura, e-Bilet, e-Defter girişinde | Oturum kodu isteği, imzalı giriş metni ve sertifika |
| `api.github.com` | Açılışta, 6 saatte bir ve menü açılınca (en çok 10 dakikada bir); ulaşılamazsa artan aralıklarla yeniden | Yalnızca son sürüm numarası sorulur |
| `akiskart.bilgem.tubitak.gov.tr` | Kart takılıyken AKİS sürücüsü yoksa, çalışma başına bir kez; sonrasında yalnızca siz isteyince | Yalnızca indirme isteği |

## PIN

- PIN'i sayfaya girersiniz; sayfa onu bu bilgisayardaki Hokka'ya iletir. PIN hiçbir sunucuya gönderilmez, diske ve kayıtlara yazılmaz.
- PW Signer, Türksat ve GİB sayfaları PIN'i Hokka'ya TLS ile, **UYAP ve TOBB sayfaları şifresiz** iletir; aktarım bilgisayarınızın içinde kalır.
- PIN karta verildikten sonra bellekten silinir. GİB sayfaları art arda işlem yaptığı için bu bağlantı boyunca tutulur; 10 dakika işlem
  yapılmazsa, 1 saat dolunca veya bağlantı kapanınca silinir.

## Kayıtlar

Kayıtlar yalnızca [bilgisayarınızdaki dosyada](KURULUM.md#kaldırma) durur. 1 MB'ı veya 30 günü aşınca baştan başlar.

- **Yazılanlar:** tarih ve saat, açılan servisler, takılı kart sayısı, istek yapan sayfaların adresi, site ve program izinleri, işlem adı ve sonucu,
  desteklenmeyen isteklerin alan adları, hata iletileri, güvenilmeyen sürücünün ve reddedilen programların dosya yolu
  (kullanıcı klasörünüz `~` olarak).
- **Yazılmayanlar:** PIN, sertifika, ad, T.C. kimlik numarası, imzalanan içerik, imza. 11 haneli sayılar gizlenir.

Kayıt dosyası hangi e-imza sitelerini kullandığınızı gösterir; paylaşmadan önce içeriğini kontrol edin.
