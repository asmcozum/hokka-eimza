# Güvenlik

**Açık bildirimi:** Güvenlik açıklarını herkese açık kayıtla değil, **Security > Report a vulnerability** yoluyla özel olarak bildirin.

## Koruma önlemleri

**Kart ve PIN**

- PIN ve imza işlemleri hiçbir zaman kendiliğinden yinelenmez.
- Art arda 2 başarısız PIN denemesinden sonra kart çıkarılıp takılana kadar imza atılmaz ve bu, bildirimle söylenir; sonrasında her takışta tek deneme yapılabilir.
  Sayaç yalnızca doğru PIN ile sıfırlanır.
- Boş veya kartın kabul etmediği uzunlukta PIN ve özet olmayan veri karta gönderilmez.
- PIN'den hemen önce kartın seri numarası okunur; kart değiştiyse işlem durur.
- PIN'in ağ, TLS ve JSON katmanlarındaki kopyaları da dahil, Hokka'nın bıraktığı her bellek alanı sıfırlanır.

**Öteki programlar**

- Hokka yalnızca aynı kullanıcının açtığı [tanınan bir tarayıcıya veya izin verdiği programa](docs/KURULUM.md#tarayıcılar) yanıt verir.
  Windows ve macOS'ta tarayıcının yayımcı imzası doğrulanır; Linux'ta dosyasını yalnızca root'un değiştirebilmesi aranır.
- Program izni dosyanın yoluna ve Windows'ta yayımcı imzasına, imza yoksa dosyanın SHA-256 özetine bağlıdır.
- Çökme dökümü diske yazılmaz. Windows ve Linux'ta aynı hesaptaki programlar Hokka'nın belleğini okuyamaz.
- Bir servisin kapısını başka bir program tutuyorsa veya PW Signer adresi başka bir bilgisayarı gösteriyorsa menüde uyarı görünür.

**Kart sürücüsü**

- Windows'ta sürücü yalnızca geçerli TÜBİTAK BİLGEM imzasıyla yüklenir. Kitaplıklar yalnızca System32'den, indirilen sürücü ise
  Hokka'nın klasöründen alınır.
- Linux ve macOS'ta kurulu sürücü ve bulunduğu klasörler yalnızca root tarafından değiştirilebiliyorsa yüklenir.
- Hokka'nın indirdiği sürücü, programa gömülü SHA-256 özetiyle her yüklemede doğrulanır; Windows'ta
  kullanım boyunca değiştirilemez, Linux'ta yazmaya kapalı bir bellek kopyasından çalıştırılır. macOS'ta
  böyle bir koruma yoktur; dosya yalnızca yüklenmeden hemen önce doğrulanır.

**Siteler ve ağ**

- Desteklenen siteler dışındakiler karta ancak [kullanıcı onaylarsa](docs/SITELER.md#site-izni) erişir.
- [İzin dosyası](docs/SITELER.md#kayıtlı-izinler) mühürlüdür. Windows'ta kullanıcının sistem anahtarıyla şifrelenir; Linux ve macOS'ta
  bilgisayara ve kullanıcıya bağlı doğrulama kodu taşır.
- Servisler yalnızca bu bilgisayardan erişilebilir. `https` olmayan sayfa ve yerel olmayan `Host` başlığı reddedilir.
- Bağlantı sayısı, süre, başlık ve istek boyutu sınırlıdır.
- Sayfadan gelen hiçbir değer komut, dosya yolu veya kitaplık adı olarak kullanılmaz; kayıtlara temizlenerek yazılır.
- UYAP'ta imzalanacak değeri sayfa değil UYAP sunucusu verir. Türksat'ta yalnızca kısa giriş verisi imzalanır.
- GİB'de her sayfa yalnızca kendi komutlarını ve sunucusunu kullanabilir.

## Sınırlar

<table><tr><td>

### ⚠️ UYARI: ZARARLI YAZILIMA KARŞI KORUMA SAĞLAMAZ

- Zararlı bir program, tarayıcınızı ele geçirerek veya izin dosyasının mührünü taklit ederek **sertifika bilginizi okuyabilir,**
  sayfaya yazdığınız **PIN'i görebilir.** Yönetici veya root yetkisi varsa bütün korumaları aşabilir.
- Böyle bir program sürekli bağlantı açarak bir servisi yavaşlatabilir.
- Tarayıcının, kart sürücüsünün ve işletim sisteminin tuttuğu PIN kopyalarını Hokka silemez.
- Kart sürücüsü Hokka ile aynı süreçte çalışır; sürücü çökerse Hokka da kapanabilir.
- macOS'ta sürücünün göremediği kart da çıkarılmış sayılır.

</td></tr></table>
