# Değişiklikler

## 0.1.8

- Windows'ta sığmayıp kesilen bildirimler kısaltıldı

## 0.1.7

- Kullanıcının bir şey yapması gereken durumlar üç sistemde de bildirimle söylenir: art arda yanlış PIN, kilitli PIN, PW Signer'ın
  nedenini göstermediği imza hataları, izni reddedilmiş site, geç verilen izin, yanlış yönlendirilmiş PW Signer adresi, kapalı akıllı
  kart servisi, süresi dolan veya 30 günden az kalan kart
- Yerel sertifika yoksa veya güvenilenlerden silinmişse Windows ve macOS'ta kurmayı önerir; Hokka artık sessizce kapanmaz
- Sürücüsü olmayan işlemcilerde indirme denenmez, nedeni söylenir
- Windows kurucusunda, lisanstan sonra onay isteyen "Yasal Uyarılar" sayfası

## 0.1.5

- PW Signer (SGK / OGN / Reçetem…), UYAP, Türksat, TOBB ve GİB servisleri
- Windows, Linux ve macOS'ta aynı tepsi menüsü ve durum simgesi
- Kart ve okuyucu tak-çıkarının kendiliğinden algılanması
- AKİS sürücüsü kurulu değilse TÜBİTAK'ın resmî paketinden indirilip doğrulanması
- Desteklenen siteler ve tanınan tarayıcılar dışındakiler için **Onayla / Reddet** sorusu; izinler menüden değiştirilebilir
  ve mühürlü bir dosyada saklanır
- Kaldırılan iznin açık bağlantılarda da hemen geçerli olması
- Art arda yanlış PIN denemelerinin kart kilitlenmeden durdurulması
- Başka imza programı çalışırken ilgili servisin çekilmesi
- Yerel sertifikanın kurulumu ve yenilenmesi
- Windows, Debian, Fedora, Arch ve macOS paketleri
