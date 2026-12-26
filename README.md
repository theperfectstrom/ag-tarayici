# Ağ Tarayıcı

Evdeki ya da iş yerindeki yerel ağa bağlı cihazları bulan, reklamsız ve ücretsiz bir ağ tarayıcı. Android uygulaması ve Windows için PC aracı aynı kuralları kullanır.

## Neler yapar

- Ağdaki cihazları listeler: IP, MAC adresi, üretici ve cihaz adı
- Cihaz türünü tahmin eder: modem, telefon, bilgisayar, TV, kamera, yazıcı, akıllı ev cihazı…
- Seçilen cihazda port taraması yapar
- Tarama geçmişini tutar, ağa yeni bir cihaz katılınca uyarır
- Her şey cihazınızda çalışır; hiçbir veri dışarı gönderilmez

Cihaz adları mDNS, SSDP, NetBIOS ve ters DNS sorgularıyla bulunur; üretici bilgisi IEEE'nin herkese açık OUI kayıtlarından gelir.

## Android

[Releases](../../releases) sayfasından APK'yı indirip kurun (Android 8.0 ve üstü).

`targetSdk 31` bilerek seçildi: Android 13'te daha yeni hedefler komşu (ARP) tablosuna erişimi engelliyor ve MAC adresleri okunamıyor. Bu yüzden uygulama Play Store'da değil.

Kaynaktan derlemek için (JDK 17+):

```sh
cd android
./gradlew :app:testDebugUnitTest :app:assembleRelease
```

## PC (Windows)

Yalnızca Python 3.11+ standart kütüphanesi gerekir, ek kurulum yok.

```sh
cd pc
py -3 -m agtarayici                 # ağı tara
py -3 -m agtarayici --ayrinti IP    # cihaz ayrıntısı
py -3 -m agtarayici --portlar IP    # port taraması
py -3 -m agtarayici --json          # JSON çıktı
```

`AgTarayici.cmd` dosyasına çift tıklayarak da çalıştırabilirsiniz. Testler: `py -3 -m unittest discover -s testler`.

## Üretici listesi

`araclar/oui_derle.py`, IEEE'nin MA-L / MA-M / MA-S CSV dosyalarından `oui.tsv` üretir.

## Lisans

[MIT](LICENSE). Yalnızca kendinize ait ya da taramaya izniniz olan ağlarda kullanın.
