# Kurtarma

[English](README.md) · [Türkçe](README.tr.md)

Bu dizin kurtarma akışını açıklar. **İndirilebilir kurtarma kiti değildir; yedek,
özel anahtar veya kuruluma özel plan içermez.**

FLS Community şu anda seçilen doğrulanmış sistem yedeği için yönetici panelinden
kit üretir. **Ayarlar → Arşiv ve Yedekleme → FLS System Backup → Yedekten geri dön**
işlemini kullanın. Bu işlem kiti indirir; kaynakta geri yükleme başlatmaz.

## Kaynak dışında neleri saklamalıyım?

- Doğrulanmış sistem yedeğini, SHA-256 dosyasını ve doğrulama raporunu.
- O yedek için indirilmiş kiti, özgün `plan.json` dosyasıyla birlikte.
- Şifreleme kullanılıyorsa `.age` kopyasını ve doğrulama dosyalarını; kurtarma
  **özel anahtarını ayrı bir yerde**.

Kaynak erişilebilirken kurtarma takımını indirin. Yedek uygulama kimlik bilgileri,
SQL hesapları ve özel anahtarlar içerir: yedeği, özel anahtarı veya özel kurtarma
metadatasını GitHub'a ya da hata bildirimine eklemeyin.

## Kit bir kuruluma veya hedef VM'ye mi özeldir?

Kit yeniden kullanılabilen kod ile yedeğe özel planı birleştirir:

| Üye | Görev |
| --- | --- |
| `start.py` ve dört `bin/*.py` yardımcısı | Kurtarma başlangıcı ve güvenilen kod |
| `runtime.tar.gz` | Çevrimdışı Ubuntu 24.04 amd64 / PHP 8.3 bağımlılıkları ve `age` |
| `plan.json` | Kaynak makine hash'i, sabitlenen yedek/runtime ve şifreli kopyanın açık metadatası |
| `README.txt` | Seçilen yedeği adlandıran yönerge |

Yedeğin kendisini veya `age` özel anahtarını içermez. Ortak bir başlangıç parolası
dağıtılmaz; tek kullanımlık kod ve TLS sertifikası hedefte üretilir.

**Kit önceden hedef VM'nin donanımına veya disk UUID'sine bağlı değildir.** Aynı kit
ve eşleşen yedek birden fazla uyumlu ve temiz hedefte kullanılabilir. Yalnız hedef
değişti diye yeniden kit üretmek gerekmez. Çalışan her sihirbaz kendi hedef kimliğine
bağlanır; kimlik değişimini ve kaynak makineyi reddeder.

**Farklı yedek için eşleşen kit/plan gerekir.** Yedeği veya runtime'ı benzer adlı
başka dosyayla değiştirmeyin, beklenen hash'leri düzenlemeyin, kimlik denetimlerini
kapatmayın. Sekiz saat sınırı çalışan sihirbaz oturumuna aittir; saklanan kitin son
kullanma tarihi veya tek hedef VM'ye kilitlenmesi değildir.

## Nereden indirilir?

[Kaynak runtime hazırlığını](../docs/system-backup-restore.tr.md#kaynakta-çevrimdışı-runtime-hazırlama)
tamamladıktan sonra seçili yedeğin panel işlemini kullanın. Şu anda GitHub'da ayrı
ve genel bir kurtarma kiti asset'i yoktur. GitHub kaynak ZIP/tar arşivi veya tam
Community kurulum sürümü bunun yerine geçmez. Gelecekte ortak indirilebilir kit ile
özel planın ayrılması uygulanmış değildir.

Eşleşen mevcut kit çevrimdışı saklanabilir; yalnız kurtarma hedefi değişti diye
yeniden üretilmesi gerekmez. Planı ve köken bilgisi eşleşen yedekle birlikte
korunmalı, genel amaçlı kit olarak yayımlanmamalıdır.

## Temiz hedefte başlatma

Düz ext4 ve doğrulanabilir benzersiz disk kimliği bulunan ayrı ve temiz Ubuntu
24.04 amd64 hedef kullanın. Önce FLS kurmayın. Desteklenen sonuç, log alımı ve dış
işlemleri kapalı tek diskli provadır; üretime geçiş değildir. Geçmiş loglar ve özgün
iki diskli düzen bu akışla geri kurulmaz.

Kaynak hazırlığı, hedef gereksinimleri, arşivi açma, `8444` portundaki HTTPS
sihirbazı, `8443` portundaki geri yüklenmiş uygulama ve normal reboot kontrolleri için
[yedek ve kurtarma kılavuzunu](../docs/system-backup-restore.tr.md) izleyin.
[Yayın durumu](../docs/publication-status.json), kabul edilmiş RC10 runtime kapsamını
ve kararlı paketle doğrulanmış eşitliğini kaydeder.
