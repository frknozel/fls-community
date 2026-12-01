# Kurtarma

[English](README.md) · [Türkçe](README.tr.md)

Bu dizin kurtarma akışını açıklar; kurulum sırlarını veya genel amaçlı bir kurtarma
kitini içermez.

## Her yeni sistem yedeği için tek paket

0.76.1 aşağıdaki otomatik paket akışını ekler. Yerel QA adayı, kaynak erişilemez durumdayken gerçek çevrimdışı temiz hedef kurtarmasını ve normal reboot kabulünü geçti. Resmî 0.76.1 sürümü yayımlandı. Yayından önce runtime bayt/izin/yol eşitliği, yayın sonrasında imzalı dosyaların anonim geri okuması doğrulandı. Son arşiv VM’de tekrar çalıştırılmadı; [kabul kapsamına](../docs/installation.tr.md) bakın.

Otomatik paket akışı her yeni sistem yedeği için
`fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz` oluşturur. İçinde doğrulanmış yedek,
o yedeğe eşleşen kit ve plan, çevrimdışı bağımlılıklar, checksum, doğrulama raporu
ve yönergeler bulunur. **Ayarlar → Arşiv ve Yedekleme → FLS System Backup**
bölümünden **Kurtarma paketi** ile SHA-256 dosyasını indirip kaynak sunucu dışında
saklayın. FTPS işlemi de bu tam paketi aktarır.

Yedekleme işi ancak tam paket doğrulandıktan sonra başarılı olur. Runtime hazırlığı
veya paketleme başarısızsa iş hata verir; incelenebilmesi için doğrulanmış iç yedek
korunur, tam kurtarma paketi hazır gösterilmez. Runtime yoksa kaynak sistemin
doğrulanmış APT metadatası kullanılarak otomatik indirilir; kaynakta paket kurulmaz
veya yükseltilmez. Geçerli önbellek denetlenerek yeniden kullanılır. Daha sonra
kaynak yükseltilse de saklanan paketlerin özgün kodu ve runtime'ı değişmez.

Kurtarma paketi FLS kimlik bilgilerini, imza/TLS özel anahtarlarını içerir; özel
alanda saklayın. Yedek şifrelemesi etkinse **tam paketin** şifreli kopyasını indirin
veya aktarın. Dışarıdaki `age` kurtarma özel anahtarını ayrı tutun; pakete eklenmez.
Şifreli dış paketi açmak için temiz hedefte güvenilen `age` kurulumu gerekir.
Tamamen çevrimdışı kurtarma için bu aracı önceden hazırlayın.

## Kaynak artık açılmıyorken kurtarma

8 GiB RAM, yeterli boş alan, düz ext4 ve doğrulanabilir benzersiz disk kimliği olan
ayrı, temiz Ubuntu 24.04 amd64 hedef kullanın. Önce FLS kurmayın. Güvenilen
kaynaktan sakladığınız checksum'u doğrulayıp paketi root ile yeni özel dizine açın:

```sh
sudo -i
sha256sum --check fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz.sha256
mkdir -m 0700 /root/fls-recovery-new
tar -xzf fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz -C /root/fls-recovery-new
python3 /root/fls-recovery-new/fls-recovery/start.py
```

İçteki yedek otomatik alınır; tarayıcıdan yeniden yüklemek gerekmez. Konsolda
verilen `8444` portundaki HTTPS adresini açın, TLS parmak izini karşılaştırıp yeni
üretilen tek kullanımlık kodla giriş yapın. **Yedeği doğrula ve önizle** adımını
inceleyip geri yüklemeyi ayrıca onaylayın. Kaynağa bağlantı veya çalışan kaynak
paneli gerekmez.

Sonuç `8443` portunda duraklatılmış tek diskli prova olarak kalır. Log alımı,
ücretli zaman damgası ve dış aktarım yönetici incelemesi için kapalıdır. Geçmiş
loglar ve eski disk/açılış düzeni FLS System Backup kapsamında değildir. Gereksinim,
şifreleme, kontroller ve desteklenen kapsam için [tam kılavuzu](../docs/system-backup-restore.tr.md)
izleyin.

## Eski yedekler ve kit eşleşmesi

Önceki yedekler ayrı yedek + eşleşen sekiz dosyalı kit akışını kullanır. Özgün
çiftlerini saklayın; bu güncelleme eski arşivleri yeniden paketlemez. Eski panel
**Yedekten geri dön** işlemi kullanılabilir.

Her kit, yedeğinin ve runtime'ın kesin hash'leri ile kaynak makinenin hash'lenmiş
kimliğine bağlıdır. Önceden hedef VM veya disk UUID'sine bağlı değildir; aynı
saklanan paket başka uyumlu temiz hedefte kullanılabilir. Çalışan her sihirbaz
hedef kimliğini denetler ve kaynak makineyi reddeder. Farklı yedek kendi eşleşen
planını gerektirir. Kimlik veya hash denetimlerini düzenlemeyin.

Yayımlanmış `v0.76.0` dosyaları değişmezdir ve önceki ayrı-kit akışını kullanır;
otomatik paket değişikliği güncellenmiş uygulama sürümü gerektirir.
