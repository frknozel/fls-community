# FLS Community — FortiGate Log Sniffer

[English](README.md) | **Türkçe**

FortiGate loglarını toplamak, incelemek, bütünlüğünü doğrulamak ve arşivlemek için açık kaynak yazılım. FLS uygulama kodu **Apache-2.0** lisanslıdır. Community sürümünde süreli kullanım veya ücretli özellik kilidi yoktur.

**[FLS Community 0.76.0](https://github.com/frknozel/fls-community/releases/tag/v0.76.0) ilk kararlı Community sürümüdür.** Temiz Ubuntu 24.04 amd64 kurulumunu destekler. Mevcut FLS kurulumları yerinde güncellenemez. Web arayüzü şu anda Türkçe etiketler kullanır; İngilizce rehberler ilgili kontrolleri açıklar.

**0.76.1 yayın hazırlığı:** otomatik kurtarma paketi her yeni yedeği, eşleşen kitini ve doğrulama dosyalarını tek indirmede birleştirir. Yerel QA adayı temiz kurulum, gerçek yedek oluşturma, internet ve kaynak sunucu olmadan ayrı temiz hedefte kurtarma ve normal reboot kabulünü geçti. Son imzalı paketin runtime eşitliği ve yayın hâlâ bekliyor; burada 0.76.1 yayımlandı iddiası yoktur. [Kabul kapsamına](docs/installation.tr.md) bakın.

## Özellikler

- Cihaz/VDOM kapsamında log gezgini, filtreler, kayıt incelemesi ve CSV dışa aktarma.
- Trafik, güvenlik, posta ve VPN görünümleri; policy ve profil değişiklik geçmişi.
- Ed25519 arşiv bütünlük zinciri, isteğe bağlı zaman damgası ve FTPS aktarımı.
- Yöneticiye özel geçmiş logsuz sistem yedeği, günlük veritabanı dump'ı, kapasite takibi ve bakım.
- Tek diskten ayrı depo diskine panel üzerinden geçiş; isteğe bağlı üçüncü diske saatlik rsync. [Depolama geçişi](docs/storage-migration.tr.md).

Zaman damgası sağlayıcısının hesabı, kredileri ve ayrı dağıtım izni gereken istemci SDK'sı dahil değildir. Ücretsiz yazılım lisansı bu dış maliyetleri karşılamaz. FLS tek başına hukuki uygunluk belgesi değildir.

## Desteklenen kurulum

**Ubuntu 24.04 LTS amd64**, **8 GiB RAM**, en az **40 GiB boş alan** ve düz **ext4 sistem bölümü** kullanın. Ubuntu kurulurken LVM ve RAID seçmeyin. Sistem diski benzersiz, kalıcı bir seri numarası veya WWID sunmalıdır; kimliği doğrulanamıyorsa kurulum durur. Bir disk yeterlidir; kurulum diğer diskleri silmez. VMware ESXi için VM kapalıyken `disk.EnableUUID=TRUE` ayarını etkinleştirin. Tam destek profili ve kabul geçmişi için [kurulum rehberine](docs/installation.tr.md) bakın.

Aşağıdaki komutlar hazırlanan `v0.76.1` sürümüne sabitlidir ve yayımlanmış dosyalarını gerektirir. Yayın tamamlanana kadar [yayımlanmış 0.76.0 sürümü](https://github.com/frknozel/fls-community/releases/tag/v0.76.0) kullanılabilir. Önce indirme araçlarını yükleyin, ardından sabit sürüm kurucusunu indirin:

```sh
sudo apt-get update
sudo apt-get install -y curl ca-certificates openssl python3
curl --fail --show-error --location --proto '=https' \
  https://raw.githubusercontent.com/frknozel/fls-community/v0.76.1/install.sh \
  -o fls-install.sh
sudo bash fls-install.sh --check
```

Ön kontrol başarılıysa kurulumu açıkça başlatın:

```sh
sudo bash fls-install.sh --apply
```

`--check` paket veya servis kurmaz. Hedef uygun değilse `blockers` ve `probe_errors` alanlarını bildirir. Ön kontrol başarısızsa `--apply` de kuruluma başlamadan durur. İsteğe bağlı `--bind-ip`, `--hostname` ve `--management-network` ayarları rehberde açıklanır.

Kurucu paket imzasını ve dosya karmalarını doğrular; ardından Ubuntu'nun PHP 8.3 ve MariaDB 10.11 paketlerini, FLS'yi, servis hesaplarını, veritabanını ve yerel HTTPS sertifikasını hazırlar. Ağ veya DNS ayarlarını değiştirmez. Mevcut FLS kurulumu veya veritabanı bulunan hedef reddedilir. İlk yönetici parolasını makinenin üzerinde okuyun:

```sh
sudo cat /etc/fls/bootstrap-credentials.txt
```

İlk girişte parolayı değiştirin. Log alımı başlangıçta duraklatılmıştır. [İlk açılış ve kabul adımlarını](docs/installation.tr.md), ardından [FortiGate bağlantı rehberini](docs/fortigate-setup.tr.md) izleyin. Gönderici izni, kullanıcının cihazı görüntüleme erişimi ve cihazın isteğe bağlı API erişimi ayrı kontrollerdir. Syslog denemesi FortiGate API anahtarı gerektirmez. Harici aktarım ve ücretli zaman damgası işleri kendiliğinden açılmaz.

Veri kökü `/srv/fls-server`, ayrı depo diskinin bağlama noktası `/srv/fls-storage` olarak kullanılır. Kaynak checkout'u derlenmiş sürüm bileşenlerini içermez. Kaynak dizinindeki `bash install.sh --plan` salt okunur ön kontrol verir; `--apply` imzalı sürüm paketini kullanır.

## Yedekleme ve kurtarma

Sistem yedeği uygulama yapılandırmasını, hesapları ve uygulamanın imza/TLS anahtarlarını korur; geçmiş logları, kuyruk içeriğini ve arşiv geçmişini kapsamaz. Disk imajı değildir. 0.76.1 ile her yeni yedek; o yedeği, eşleşen kitini, çevrimdışı runtime'ı ve yönergeleri içeren tek doğrulanmış kurtarma paketini otomatik oluşturur. İş ancak bütün paket doğrulandığında başarılı olur. Paketi ve checksum dosyasını indirip kaynak sunucu dışında saklayın. Uyumlu temiz hedef, içindeki yedeği başka tarayıcı yüklemesi olmadan açar; geri yükleme yine açık onay ister. Mevcut 0.76.0 yedekleri ayrı yedek + eşleşen kit akışını korur. Harici `age` kurtarma özel anahtarını ayrı saklayın; pakete hiçbir zaman dahil edilmez. Şifreleme açıksa kurtarma paketinin tamamı şifrelenir.

[Kurtarma genel bakışına](recovery/README.tr.md) ve [yedekleme ve geri yükleme rehberine](docs/system-backup-restore.tr.md) bakın. Geri yükleme, dış işlerin kapalı olduğu ve 8443 portunda salt okunur HTTPS paneli sunan izole bir prova açar; yedeğin geri yüklenmesi üretim log alımını otomatik olarak açmaz.

Collector hata kabulü kontrollü geçici depolama hatası, onarım ve kontrollü toparlanmayı kapsar. Depolama hatası sürerken durdurma bekleyebilir. TCP gönderiminin tamamlanması kalıcı teslim onayı değildir. Süreç çökmesi, güç kesintisi veya keyfi disk bozulmasında her kaydın tam bir kez teslimi için genel garanti verilmez. Sınanan sürümler ve sınırlar [kurulum rehberinde](docs/installation.tr.md) kayıtlıdır.

## Belgeler ve katkı

- [Kurulum ve kabul](docs/installation.tr.md)
- [FortiGate bağlantısı](docs/fortigate-setup.tr.md)
- [Depolama geçişi](docs/storage-migration.tr.md)
- [Yedekleme ve geri yükleme](docs/system-backup-restore.tr.md)
- [Geliştirme ve doğrulama](docs/development.tr.md), [katkı](CONTRIBUTING.tr.md) ve [güvenlik bildirimi](SECURITY.tr.md)
- [Yayın durumu](docs/publication-status.json)

## Lisans ve dağıtım

FLS [Apache-2.0 lisansı](LICENSE) kullanır. Üçüncü taraf bileşenlerin kendi lisansları geçerlidir; [NOTICE](NOTICE) ve `third_party/` dosyalarına bakın. İmzalı sürüm arşivleri, `release.json` ve collector'ın tam karşılık gelen kaynak arşivi GitHub Releases üzerinden dağıtılır. Kaynak deposu kurulum sırlarını, gerçek logları, SQL dump'larını ve özel anahtarları içermez. Proje resmî bir Fortinet ürünü değildir.
