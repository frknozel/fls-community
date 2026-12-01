# FLS Community logsuz sistem yedeği ve kurtarma provası

[English](system-backup-restore.md) · [Türkçe](system-backup-restore.tr.md)

FLS System Backup; uygulamayı, veritabanı tablo yapılarını, kullanıcı ve yetkileri,
cihaz/aktarım ayarlarını, FLS veritabanı hesaplarını ve gerekli kasa, imza ve TLS
anahtarlarını korur. Veritabanından yalnız yapılandırma tablolarının satırları
alınır. Ham loglar, olaylar, geçmiş raporlar, arşivler, zaman damgası kanıtları,
alıcı kuyruğu, oturumlar, önbellekler ve eski yedekler bu pakette yoktur. Bu paket
Ubuntu disk imajı değildir; açılış düzenini veya geçmiş logları kurtarmaz.

Kitin seçilen yedekle ilişkisi için kısa [Kurtarma](../recovery/README.tr.md)
açıklamasına bakın. Desteklenen otomatik akış, **ayrı ve temiz hedefte tek diskli,
duraklatılmış prova** akışıdır; üretime geçiş veya yerinde geri yükleme değildir.

## Otomatik tam kurtarma paketi

0.76.1 ile uygulama her yeni sistem yedeğiyle
`fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz` oluşturur. İçinde doğrulanmış özgün
yedek, onun eşleşen kiti ve planı, çevrimdışı runtime, checksum, doğrulama raporu
ve yönergeler vardır. İş ancak tam paket doğrulanınca başarılı olur. Kit veya
bağımlılık indirme hatasında iş başarısızdır; doğrulanmış iç yedek inceleme için
korunur. Yayımlanmış `v0.76.0` dosyaları aşağıdaki ayrı-kit akışını kullanmaya devam
eder; güncelleme eski arşivleri değiştirmez.

Panelde **Kurtarma paketi** bağlantısını kullanın; paketi, SHA-256 dosyasını ve
raporu kaynak dışında saklayın. FTPS aynı tam paketi aktarır. Şifreleme etkinse
paketin tamamı şifrelenir; dış kurtarma özel anahtarını ayrı saklayın. Şifreli dış
paketi açmadan önce güvenilen `age` kurulumu, saklanan `.age` checksum'u ve
şifreleme raporu kullanılır. Çevrimdışı kurtarmada bu açıcı hedefte önceden hazır
olmalıdır. Paket kendi dış kurtarma anahtarını içermez.

İlk yedek eksik runtime bağımlılıklarını güvenilen APT metadatasıyla otomatik
indirir; kaynak paket listelerini güncellemez, paket kurmaz/yükseltmez, servis
değiştirmez. Sonraki yedekler önbelleği doğrulayıp kullanır. Erişilemeyen veya
eskimiş paket deposu açık hata verir. Saklanan her paket kendi kod, runtime ve
yedek hash'lerini sabitler; sonraki kaynak yükseltmeleri onu değiştirmez.

Aşağıdaki gereksinimleri sağlayan ayrı temiz hedefte, zaman yer tutucusunu gerçek
paket adıyla değiştirerek çalıştırın:

```sh
sudo -i
sha256sum --check fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz.sha256
mkdir -m 0700 /root/fls-recovery-new
tar -xzf fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz -C /root/fls-recovery-new
python3 /root/fls-recovery-new/fls-recovery/start.py
```

Kaynak erişilemiyor olabilir. İçteki yedek otomatik alınır; tarayıcıdan yeniden
yüklemek gerekmez. Konsoldaki TLS parmak izini karşılaştırıp yeni tek kullanımlık
kodla HTTPS sihirbazına girin; yedeği doğrulama, önizleme ve geri yükleme onayını
ayrıca tamamlayın. Sonuç duraklatılmış tek diskli provadır; log alımı, ücretli işler
ve dış aktarım kendiliğinden başlamaz. Kılavuz başındaki kapsam ve geçmiş log
verilerinin dışlanması değişmez.

## Önceki sürümler: ayrı yedek ve kit

1. Yönetici olarak **Ayarlar → Arşiv ve Yedekleme → FLS System Backup** düğmesine
   basın. İş arka planda ilerler. Yalnız **Doğrulandı** durumundaki yedeği kullanın.
2. Yedeği, SHA-256 dosyasını ve doğrulama raporunu FLS sunucusu dışında saklayın.
   Paneldeki FTPS aktarımı, yapılandırılmış ve doğrulanmış hedefi kullanır.
3. Aşağıdaki runtime hazırlığını tamamlayıp seçili yedeğin **Yedekten geri dön**
   düğmesiyle kitini indirin. Kaynak panel hâlâ erişilebilirken kiti de sunucu
   dışında saklayın.
4. Şifreleme etkinse `.age` kopyasını ve onun doğrulama dosyalarını da saklayın.
   `age` kurtarma özel anahtarını ayrı tutun. Anahtar kaynaktan kaldırıldıktan
   sonra yedek dosyası kayıp anahtarın yerine geçmez.

**Sistem yedeği bir sır kasasıdır.** FLS'nin imza/kasa özel anahtarlarını, TLS özel
anahtarlarını, parola hash'lerini ve veritabanı hesap bilgilerini içerir. `.tar.gz`
sıkıştırmadır, şifreleme değildir. Şifreli bağlantı bilgileri de paketteki kasa
anahtarıyla açılabilir. Yedeği, anahtarları veya özel kurtarma metadatasını GitHub'a,
herkese açık web dizinine veya hata bildirimine eklemeyin. Paketteki FLS anahtarları
ile ayrı saklanan `age` kurtarma özel anahtarı farklıdır; dışarıdaki bu kurtarma
anahtarı yedeğe veya kite eklenmez.

Gerçek dosya adını kullanarak indirdiğiniz yedeği saklanan checksum ile denetleyin:

```sh
sha256sum --check fls-system-YYYYMMDD-HHMMSSZ.tar.gz.sha256
```

Checksum ve raporu güvenilen kaynak indirmesinden saklayın. Güvenilmeyen bir
kaynaktaki checksum, dosyanın kökenini doğrulamaz. Rapor; içerik hash'lerini,
geçici ve ağ bağlantısı kapalı MariaDB'ye bağımsız geri yüklemeyi, yapılandırma
satırlarının birebir korunmasını, diğer tabloların boşluğunu, SQL hesaplarını ve
anahtar eşleşmelerini sınar. Ayrı Ubuntu üzerinde uçtan uca provanın yerine geçmez.

## Kit neye bağlıdır?

Bağımsız panel işlemi sekiz dosyalı kit üretir; yeni tam paket aynı kit düzenini içerir. Beş Python dosyası ve çevrimdışı
Ubuntu 24.04 amd64 / PHP 8.3 runtime, yeniden kullanılabilen kod ve bağımlılıklardır.
`plan.json` ise seçilen yedeğin adını, boyutunu ve SHA-256'sını, kaynak makinenin
hash'lenmiş kimliğini, runtime hash'ini ve doğrulanmış şifreli kopya tanımlarını
bağlar. Şifreli kopya metadatasındaki alıcı/anahtar tanımları açıktır; kurtarma
özel anahtarı değildir. `README.txt` de seçilen yedeği adlandırır.

Kit **önceden belirli bir kurtarma VM'sine veya hedef disk UUID'sine bağlı
değildir**. Aynı kit ve eşleşen yedek, başka uyumlu ve temiz hedefte de kullanılabilir;
yalnız hedef değişti diye yeni kit üretmek gerekmez. Her sihirbaz oturumu gerçek
hedef kimliğine bağlanır ve işlem boyunca onu denetler. Farklı yedek için ona
eşleşen kit/plan gerekir. Eşleşmeyen dosyaları kabul ettirmek için hash veya
makine kimliklerini düzenlemeyin.

Kit yedeğin kendisini veya dışarıda tutulan kurtarma özel anahtarını içermez.
Şu anda **bağımsız, genel amaçlı bir kurtarma kiti indirmesi yoktur**. GitHub kaynak
ZIP'i, kaynak tar arşivi veya tam Community kurulum sürümü bu kurtarma kiti değildir.
Ortak kit ile özel planın gelecekte ayrılması bir tasarım olasılığıdır; burada
dağıtılmış bir özellik değildir.

## Kaynakta çevrimdışı runtime hazırlama

Normal kurucu bu büyük runtime'ı kendiliğinden hazırlamaz. Runtime eksik veya
geçersizse panel kiti hazırmış gibi sunmaz. Yedek oluşturma ve yedek dosyasını
indirme kullanılabilir durumda kalır.

İnternet erişimi olan **kurulu Community kaynağında** çalıştırın:

```sh
sudo python3 /var/www/fls/tools/prepare-recovery-packages.py --plan &&
sudo python3 /var/www/fls/tools/prepare-recovery-packages.py --prepare
```

Plan salt okunurdur. Hazırlık, kimliği doğrulanmış paketleri yeni ve özel çalışma
dizinine indirir; boş APT paket durumuyla çevrimdışı bağımlılıkların tamamlandığını
doğrular ve kurulu yardımcıyla runtime'ı yayımlar. Kaynak işletim sistemine paket
kurmaz/yükseltmez, kurulu FLS dosyalarını değiştirmez, kaynak servislerini
başlatıp durdurmaz. Kaynakta çalıştırılır; **boş kurtarma hedefinde çalıştırılmaz**.

Güncel araç Community 0.76.1 / şema 47 ister. Root sahipli kurulum makbuzunu bütün kurulu
dosya envanteriyle, hash ve izinler dahil karşılaştırır; içe aktardığı iki
yardımcının ayrıca sabit hash'leri vardır. Plan `source_version` ve
`source_inventory_sha256` alanlarını gösterir. Değiştirilmiş kurulumu kabul ettirmek
için bu kontrolleri aşmayın. Araç RC7 ve sonrasında dahildir. Tarihsel RC6'da ayrı
edinilmiş, güvenilen hazırlık betiği kullanılabilir:

```sh
sudo python3 prepare-recovery-packages.py --plan &&
sudo python3 prepare-recovery-packages.py --prepare
```

İmzalı RC6 sürümü değiştirilmemiştir. Hazırlık, kaynağın mevcut Ubuntu paket
listelerini kullanır; bunları yenilemez. Eski paket adreslerinin HTTP 404 vermesi
nedeniyle indirme durursa başarısız denemeyi ve özel `guest-debs-download.log`
dosyasını koruyun; `sudo apt-get update` ile stok Ubuntu metadatasını yenileyip
hazırlığı tekrar çalıştırın. Bu yenileme paket kurmaz veya yükseltmez. Başka
hataların gerçek nedenini inceleyin; hash, izin veya bağımlılık kontrollerini
kaldırmayın. Her deneme yeni, özel çalışma dizini kullanır.

Denetimli elle/çevrimdışı hazırlık için önce gerekli paket listesini okuyun:

```sh
sudo python3 /var/www/fls/bin/prepare-recovery-runtime.py
```

Uyumlu ve kimliği doğrulanmış Ubuntu 24.04 amd64 `.deb` dosyalarını ve temiz hedefin
**bütün** bağımlılıklarını güvenilen root sahipli dizinde toplayın. Örnek dizin
adını gerçek dizininizle değiştirerek yayımlayın:

```sh
sudo python3 /var/www/fls/bin/prepare-recovery-runtime.py \
  --publish --packages /root/fls-recovery-packages
```

Bu yardımcı, verilen paketleri ve `age` çalıştırılabilir dosyasını denetleyip
runtime üretir; işletim sistemi paketi kurmaz. Yalnız üst düzey paketlerin
bulunması yeterli değildir. Hazırlıklar arasında runtime baytları değişebilir;
başka nesilden runtime dosyalarını karıştırmak yerine indirdiğiniz kitin tamamını
eşleşen planıyla saklayın. Hazırlık sonrası seçili yedeğin kitini panelden indirin.

## Ayrı ve temiz hedef hazırlama

Düz ext4 kök bölümü ve udev/sysfs üzerinden doğrulanabilen benzersiz WWN, WWID veya
sabit seri numarası bulunan Ubuntu Server 24.04 amd64 kullanın. LVM, RAID ve şifreli
kök bu otomatik profilin dışındadır. VirtualBox ve ESXi aynı denetimlerden geçer;
ESXi zorunlu değildir. Disk kimliği koşulları için [kurulum](installation.tr.md)
kılavuzuna bakın.

Sınanmış 8 GiB RAM profilini ve yeterli CPU/disk alanını kullanın. Motor başlangıçta
en az 8 GiB boş alan ister; başlangıç betiği ayrıca yedeğin üç katı, runtime'ın dört
katı ve 1 GiB toplamından daha fazla boşluk denetler. Açılmış yedeğe ayrı alan
kontrolü uygulanır. Kurucunun 40 GiB boş alan koşulu farklı bir denetimdir; bu
kurtarma hesaplarının yerine geçmez.

Hedefte FLS, mevcut MariaDB veri dizini, uygulama veritabanı veya önceki yarım
kurtarma durumu bulunmamalıdır.
**Önce normal FLS kurucusunu çalıştırmayın.** Klon hedefin kendine ait işletim
sistemi makine kimliği olmalıdır; kaynak makine reddedilir. İşlemden önce temiz
hedef snapshot'ı alın. IP çakışmasını önleyin, kaynağı koruyun ve FortiGate loglarını
prova hedefine yönlendirmeyin.

Python 3, OpenSSL, systemd ve iproute2 hazır bulunmalıdır. Minimal **yeni hedefte**
kiti başlatmadan önce stok işletim sistemi araçlarını tamamlayın:

```sh
sudo apt-get update
sudo apt-get install -y python3 openssl systemd iproute2
```

Kitin çevrimdışı FLS bağımlılıkları bu başlangıç gereksinimlerinin yerine geçmez.

## Eski bağımsız kitle provayı çalıştırma

1. Güvenilen ve eşleşen kiti yeni hedefe kopyalayın. Eşleşen yedeği ve gerekirse
   dışarıda tutulan `age` anahtarını yönetim bilgisayarından erişilebilir tutun.
2. Aşağıdaki `/path/to/SELECTED-KIT.tar` yerine gerçek kit yolunu yazın. Yeni ve özel
   dizin kullanın; bu komutlar **yalnız kurtarma hedefinde** çalışır:

   ```sh
   sudo -i
   mkdir -m 0700 /root/fls-recovery-new
   tar -xf /path/to/SELECTED-KIT.tar -C /root/fls-recovery-new
   cd /root/fls-recovery-new/fls-recovery
   python3 start.py
   ```

3. Konsolu açık tutun. `8444` portunda HTTPS adresi, TLS SHA-256 parmak izi ve tek
   kullanımlık giriş kodu gösterilir. Yönetim bilgisayarında sertifika parmak izini
   konsolla karşılaştırıp kodla giriş yapın. Oturum en fazla sekiz saat sürer; bu
   süre kitin son kullanma tarihi veya hedef VM bağı değildir. Kod veya özel
   anahtarı URL'ye, kabuk argümanına veya sohbete yazmayın.
4. Seçilen `.tar.gz` yedeğini veya kitin tanıdığı `.age` kopyasını yükleyin.
   Şifreli kopya için dışarıda tuttuğunuz `age` anahtarını sihirbazda seçin.
   Kurtarma akışı anahtarı hedef belleğinde kullanır; diske anahtar dosyası yazmaz.
5. **Yedeği doğrula ve önizle** adımında hedef kimliğini, sürümü ve kapsamı inceleyin.
   Tam onay sözcüğü `TAMAM` yazıp **Prova geri yüklemesini başlat** düğmesine basın.
   Motor arşiv yollarını, üye envanterlerini ve hash'leri doğrular; eski ağ,
   açılış, `fstab` ve HDD bağlantıları yeni donanıma körlemesine uygulanmaz.
6. `running · packages` aşaması paketler kurulurken birkaç dakika sürebilir.
   İş sürerken yükleme/başlatma düğmelerinin kapalı olması beklenir. Yanıt
   gecikirse **Durumu yeniden oku** ile bakın; yeni apply göndermeyin, istek
   kimliğini değiştirmeyin veya yalnız tarayıcı yanıtı gecikti diye işlemi kesmeyin.
7. Başarıdan sonra `8443` portundaki ayrı HTTPS prova uygulamasını açın. Hedefe ait
   yeni sertifika kullanılır. Yedekteki yönetici hesabı ve yedek alındığında geçerli
   parolayla giriş yapın. Kullanıcıları, cihaz ayarlarını ve sürümü kontrol edin.
   Geçmiş logların boş olması beklenir.
8. Geri yüklenen durumu kontrol ettikten sonra bu hedefi normal yeniden başlatıp
   aynı durumu ve `8443` panelini tekrar doğrulayın. Geçici `8444` sihirbazı reboot
   sırasında kapanır; etkinleştirilen `fls-rehearsal-web` duraklatılmış uygulamayı
   sunmayı sürdürür. VM'yi elle açabilmek, otomatik normal reboot'un tamamlandığını
   tek başına kanıtlamaz.

## Beklenen durum ve hata yönetimi

Prova duraklatılmış kalır. Alıcı ve normal veri üreten işçiler maskeli/durdurulmuş
kalır; TCP 5514 log kabul etmemelidir. Ücretli zaman damgalama, otomatik paketleme,
harici aktarımlar, eski güç istekleri ve bekleyen operasyonel işler kendiliğinden
etkinleşmez. Yeni hedef için taze tekrar önleme durumu hazırlanır. Kaynak ayarları
ve anahtarlar korunur; dış işlemleri kapatan belgelenmiş güvenli sıfırlamalar
uygulanır. Kaynak çalışırken kurtarılan kopyayı ikinci etkin üretim FLS'si olarak
kullanmayın. Üretime geçiş bu sihirbazın dışındaki ayrı bir prosedürdür.

Desteklenen prova arayüzü, güncel disk işçisi envanteri varmış gibi davranmadan
kapalı işçileri açıklar. Log alımı, disk yönetimi ve güç yazıları kuyruk işi
oluşmadan `recovery_rehearsal_read_only` ile reddedilir. Motor yalnız kendi testi
için rastgele geçici yönetici oluşturup ardından kaldırır; kitte ortak başlangıç
yönetici parolası bulunmaz.

Hatada sabit hata kodunu, aşamayı ve `/var/lib/fls-recovery` altındaki özel kanıtı
saklayın. Bu dizini yayımlamayın: kimlik bilgileri, yedekler ve özel hata izleri
içerebilir. İşaretleri silmeyin, kimlik/hash denetimlerini gevşetmeyin, sonucu
bilinmeyen veya yarım apply'ı tekrar oynatmayın. Önce tanı koyun; yeni deneme için
**hedefin** temiz snapshot'ını ve düzeltilmiş eşleşen kiti kullanın. Kaynağı ve eski
diskleri koruyun; prova onarımı için bunları biçimlendirmeyin veya canlı kaynağı
değiştirmeyin.

## 0.76.1 otomatik paket kabulü

Yerel 0.76.1 QA adayı, runtime önbelleği başlangıçta yokken gerçek yedek oluşturmayı geçti. Saklanan tam paket, kaynak erişilemez durumdayken interneti olmayan ayrı temiz hedefte geri yüklendi. Dağıtılan `start.py`, içindeki yedeği elle yükleme olmadan ve tek açık apply ile açtı. Bağımsız önce/sonra gözlemleri kurulu envanteri ve dokuz anahtarı, özgün yedekle tam eşit 14 yapılandırma tablosunu, diğer altı tablonun belgelenmiş sıfırlama değerleri ile satır sayılarını ve 23 SQL kimlik bilgisiyle girişi doğruladı. Bu altı tablonun sıfırlanmayan sütunları özgün yedekle bağımsız karşılaştırılmadı. Hipervizör reset'i veya güç döngüsü olmadan normal reboot sonrasında geri yüklenen durum eşit kaldı. Gözlemcinin TLS kontrolleri yalnız GET kullandı; oturum açmadı veya UI POST sözleşmesini tekrarlamadı. Sayılar ve sınırlar için [kurulum kabul kapsamına](installation.tr.md) bakın. Resmî 0.76.1 paketi yayımlandı. Yayından önce runtime bayt/izin/yol eşitliği, yayın sonrasında imzalı dosyaların anonim geri okuması doğrulandı. Son arşiv VM’de tekrar çalıştırılmadı; yerel QA adayı yayımlanmadı.

## Tarihî kabul kapsamı ve önceki sürümler

[Yayın kaydı](publication-status.json), tarihsel denemeleri son kabulden ayrı tutar.
İmzalı RC10'dan alınan yeni yedek ve kit, gerçek temiz hedefte geri yüklemeyi
tamamladı; yapılandırma güvenli sıfırlama kurallarıyla ve dokuz anahtar dosyasıyla
doğrulandı. Beş olay/arşiv tablosu
ile raw/queue/archive-manifest yolları boş kaldı. Altı yazma isteğinin reddi ve
geçici yönetici temizliği dahil prova arayüzü denetimleri geçti. Sonraki ayrı normal
reboot'ta üç prova servisi etkin, başarısız birim sayısı sıfır ve tüm durum/arayüz
eşitliği doğrulandı. Daha önceki ilk otomatik dönüş başarısızlığı ve ardından elle
açma kurtarması ayrı kayıtlardır; başarılı normal reboot diye yeniden sınıflanmadı.

Kararlı 0.76.0 paketi, runtime dosyalarının bayt ve izinlerinin sınanmış RC10
adayıyla aynı olduğu doğrulandıktan sonra yayımlandı. Bu, doğrulanmış runtime
eşitliğiyle kurulan kabul bağıdır; **son kararlı paketin ayrıca yeni VM'de tekrar
çalıştırıldığı iddiası değildir**. Üretime geçişi, özgün iki diskli düzenin geri
kurulmasını veya keyfi güç kaybı/disk bozulması garantilerini kapsamaz.

Tarihsel RC6 yedek oluşturma, tek diskli kurtarma ve reboot sonrası erişim kabulü
de geçti. Yedeğinde fiziksel ana depo mount birimi eksikti; bu nedenle özgün
hibrit düzenin yeniden kurulmasının kanıtı değildi. Desteklenen tek diskli motor,
yeni hedef kimliğiyle `system-root` düzeni oluşturur. RC6 uygulaması sonraki prova
arayüzünü de içermiyordu: işçi maskeliyken disk durumu `state_invalid` görünebilir,
log alımı düğmesi kullanılabilir izlenimi verebilirdi. Yeni kit, eski yedeğin içindeki
uygulama dosyalarını güncellemez. Böyle bir yedekte `rehearsal_ui_supported: false`
eksik arayüz sözleşmesini kaydeder. Yukarıdaki yeni RC10 yedek/kit kabulü düzeltilmiş
arayüzü kapsar; önceki imzalı paket ve yedekler değiştirilmez.

## Arşiv ve kurulu kaynak sözleşmesi

| Yedek üyesi | Amaç |
| --- | --- |
| `backup/system.tar` | Uygulama, gerekli servis/yapılandırma dosyaları ve anahtarlar |
| `backup/database.sql.gz` | Tablo yapıları ve özgün yapılandırma satırları |
| `backup/database-accounts.sql` | FLS SQL hesapları ve dar yetkileri |
| `backup/restore-safe.sql` | Yalnız yeni geri yükleme hedefinin güvenli başlangıcı |
| `backup/MANIFEST.json`, `backup/inventory/` | Kapsam, hash, hesap, dizin ve paket envanterleri |
| `backup/RESTORE.md` | Yedekle saklanan kılavuz |

Arşivdeki Python veri olarak ele alınır; güvenilen kurtarma motoru olarak içe
aktarılmaz. `restore-safe.sql` canlı kaynağa veya mevcut logları içeren veritabanına
uygulanmaz. Community Git geçmişi gerektirmez: `deploy/release-files.json`, kurulu
kaynağın hash ve izinlerini listeler; yedek bunu doğrular. Eksik, değiştirilmiş,
beklenmeyen veya yanlış izinli kaynak doğrulamayı durdurabilir; envanter denetimini
atlamak onarım değildir.

Günlük logsuz **DB dump**, tablo/ayar kurtarmasına yardım eder; tam yazılımı, SQL
hesabı parolalarını ve dosya anahtarlarını içermez. Bu sistem kurtarma takımının
yerine geçmez. Geçmiş log/arşiv saklama ve [ikinci disk taşıma](storage-migration.tr.md)
ayrı yönetilir.
