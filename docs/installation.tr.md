# Temiz Ubuntu VM ile kurulum ve kabul

[English](installation.md) | **Türkçe**

`v0.76.0`, Ubuntu 24.04 amd64, düz ext4 kök ve doğrulanmış kalıcı disk kimliği için ilk kararlı Community sürümüdür. Aynı kernel bölümünü gösteren farklı blok aygıtı adları kabul edilir; root sahipliği, gerçek blok aygıtı, tek UUID ve kalıcı fiziksel kimlik koşulları korunur. Mevcut FLS/veritabanı bulunan hedef reddedilir; kurucu yerinde güncelleme değildir.

## 0.76.1 otomatik kurtarma paketi kabulü

Uygulama sürümü `0.76.1` olan, yerel olarak imzalanmış `v0.76.1-rc.1` QA adayı temiz kaynak kurulumunu ve gerçek ilk yönetici/parola akışını geçti. İlk yedekleme işi eksik çevrimdışı runtime'ı otomatik hazırladı, doğrulanmış tam kurtarma paketini oluşturdu ve altı authenticated indirmeyi geçti. Ayrı elle runtime hazırlığı yapılmadı.

Kaynağa kontrollü kapatma isteği verilip kaynak erişilemez olduktan sonra saklanan gerçek paket, internet erişimi olmayan ayrı temiz Ubuntu hedefinde geri yüklendi. Dağıtılan `start.py`, yanındaki yedeği otomatik açtı: sıfır tarayıcı yüklemesi ve tek açık apply onayı. Kontrollü normal reboot öncesi ve sonrasındaki bağımsız gözlemler; 388 kurulu sürüm dosyasını, dokuz anahtar dosyasını, özgün yedekle tam eşit 14 yapılandırma tablosunu, diğer altı tablonun belgelenmiş sıfırlama değerleri ile satır sayılarını ve 23 SQL kimlik bilgisiyle girişi doğruladı. Bu altı tablonun sıfırlanmayan sütunları özgün yedekle bağımsız karşılaştırılmadı. Güncel yapılandırma digest'leri dahil geri yüklenen durum reboot boyunca eşit kaldı. Yeni hedefin system-root kimliği, maskeli dış işler, boş olay/iş geçmişi ve raw/queue/archive-manifests yolları, üç prova servisi, sıfır başarısız birim ve TCP 5514 dinleyicisinin yokluğu geçti. Doğrulanmış loopback HTTPS GET'leri giriş sayfasını ve asset'leri kapsadı; bağımsız gözlemci oturum açmadı veya UI POST'u göndermedi. Kaynak erişilemez kalırken normal reboot, hipervizör reset'i veya güç döngüsü olmadan geri döndü.

Export edilen kaynak, PHP 8.3 ile 22 public workflow fixture betiğinin tümünü geçti: 482 testin 479'u çalıştı, isteğe bağlı HTTPS kapsamındaki üç test bilerek atlandı. Yerel fixture'ların tamamı accidental-live-access guard altında root çalıştı; GitHub'ın yetkisiz kullanıcıyla çalışmasını birebir temsil etmez. Resmî 0.76.1 paketi, incelenen 13 belge/envanter metadata yolu dışındaki runtime baytları, izinleri ve yollarının sınanan adayla aynı olduğu doğrulandıktan sonra yayımlandı. Anonim HTTPS geri okuması resmî imza dahil dört asset’i ve etikete sabitlenmiş kurucuyu doğruladı. Public Community GitHub workflow’u da geçti. **Son kararlı arşiv VM’de tekrar çalıştırılmadı; yerel QA adayı sürüm olarak yayımlanmadı.** Üretime geçiş, özgün iki diskli topoloji, şifreli paketle kurtarma koşusu ve dış FTPS/sağlayıcı çalışması bu kabulün dışındadır.

## Tarihî 0.76.0 kabul kapsamı

RC9 ile aynı collector binary'si ve değişmeyen ilgili alım/depo kodu kullanılır. Gerçek FortiGate alımı, 192 kaydın tam raw/indeks alanları ve konumları, ikinci diske taşıma, yönetilen depo durdurma/onarım, salt okunur ext4 başlangıç koruması ve fiziksel depo yokluğu cold boot/yeniden bağlama kabulü bu sürümden taşınan kanıtlardır. Kurulu collector 23 geçici hata senaryosunu sıfır atlama ile geçti. İlk kapasite süresi aşımı korunur; sonraki başarılı koşularda özgün süre sınırı değiştirilmedi.

İmzalı RC10 adayıyla temiz kurulumun 12 aşaması, 16 sağlık kontrolü, duraklatılmış alımla normal reboot ve 19 korunan dosyanın eşitliği doğrulandı. İlk admin parolası gerçek HTTP formuyla değiştirildi; eski parola reddi ve yeni parolayla giriş doğrulandı. Aynı adaydan yeni logsuz yedek API işi ve üç authenticated indirme, 80 tablo/20 yapılandırma tablosu, anahtarlar ve dahil edilen kaynaklar doğrulandı. Bu yeni yedeğe bağlı gerçek kit ayrı temiz Ubuntu hedefinde çalıştırıldı; önce ve normal reboot sonrasında yapılandırma/anahtar eşitliği, beş olay/arşiv geçmiş tablosunun ve raw, queue ve archive/manifests dizinlerinin boşluğu, yeni hedefin system-root kimliği, maskeli dış işler ve üç prova servisi doğrulandı. 8443 login/banner/assets/API ile altı değiştirici POST'un 409 ile reddi, DB değişmezliği ve geçici QA hesabı temizliği geçti. Prova, kaynak iki disk düzenini üretimde etkinleştirme kabulü değildir.

Kararlı dağıtımda metadata/etiket/indirme sabitleri değişir; sınanan uygulama, depolama, kurtarma ve native kodun eşitliği paketlemeden önce ayrıca doğrulanır. Bunlar yeni kararlı arşivin doğrudan VM koşusu olarak sunulmaz. Hata kapsamı geçici kuyruk/ham çıktı hatası, depolama onarımı ve kontrollü yeniden başlatmadır. TCP send tamamlanması kalıcı teslim onayı veya güç kesintisi/çökme/keyfî medya bozulmasında tam bir kez teslim garantisi değildir. Önceki QEMU/TCG kit denemesinin özgün 1200 saniye paket kurma süresi aşımı ve operatörün ertelediği eski reboot araştırması korunur. İsteğe bağlı TSA SDK/sağlayıcı kabulü temel kararlı kapsamın dışındadır; sağlayıcı ve dış aktarım işleri otomatik açılmaz. Yeni RC10 yedeğiyle ilk normal reboot isteği kabul edildiği hâlde SSH geri dönmedi; kullanıcı VM durumunu Aborted/Powered Off arasında belirsiz bildirdi. Bu ilk gözlem korunur. Snapshot restore yapılmadan elle Start sonrası cold boot üzerinde tam state/UI eşitliği geçti; bu, ilk otomatik reboot kabulü değildir. Ayrı sonraki normal reboot tamamlandı; kendiliğinden geri döndüğü kullanıcı tarafından da bildirilen yeni boot üzerinde bütün state/UI eşitliği ve altı POST reddi yeniden geçti. İlk başarısız otomatik dönüş, ayrı manual-cold PASS ve ikinci normal döngünün PASS sonucu birbirinin yerine yazılmaz.

## Önceki sürümlerin tarihî kabul kayıtları

Aşağıdaki RC kayıtlarındaki bekleyen adımlar anlatıldıkları tarihe aittir; güncel kabul kapsamı yukarıdadır.

 16 Kasım 2026'da ayrı ESXi / Ubuntu 24.04 test VM'sinde temiz işletim sistemi snapshot'ına dönülerek RC6 kuruldu. Gerçek FortiGate log alımı ve boş ikinci disk eklemek için kapatıp açma sonrasında otomatik alım kullanıcı tarafından doğrulandı. Panelden 100 GiB ikinci diske taşıma tamamlandı. Ardından panelden yeniden başlatmada FLS açıldı ve yeni loglar otomatik geldi. Yeniden başlatma sonrasında `syslog:adm` hesabıyla salt okunur `fls_storage.py` kontrolü `mode=hybrid`, `queue_location=system` döndürdü; `lsblk` yeni ext4 bölümde altı log/yedek bağlantısını gösterdi. Nginx, MariaDB, PHP-FPM, alıcı ve indeksleyici çalışıyor; başarısız systemd birimi yok. Kullanıcı disk sayfasında açık ayrıntılar ve kaydırma konumunun otomatik yenilemeler sırasında korunduğunu da doğruladı.

Kullanıcı, iki diski kapsayan çalışan durum snapshot'ını sakladı ve taşıma sonrası RC6 panelinden logsuz sistem yedeği oluşturup indirdi. Paylaşılan paketin 18 içerik hash'i, 950 sistem dosyası ve imzalı RC6 kaynak envanterindeki 362 dosyanın hash/izinleri doğrulandı. SQL'de 80 tablo yapısı var; yalnız izin verilen yapılandırma tablolarında toplam 14 satır bulunuyor, diğer 60 tabloda veri satırı yok. Kurtarma kılavuzu ve imza/TLS anahtar eşleşmeleri de salt okunur kontrolden geçti. İnceleme sırasında SQL veya geri yükleme çalıştırılmadı.

RC6 yedeğinde altı operasyonel bind mount ve bağımlılık dosyaları var, ancak fiziksel ana depo mount birimi yok. Bu eksik, özgün iki diskli düzeni birebir yeniden kurmayı sınırlar. Desteklenen tek diskli prova motoru eski mount'ları kullanmaz; hedefe ait yeni disk düzenini üretir. RC8 bu mount birimini gelecekteki yedeklere ekler; yayımlanmış RC6 paketi ve mevcut VM değiştirilmez. [Kapsam ve kurtarma akışı](system-backup-restore.tr.md).

RC5'te ikinci diske taşıma kopyalama, doğrulama ve mount aşamalarından geçti; servisleri yeniden başlatırken durdu. Depodaki üst dizinlerin root'a özel izinleri alıcı hesabının depolama denetimini engelledi. İşlem `migration_reconciliation_required` korumasında kaldı. RC6 üst dizinlerin geçiş izinlerini düzeltir ve servis hesabıyla başlangıç denetimini de uygular. Disk ekranının otomatik yenilenmesi açık ayrıntıları kapatmaz ve sayfayı yeniden kurmaz.

**RC6'da temiz kurulum, ikinci diske taşıma, taşıma sonrası yeniden başlatma/log alımı ve logsuz yedek oluşturup indirme doğrulandı.** Kuyruk/yazım hataları, tüm logların eksiksizliği, depo diski yokken koruma davranışı ayrıca sınanacak. RC6 yedeğinin ayrı Ubuntu'da tek diskli kurtarma ve reboot kabulü tamamlandı; sonraki arayüz düzeltmesi RC9'dan alınacak yeni yedekle ayrıca doğrulanacak. Hatalı RC5 taşımasının SQL checkpoint ve mount durumları değişmiş olabilir; aynı işi tekrar başlatmak veya duraklatma işaretlerini kaldırmak kurtarma yöntemi değildir. Yeni sürüm kabulünü tekrarlarken iki diski birlikte tutarlı snapshot durumuna döndürün. RC9 kurulumu için temiz işletim sistemi gerekir; `BeforeStorageMigration` gibi FLS'nin kurulu olduğu bir snapshot fresh kurulum hedefi değildir. Snapshot'a dönüş, o noktadan sonraki test loglarını ve ayarlarını geri alır. Mevcut çalışan FLS'ye bu kurucu uygulanmaz.

Bu sürümün mantıksal veri kökü `/srv/fls-server` dizinidir. MariaDB/indeksler ve geçici teslim kuyruğu sistem diskinde bu kökte tutulur. Ayrı depo diski `/srv/fls-storage` altında bağlanır; log ve yedek dizinleri bu depodan mantıksal köke bağlanır. Önceki bir RC denemesinden 0.76.0'a geçerken temiz Ubuntu snapshot'ına dönüp yeniden kurun; `--apply` yerinde güncelleme veya eski yedeği dönüştürme aracı değildir.

17 Kasım 2026'da yayımlanan RC8, GitHub'ın gerçek servis hesabı denemesinde ortaya çıkan test fixture uyumsuzluğunu düzeltti: sahte mount kayıtları yeni `super_read_only` alanını taşır. Bu takip, uygulama depolama davranışını değiştirmedi; RC7 etiketi ve paketleri korundu.

## VM hazırlığı

- Ubuntu Server 24.04 LTS, amd64, 8 GiB RAM; kullanım miktarına göre büyütülebilen disk, en az 40 GiB boş alan.
- Ubuntu kurucusunda düz ext4 sistem bölümü seçin; LVM, RAID ve şifreli blok aygıtı bu ilk profilde desteklenmez. EFI/boot bölümleri bulunabilir; FLS bunları değiştirmez.
- Sanallaştırıcıda diske benzersiz ve sabit bir seri numarası veya WWID atayın. Kopyalanmış VM'lere aynı disk kimliğini vermeyin. Udev/sysfs üzerinden doğrulanamayan fiziksel kimlik kurulumu durdurur.
- Sabit/rezervasyonlu IPv4, yönetim bilgisayarından HTTPS erişimi ve Ubuntu/GitHub indirmeleri için internet erişimi sağlayın. Kurucu ağ, DNS veya hipervizör ayarlarını değiştirmez.
- **Kurulumdan önce temiz VM snapshot'ı alın.** İlk denemeyi tek diskle yapın; ikinci diski sonraki aşamada ekleyin.

VMware ESXi'de disk WWN/seri bilgisi boşsa test VM'yi kapatın. **Edit Settings → VM Options → Advanced → Configuration Parameters** bölümünde `disk.EnableUUID` değerini `TRUE` yapıp VM'yi açın. `lsblk -o NAME,TYPE,WWN,SERIAL` ile kimliğin göründüğünü doğrulayın. Bu, dosya sistemini yeniden oluşturmayı gerektirmez. [Broadcom'un resmî yönergesi](https://knowledge.broadcom.com/external/article/418101/mapping-a-linux-guest-os-disk-to-its-cor.html). Uzun ESXi NAA kimliği tam WWID olarak korunur; 16 haneye kısaltılmaz.

[README'deki](../README.tr.md) sabit sürüm komutunu çalıştırın. Kurucu ayrı paket deposu/PPA eklemez. Ubuntu'nun PHP 8.3, MariaDB 10.11 ve diğer paketleri kullanılır. Sistem rsyslog'u ayrı kalır; FLS'nin kontrollü yazım düzeltmesi içeren collector'ı sürüm paketinden özel `/opt/fortigate/` yoluna kurulur. Native araçlar kaynak deposu yerine doğrulanmış sürüm arşivinde bulunur.

Birden fazla uygun ağ adresi olduğunda otomatik seçim yapılmaz:

```sh
sudo bash fls-install.sh --apply \
  --bind-ip 192.0.2.10 --hostname fls.example.invalid \
  --management-network 192.0.2.0/24
```

Bu örnek adresleri kendi ağınıza göre değiştirin. Seçilen bind adresi makinede atanmış olmalıdır; yönetim CIDR'si panelin erişim sınırıdır. Kurucu DNS kaydı oluşturmaz. HTTPS için kurulum başına yeni CA ve SAN sertifikası üretir. İlk tarayıcı erişiminde CA henüz güvenilir değildir; `/etc/nginx/fls-tls/ca.crt` dosyasını yönetim cihazında doğrulayıp güvenilir hale getirin veya kendi sertifika yönetiminizi uygulayın.

## Ön kontrol ve yeniden deneme

Tek başına indirilmiş başlangıç betiği de imzalı paketi indirip kurulum yapmadan denetleyebilir:

```sh
sudo bash fls-install.sh --check
```

Başarılı kontrolde çıkış kodu 0, engelde 2'dir. `blockers` koşulları, `probe_errors` okunamayan sistem bilgilerini gösterir. İndirme/geçici açma dışında hedef yapılandırma yazılmaz; paket, servis veya veritabanı kurulmaz. Kontrol, mevcut kurulum izlerini de raporlayabilir.

`--apply` ön kontrolde durursa `installation_started:false`, `target_modified:false` ve `retry:fix_preflight_and_retry` döner; parola dosyası oluşmaması beklenir. Koşulu düzeltip tekrar kontrol edin. **Sadece ön kontrol engeli için temiz snapshot'a dönüş gerekmez.** Paket/servis aşaması başladıktan sonraki hatalarda ise önce kanıtları kaydedip temiz snapshot'a dönün. Başlamış kurulumun üzerine tekrar uygulama yapılmaz.

Kurucunun son sağlık kontrolü HTTPS/sürüm bilgisinin yanında disk işçisini bir kez çalıştırır ve panelin PHP okuma modeli üzerinden güncel, bağlı sistem diski envanterini doğrular. Bu kontrol başarısızsa kurulum tamamlandı olarak bildirilmez. Kontrol yalnız yeni, disk işi bulunmayan kurulum veritabanında çalışır.

## İlk açılış ve kabul sırası

1. `sudo cat /etc/fls/bootstrap-credentials.txt` ile ilk `admin` parolasını alın; panelde değiştirin. Parola çıktı günlüklerine basılmaz.
2. Panelde tek sistem diski, boş olaylar ve **durdurulmuş log alımı** göründüğünü doğrulayın. Normal kullanıcıların disk/yedek/güç yönetimini göremediğini kontrol edin.
3. Yalnız test VM'sini yeniden başlatın. HTTPS, panel ve disk rollerini; log alımının hâlâ durdurulmuş olduğunu doğrulayın. Bu kurulu durumun ayrı bir snapshot'ını saklayın.
4. **İlk kaynak iznini uygulamadan önce** Log sunucusu → Log alımı bölümünden alımı başlatın ve **Çalışıyor** durumunu bekleyin. Bu sürümde ilk kaynak izni uygulanırken alıcının çalışması gerekir.
5. Test FortiGate'i doğru seri numarası ve VDOM adıyla ekleyin; cihaz **Hazırlık / devre dışı** durumunda kalabilir. İlk syslog denemesi için API anahtarı zorunlu değildir. Kaynak/gönderici iznini tanımlayın ve yönetici hesabına cihazı görüntüleme erişimini ayrıca verin; bunlar farklı izinlerdir.
6. Aşağıdaki FortiGate ön kontrolünden sonra gerçekten boş bir ek syslog hedefi seçin. Mevcut çalışan FLS hedefini ve global/VDOM yönlendirmesini koruyarak test VM'sinin TCP 5514 portuna ek kopya gönderin. Gelen kayıtların ham dosyada ve arayüzde göründüğünü, indeksin ilerlediğini ve yazım/kuyruk hatası olmadığını doğrulayın. Alıcının **Çalışıyor** görünmesi tek başına gerçek log kabulü sayılmaz.
7. Log alımı açıkken test VM'sini yeniden başlatın; HTTPS, servisler ve aynı kayıtların tekrar eklenmeden okunmasını kontrol edin.
8. Logsuz FLS System Backup ve günlük DB dump üretin; indirmeyi ve varsa test FTPS aktarımını sınayın. Şifreleme açılacaksa kurtarma özel anahtarını sunucu dışında saklayın.
9. Yeni boş ikinci sanal disk ekleyip [taşıma denemesini](storage-migration.tr.md) yapın. Sonra yeniden başlatma ve depo diski eksik olduğunda yazımın durması senaryolarını sınayın.
10. Sorunda hata kodunu, kurulum aşamasını ve ilgili servis günlüklerini kaydedin; sırları paylaşmayın. Temiz snapshot'a dönün, düzeltilmiş sürümden tekrar başlayın. Başlamış/yarım kurulum otomatik tekrar edilmez.

### API anahtarı olmadan logları görüntüleme

Cihazdaki **Etkin** seçeneği FortiGate API sorgulamasını açar ve bu nedenle en az bir etkin API anahtarı ister. İlk syslog kabulünde cihaz **Hazırlık / devre dışı** durumunda kalabilir. Bu durum kullanıcıya atanmış cihazın loglarını raporlardan çıkarmaz; API/canlı durum kontrolleri ayrı olarak bekleyebilir.

Üç adımı ayrı tamamlayın: FortiGate'te ek hedefi tanımlamak, FLS'de **Kaynağı kaydet ve sunucuya uygula** ile TCP göndericisini kabul etmek ve kullanıcı hesabına cihazı görüntüleme erişimi vermek. Kaynak izni onaylandıktan sonra yeni log eşleşmesini ve kayıtları kontrol edin.

**Engeller ve kayıtlar** ekranının varsayılan filtresi yalnız güvenlik engellerini gösterebilir. İlk denemede **Hangi kayıtlar? → Tüm kayıtlar**, uygun zaman aralığı ve doğru FortiGate seçimini kullanın. Boş bir filtre sonucu, tek başına alımın durmuş olduğunu göstermez.

### FortiGate'e ek test hedefi hazırlığı

Komutları uygulamak için [FortiGate bağlantı rehberini](fortigate-setup.tr.md) kullanın. Rehber, boş hedef seçimi ve TCP syslog komutlarının yanında FLS izinlerini, doğrulamayı, yalnız eklenen hedefi durdurmayı ve ayrı salt okunur API hesabını kapsar. Aşağıdaki bölüm uygulama öncesi envanterin kısa özetidir.

Önce FortiOS sürümünü ve VDOM çalışma biçimini salt okunur komutla öğrenin:

```text
get system status
```

Ardından mevcut dört syslog hedefini okuyun. VDOM kapalıysa cihazın normal CLI bağlamını, çoklu VDOM açıksa global bağlamı kullanın:

```text
show full-configuration log syslogd setting
show full-configuration log syslogd2 setting
show full-configuration log syslogd3 setting
show full-configuration log syslogd4 setting
```

FLS'deki `root` VDOM adı, FortiGate'te çoklu VDOM'un kapalı olduğu anlamına gelmez. Çoklu VDOM açıksa ilgili VDOM'un `syslog-override` durumunu ve mevcut `override-setting` / `override-filter` ayarlarını da okuyun. Mevcut akışı anlamadan override açmayın veya global hedefi değiştirmeyin. Komut desteklenmiyorsa çıktısını ve CLI bağlamını kaydedin; başka bir yapılandırma uygulayarak aşmaya çalışmayın.

Hedef adını önceden `syslogd2` olarak varsaymayın. Kapalı olsa bile sunucu adresi kayıtlı bir hedefin amacı önce netleştirilmelidir. Sürüm, VDOM bağlamı ve mevcut hedefler görüldükten sonra boş ek hedefe özgü komutları hazırlayın. [Fortinet: VDOM başına birden fazla syslog hedefi](https://docs.fortinet.com/document/fortigate/latest/administration-guide/610676/configuring-multiple-fortianalyzers-or-syslog-servers-per-vdom), [VDOM override davranışı](https://docs.fortinet.com/document/fortigate/7.2.7/administration-guide/557920/override-fortianalyzer-and-syslog-server-settings).

Bu aşamada panelin API hesabı oluşturan tüm kurulum komutlarını çalıştırmak gerekmez. API bağlantısı sonradan eklenecekse örneğin `FLS_API_1` adlı hesap mevcut üretim FLS'si için kullanılıyorsa test kurulumu adına yeniden kullanılmamalıdır; test için ayrı hesap adı seçin.

Root'a özel kurulum durumu `/var/lib/fls-community-install/journal.json` içindedir. Bir aşamaya geçmeden önce niyet kalıcı yazılır. Hata halinde önceki aşamalar otomatik geri alınmaz; bu VM kabul akışında temiz snapshot'a dönüş kullanılır. Başarılı kurulumun üzerine `--apply` güncelleme yöntemi değildir.

## Yedek ve kurtarma sınırı

[Community logsuz yedek ve kurtarma kılavuzu](system-backup-restore.tr.md), yedeğin kapsamını ve ayrı kurtarma hedefindeki güvenli başlangıcı açıklar. RC4 paketindeki eksik kılavuz nedeniyle başarısız olan yedek işleri doğrulanmış yeni yedek sayılmaz. RC5'in ayrı VM denemesinde yeni yedek oluşturma ve indirme kullanıcı tarafından doğrulandı. Her yeni kurulumda bu adımı ayrıca sınayın; dosya denetimi tam kurtarma provasının yerine geçmez.

Logsuz yedek; yazılım, sistem veritabanı/ayarları ve gerekli anahtarları içerir; günlük log arşivinin yerine geçmez. Sağlayıcı SDK'sı ve ücretli lisans çekirdeği Community yedeğinde zorunlu değildir. Git geçmişi gerekmez; kurulu sürümün dosya manifesti doğrulanır.

Panel kurtarma kitinin çevrimdışı bağımlılık paketi ayrıca `bin/prepare-recovery-runtime.py` ile hazırlanır. Hazır olmayan kit hazırmış gibi sunulmaz. Kurtarma motorunun dosya/kimlik testleri ayrı bir Ubuntu cihazında tam geri yükleme provasının yerine geçmez. Yukarıdaki aday kapsamındaki temiz kurulum, depolama ve yeni yedek/kit kabulü tamamlandı; her yeni kurulumun kendi provası ayrıca yapılır. Exact stable arşivin doğrudan VM tekrar koşusu veya iki diskli üretim geri yükleme/etkinleştirme kabulü iddia edilmez.

## Güven zinciri

Kurucu sabit sürümden `release.json` ve Ed25519 imzasını indirir; gömülü yayımlayıcı açık anahtarı ile doğruladıktan sonra arşivin uzunluğunu ve SHA-256'sını denetler. Arşivde yol geçişi, link, aygıt dosyası ve beklenmeyen dosya kipleri reddedilir; kurulum motoru tam dosya envanterini yeniden doğrular. Başlangıç betiğini aldığınız GitHub hesabı/tag'ı ilk güven kaynağıdır; imza bu ilk kaynağa olan güvenin yerine geçmez.


## RC8 hata sınamaları — tarihsel kanıt

17 Kasım 2026'da RC8 kaynakları ve geçici dosya sistemi/proses fixture'larıyla şu sonuçlar alındı. Canlı servisler, mevcut loglar ve VM diskleri bu deneylere dahil edilmedi. Bunlar RC9 collector düzeltmesinin kabul sonucu değildir.

- Depo mount'u veya beklenen bind/kimlik eşlemesi yoksa denetim durur; sistem diskine otomatik depo geçişi yapmaz. Gerçek ext4 süperbloğu salt okunur olduğunda da RC8 artık denetimi reddeder. Servis korumasının yalnız mount görünümünü salt okunur yapması geçerli olabilir; süperblok `rw` kalıyorsa bu yanlış hata sayılmaz.
- Ham log çıktı dosyasının yazması hata verdiğinde 96 sentetik TCP kaydı kuyrukta kaldı. Alıcı kontrollü durdurulup yeniden başlatıldığında tamamı tek kez kurtarıldı. JSON zarfından çıkan tam ham baytlar; Türkçe karakter, tırnak, ters bölü, tab ve satır sonları dahil karşılaştırıldı. Fiziksel çıktı satırlarının kaynak sırası yeniden başlatmada değişebilir; sıra garantisi verilmez.
- **Kuyruğun kendi dosyasına yazma hatası çözülmedi.** `/dev/full` ile yalnız geçici kuyrukta `ENOSPC` dönüşü enjekte edildi. Uygulamanın TCP giriş sayacı ve kuyruk giriş sayacı 96 kaydı gördü; kuyruk yazıları hata verdi, dinleyici açık kaldı. Durdurma, onarım ve yeniden başlatma sonrasında bu kayıtların hiçbiri kurtarılamadı. Bu, fiziksel diskin doldurulduğu bir VM denemesi değildir; kuyruk yazma hatasının ayrı ve tekrarlanabilir süreç kanıtıdır. `syncQueueFiles` bu hata için yeniden deneme sağlamıyor. Bu tarihî RC8 sonucu, o tarihte kararlı sürüm kabulünü engelledi; güncel RC9/RC10 collector kabulü değildir.
- Prova paneli yerel tarayıcı fixture'larında 10 senaryo ve 106 kontrolden geçti. Yeni RC8 yedeğinin bağımsız VM'de geri yüklenmesi ayrıca bekler.

## RC9 hata sözleşmesi ve güncel kabul

RC9 adayı, üretim profilindeki senkron disk kuyruğu ve senkron ham çıktı için açma, kısmi yazma ve sync hatalarında bekleyen baytları koruyup onarım sonrasında devam etmeyi hedefler. Kuyruk okuyucusunun dosya bilgisi/okuma hatasında aynı konumdan yeniden denemesi; belirsiz kayıt çözümleme hatasında kaydı tüketilmiş saymadan durması da bu kapsamdadır. Kuyruk kapasitesi dolduğunda yeni girdiye geri basınç uygulanması; başlangıçta kalıcı kuyruk doğrulanamıyorsa doğrudan alıma geçilmemesi; canlı kuyruk istatistiği eskimişse panelin bunu boş kuyruk saymaması kabul şartıdır. Dağıtılacak collector'ın 23 yalıtılmış senaryosu sıfır atlamayla geçti: kuyruk/ham çıktı yazma ve sync, kısmi yazma, reader metadata/read, checkpoint write/sync/rename/directory sync, rollover stat/unlink, disk/mesaj kapasitesi, hata sırasında SIGTERM ve bozuk checkpoint başlangıcı. Onarım sonrasında 96 kayıt; kapasite deneylerinde 128 kayıt tam ham içerikle ve sıfır tekrarla doğrulandı. İmzalı paketin envanter kontrolleri ayrıca uygulanır. Bu sentetik syscall hataları gerçek writeback hasarını veya bağımsız VM disk deneyini simüle etmez.

Hata sürerken normal durdurma tamamlanmayabilir. Deneyde önce depolama onarılır, bekleyen yazılar gözlenir, ardından kontrollü durdurma ve yeniden başlatma denenir. TCP gönderiminin tamamlanması veya giriş/kuyruk sayacı kalıcı teslim onayı değildir. Tam ham içerik ve eksik/tekrar çoklu kümesi karşılaştırılır; fiziksel satır sırası şart değildir. Süreç çökmesi, güç kesintisi veya keyfi disk bozulması altında her kaydın tam bir kez teslimi garanti edilmez.

Bu eski RC9 kabul planındaki temiz kurulum, gerçek TCP alımı/reboot, kontrollü depo kaybı/salt okunur depo ve collector hata kapsamı tamamlandı; RC10 yeni yedek/kit ve ayrı salt okunur restore/normal reboot sonucu yukarıda ayrıca kaydedildi. Önce hedef kimliği ve ayrı test snapshot'ı doğrulanır. Çalışan iki diskli RC6 ve tek diskli kurtarma snapshot'ları korunur; mevcut kuruluma fresh kurucu uygulanmaz. Her hata ve onarım ayrı kaydedilir. Gerçek disk dolumu veya mount değişikliği komutları bu rehberde hedef doğrulanmadan verilmez.

## 30 Kasım erken tarihî kayıt — RC9 kabulü ve RC10 takip düzeltmesi

Bu erken kayıt, aynı gün tamamlanan fiziksel depo B ve yeni RC10 restore/normal reboot sonuçlarından önceye aittir; güncel kabul kapsamı belgenin başındadır.

RC9 temiz kurulumu ve gerçek FortiGate alımı doğrulandı. Aynı 192 sentetik kaydın tam ham/indeks içeriği, taşıma ve iki depo onarımı sonrasında eksiksiz ve tekrarsız kaldı. Kurulu, değişmemiş collector 23 geçici hata testini sıfır atlamayla geçti. Yönetilen depo durdurma/onarımı ile yazıcılar durdurulmuşken gerçek ext4 salt okunur başlangıç koruması geçti. Fiziksel depo yokluğu deneyi açık kalır.

Yeni RC9 yedeğinin gerçek kit başlangıcı ayrı Ubuntu hedefinde `root_uuid_alias_mismatch` ile reddedildi; geri yükleme başlamadı. RC10, aynı kernel blok aygıtına açılan farklı node adları için bu yol eşitliği kontrolünü düzeltir. Yeni kit ile gerçek restore/reboot ve prova arayüzü kabulü ayrıca kaydedilecektir. RC9 etiketi ve paketleri değiştirilmez.
