# Şifreli FLS Community yedeğinden kurtarma

[English](README.md) | **Türkçe**

Bu rehber, şifreli `.age` kopyası dahil **Community 0.76.1 ile gelen tam kurtarma
paketini** açıklar. Ayrı ve temiz kurtarma hedefinde kullanılır. Kurtarma sırasında
çalışan kaynak FLS sunucusu veya kaynak panelinden indirme gerekmez.
[Yayımlanmış 0.76.1 sürümü](https://github.com/frknozel/fls-community/releases/tag/v0.76.1)
ve [kabul kaydı](../docs/installation.tr.md) sınanan kapsamı açıklar. Bu GitHub
dizini belgedir; yedek veya her yedekle kullanılabilen genel kit değildir.

## 1. Sakladığınız dosyaları ayırt edin

Aşağıdaki adlar beklenir; zaman damgasını ve anahtar kimliğini kendi değerlerinizle değiştirin:

| Dosya | Anlamı |
| --- | --- |
| `fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz.KEYID.age` | Yedeği, eşleşen kit/planı, çevrimdışı runtime'ı ve yönergeleri içeren şifreli **tam paket** |
| Aynı adın sonuna eklenen `.encryption.json` | Şifreli dosyayı özgün açık paketle eşleştiren şifreleme raporu |
| Aynı `.age` adının sonuna eklenen `.sha256` | İsteğe bağlı ayrı şifreli dosya checksum indirmesi; rapor da aynı hash'i kaydeder |
| Ayrı saklanan `fls-backup-recovery-KEYID.txt` | Şifreleme etkinleştirilirken indirilen `age` kurtarma **özel anahtarı** |

`KEYID`, küçük harfli 32 hexadecimal karakterdir. Açık alıcı anahtarını tanımlar;
parola veya özel anahtar değildir. `.age` ve şifreleme raporunun birlikte bulunması
beklenir, fakat bu iki dosya **ayrı özel anahtarın yerine geçmez**. Etkin kaynak,
anahtar tesliminden sonra yalnız açık alıcı anahtarını saklar. Anahtar değişiminden
sonra eski paket eski saklanan anahtarı gerektirebilir; ilgili yedekler saklandıkça
anahtarlarını da koruyun. Kayıp özel anahtar; alıcı, key ID, rapor, GitHub sürümü
veya yedekten yeniden üretilemez.

Özel anahtarı paketten ayrı tutun. GitHub'a, issue'ya, sohbete, ekran görüntüsüne
veya herkese açık yüklemeye koymayın. Aşağıdaki komutlar anahtarın içeriğini değil,
**yerel dosya yolunu** kullanır. Güvenilen kurtarma hedefinde çalışın; yerel anahtar
kopyası normalde root'a özel dizinde `0600` izinli tutulmalıdır.

Rapor `schema: fls-backup-age-v1` ve `algorithm: age-x25519` kullanır:

| Rapor alanları | Karşılaştırılacak değer |
| --- | --- |
| `filename`, `bytes`, `sha256` | Şifreli `.age` dosyasının adı, byte uzunluğu ve SHA-256'sı |
| `source_filename`, `source_bytes`, `source_sha256` | İç yedek değil, şifresi açılan **dış `.recovery.tar.gz`** |
| `key_id`, `recipient` | Hangi saklanan kurtarma anahtarının gerektiği |
| `custody_confirmed` | Operatörün etkinleştirmede anahtarı sakladığını onaylaması |

Bu JSON imzasız aktarım metadata'sıdır; yayımlayıcı imzası değildir. Güvenilen
kaynaktan gelen paketle birlikte saklayın. Saklama onayı anahtarın hâlâ elinizde
olduğunu kanıtlamaz; başarılı şifreleme de tam kurtarma provası değildir.

## 2. Temiz hedefi ve şifre açma aracını hazırlayın

**Ubuntu 24.04 amd64, 8 GiB RAM, düz ext4 ve doğrulanabilir benzersiz disk kimliği**
kullanın. Hedef kendi OS makine kimliğine sahip olmalı; FLS kurulumu, MariaDB verisi
veya önceki kurtarma durumu bulunmamalıdır. Önce temiz hedef snapshot'ı alın.
Normal FLS kurucusunu çalıştırmayın. Gereken boş alan yedek/runtime boyutuna ve
açılmış içeriğe bağlıdır; [hedef gereksinimlerine](../docs/system-backup-restore.tr.md#ayrı-ve-temiz-hedef-hazırlama)
bakın. Bu Community profilidir; PHP veya disk kimliği koşulları farklı olan özel
sürüm kitlerine uyumluluk iddiası olarak uygulamayın.

Python 3, OpenSSL, systemd ve iproute2 önceden çalışmalıdır. Şifreli paketlerde
**güvenilen `age`, şifre açılmadan önce hazır olmalıdır**. Şifreli runtime'ın
içindeki araç, kendisini kapsayan şifreli dosyayı açamaz. İnternet erişimi hâlâ
bulunan temiz hedefte Ubuntu'nun standart araçlarını hazırlayın:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends age python3 openssl systemd iproute2
age --version
```

Çevrimdışı hedefte bu araçları temiz OS imajına önceden koyun veya eşleşen,
doğrulanmış Ubuntu paketlerini bütün bağımlılıklarıyla onaylı çevrimdışı
sürecinizden geçirin. Ağdan ayırmadan önce tamamlayın. Rastgele bir şifre açma
programı indirmeyin; artık çalışmayan kaynak sunucuya bağımlı kalmayın.

## 3. Dosyaları özel çalışma dizinine koyun

Sonraki adımlar **yalnız hedefte**, root Bash oturumunda çalışır. Dizin yeni
olmalıdır; mevcut dizin durup inceleme sebebidir, üzerine yazma sebebi değildir:

```sh
sudo -i
set -euo pipefail
umask 077
mkdir -m 0700 /root/fls-recovery-input
cd /root/fls-recovery-input
```

Şifreli paketi ve onun eşleşen şifreleme raporunu güvenilen yerel aktarım yöntemiyle
bu dizine koyun. Ayrı saklanan özel anahtarı paket dizininin dışında yerel dosya
olarak erişilebilir tutun. Anahtar yüklemesi gerekmez. Sonraki blokta zaman
damgasını, `KEY_ID` ve `KEY` yolunu kendi yerel değerlerinizle değiştirin;
`PLAIN`, raporun `source_filename` alanıyla tam aynı olmalıdır. Şifre açmak yerine
şifreli dosyanın uzantısını `.tar.gz` yapmayın.

Küçük salt okunur kontrol betiğini oluşturup **önce şifreli dosyayı** doğrulayın.
Betik özel anahtarı açmaz, sunucuya bağlanmaz ve geri yükleme yapmaz. Yalnız
`ciphertext verified` yazarsa devam edin:

```sh
PLAIN='fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz'
KEY_ID='REPLACE_WITH_32_HEX_KEY_ID'
CIPHER="$PLAIN.$KEY_ID.age"
REPORT="$CIPHER.encryption.json"
KEY='/root/fls-recovery-key.txt'

cat > verify-recovery-file.py <<'PY'
import hashlib, json, re, sys
from pathlib import Path
mode, filename, report = sys.argv[1:]
with open(report, "rb") as stream:
    raw = stream.read(8193)
if len(raw) > 8192:
    raise SystemExit("STOP: encryption report is too large")
r = json.loads(raw)
if not (r.get("schema") == "fls-backup-age-v1" and r.get("algorithm") == "age-x25519"
        and r.get("custody_confirmed") is True
        and re.fullmatch(r"fls-system-\d{8}-\d{6}Z\.recovery\.tar\.gz", r.get("source_filename", ""))
        and re.fullmatch(r"[a-f0-9]{32}", r.get("key_id", ""))
        and re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", r.get("recipient", ""))
        and hashlib.sha256(r["recipient"].encode("ascii")).hexdigest()[:32] == r["key_id"]
        and r.get("filename") == r["source_filename"] + "." + r["key_id"] + ".age"):
    raise SystemExit("STOP: encryption report does not describe a complete recovery package")
if mode not in ("ciphertext", "plaintext"):
    raise SystemExit("STOP: choose ciphertext or plaintext")
prefix = "" if mode == "ciphertext" else "source_"
p = Path(filename)
if not (p.name == r[prefix + "filename"] and p.is_file() and not p.is_symlink()
        and type(r.get(prefix + "bytes")) is int and r[prefix + "bytes"] > 0
        and re.fullmatch(r"[a-f0-9]{64}", r.get(prefix + "sha256", ""))):
    raise SystemExit("STOP: filename or report fields do not match")
with p.open("rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
if p.stat().st_size != r[prefix + "bytes"] or digest != r[prefix + "sha256"]:
    raise SystemExit("STOP: size or SHA-256 mismatch")
print(mode + " verified: filename, size and SHA-256 match")
PY
python3 verify-recovery-file.py ciphertext "$CIPHER" "$REPORT"
```

Dosya adı, boyut veya hash uyuşmazlığında durun. Eşleştirmek için raporu
değiştirmeyin; güvenilen saklanmış kopyadan özgün eşleşen dosyaları alın.

## 4. Şifreyi açın, ardından açık paketi doğrulayın

Aynı root Bash oturumunda çalıştırın. `noclobber` yeni çıktı oluşturur; mevcut
dosyanın üzerine yazmayı reddeder. Açık veri terminale değil özel dosyaya gider.
Yalnız `age` başarıyla biter **ve** kontrol betiği `plaintext verified` yazarsa
devam edin:

```sh
(set -o noclobber; age --decrypt --identity "$KEY" "$CIPHER" > "$PLAIN") &&
python3 verify-recovery-file.py plaintext "$PLAIN" "$REPORT"
```

Şifre açma başarısızsa kısmi çıktı kalabilir. Hatayı koruyun; yeniden denemeden
önce dosyayı inceleyin. Açmayın veya aynı yola körlemesine tekrar yazmayın.
Raporun key ID'sine ait saklanan anahtarı kontrol edin. Özel kurtarma anahtarı,
yedeğin içindeki uygulama kasa/imza/TLS anahtarlarından ayrıdır.

## 5. Yalnız beklenen paket dosyalarını çıkarın

Girdi dosyalarını ve anahtarı özel tutun. Aşağıdaki komut açık paketi yeniden
doğrular, ardından yeni `0700` dizine **yalnız beklenen 13 normal dosyayı** yazar.
Beklenmeyen ad, tekrarlı üye, link, aygıt, dizin dışına çıkış, yanlış izin ve büyük
üyeleri reddeder; arşiv sahiplikleri uygulanmaz. Başarısızsa kısmi dizini inceleme
için bırakın ve içinden hiçbir şeyi çalıştırmayın.

```sh
DEST='/root/fls-recovery-new'
python3 verify-recovery-file.py plaintext "$PLAIN" "$REPORT" &&
python3 - "$PLAIN" "$DEST" <<'PY'
import os, shutil, sys, tarfile
from pathlib import Path
plain, dest = map(Path, sys.argv[1:])
if os.geteuid() != 0 or not dest.is_absolute() or dest.parent.resolve() != Path("/root"):
    raise SystemExit("STOP: use root and a new directory directly under /root")
inner = plain.name.removesuffix(".recovery.tar.gz") + ".tar.gz"
allowed = {"README.txt": 0o644, "manifest.json": 0o644}
for name in ("start.py", "bin/fls_recovery_engine.py", "bin/system-backup.py",
             "bin/provision-disk-management.py", "bin/fls_storage.py",
             "runtime.tar.gz", "plan.json", "README.txt"):
    allowed["fls-recovery/" + name] = 0o755 if name == "start.py" else 0o644
for suffix in ("", ".sha256", ".verification.json"):
    allowed["backup/" + inner + suffix] = 0o600
dest.mkdir(mode=0o700)
seen, total = set(), 0
with tarfile.open(plain, "r|gz") as archive:
    for item in archive:
        total += item.size
        large = item.name in ("fls-recovery/runtime.tar.gz", "backup/" + inner)
        if not (item.name in allowed and item.name not in seen
                and item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not item.pax_headers
                and item.uid == item.gid == 0 and item.mode == allowed[item.name]
                and 0 < item.size <= (2 * 1024**3 if large else 4 * 1024**2)
                and total <= 4 * 1024**3 + 32 * 1024**2):
            raise SystemExit("STOP: unexpected archive member, mode or size")
        target = dest / item.name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with archive.extractfile(item) as source, target.open("xb") as output:
            shutil.copyfileobj(source, output, 1024**2)
        if target.stat().st_size != item.size:
            raise SystemExit("STOP: truncated archive member")
        target.chmod(allowed[item.name]); seen.add(item.name)
if seen != set(allowed):
    raise SystemExit("STOP: incomplete recovery package")
print("extraction verified: 13 regular files in " + str(dest))
PY
```

Oluşan düzen:

```text
fls-recovery-new/
  README.txt
  manifest.json
  fls-recovery/
    start.py
    plan.json
    runtime.tar.gz
    README.txt
    bin/                  # four Python helpers
  backup/
    fls-system-YYYYMMDD-HHMMSSZ.tar.gz
    fls-system-YYYYMMDD-HHMMSSZ.tar.gz.sha256
    fls-system-YYYYMMDD-HHMMSSZ.tar.gz.verification.json
```

Hiç şifrelenmemiş tam paket için güvenilen `.recovery.tar.gz.sha256` ve
`.verification.json` dosyalarıyla uygulanabilir
[açık paket yönergelerini](../docs/system-backup-restore.tr.md#otomatik-tam-kurtarma-paketi)
izleyin. Bu akış şifreleme raporu veya özel anahtar gerektirmez. Yukarıdaki JSON
kontrolü şifreleme raporu içindir; açık paket doğrulama raporuna uygulamayın.
Açık bir yedek için yeni şifreleme anahtarı istemeyin veya üretmeyin.

## 6. İçindeki sihirbazı başlatıp açıkça onaylayın

Yalnız doğrulama/çıkarma başarılıysa temiz hedefte **paketin içindeki gerçek**
bootstrap'ı başlatın:

```sh
python3 "$DEST/fls-recovery/start.py" --kit "$DEST/fls-recovery"
```

`--kit` çıkarılan kiti gösterir; verilmezse `start.py` kendi dizinini kullanır.
Diğer tek başlatma seçeneği `--bind`'dır (varsayılan `0.0.0.0`); açık değer loopback
veya hedefte atanmış adres olmalıdır. Loopback için yerel tarayıcı veya uygun
güvenlikli yönetim tüneli gerekir. Bu seçenek `8444` sihirbazını denetler;
`8443` prova uygulamasının dinleme adresini değiştirmez. Kurtarma portlarını
güvenilen yönetim erişimiyle sınırlandırın.

Konsolu açık tutun. **8444** portunda HTTPS adresi, TLS SHA-256 parmak izi ve yeni
tek kullanımlık giriş kodu basar. Kodu girmeden önce tarayıcının sertifika parmak
izini konsolla karşılaştırın. Kodu URL'ye, komut argümanına veya herkese açık mesaja
koymayın. Oturum en çok sekiz saattir; bu paket son kullanma süresi değildir.

Tam paket, yanındaki `backup/` dosyasını normal dosya adı, boyut ve hash denetimleriyle
otomatik yükler. **İkinci tarayıcı yüklemesi veya özel anahtar yüklemesi gerekmez**:
dış paketin şifresi yerelde açılmıştır. `manifest.json`, `backup/` ve
`fls-recovery/` dizinlerini birlikte tutun.

1. Konsoldaki tek kullanımlık kodla giriş yapın.
2. **Yedeği doğrula ve önizle** adımını seçin. Hedef kimliğini, beklenen yedeği,
   sürümü ve kapsamı denetleyin. Önizleme, geri yüklemenin tamamlandığı anlamına gelmez.
3. Tam olarak `TAMAM` yazıp **Prova geri yüklemesini başlat** adımını seçin.
   Hedefe kurulum/geri yükleme yapan açık adım budur.
4. `running · packages` sırasında bekleyip **Durumu yeniden oku** kullanın.
   Geciken yanıt; apply'ı yeniden yollama, istek kimliğini değiştirme, işi
   sonlandırma veya işaretleri silme yetkisi değildir.
5. Başarıda ayrı HTTPS prova panelini **8443** portunda açın. Hedef sertifikasını
   doğrulayıp yedekteki yönetici/parolayla giriş yapın; sihirbazın tek kullanımlık
   kodu FLS hesap parolası değildir.

## 7. Sonucu denetleyip prova olarak tutun

Salt okunur prova bandını, duraklatılmış alımı, maskeli dış işçileri, sağlıklı üç
prova servisini, sıfır başarısız birimi ve TCP 5514 dinleyicisinin yokluğunu
doğrulayın. Yapılandırmayı, yönetici erişimini ve imza/TLS anahtarlarını kontrol edin.
`raw`, `queue`, `archive/manifests` dizinlerinin boş ve geçmiş olay/arşiv
satırlarının geri yüklenmemiş olduğunu doğrulayın. Geçmiş loglar bilerek kapsam dışıdır.
Kurtarmayı kabul etmeden önce hedefte normal reboot sınayıp denetimleri tekrarlayın.
Eski ağ, boot, `fstab` ve iki disk mount ayarları yeni hedefe körlemesine uygulanmaz.

Sonuç **duraklatılmış tek diskli prova** olarak kalır. Geri yükleme üretim alımını,
ücretli zaman damgasını veya dış aktarımı açmaz. Gerçek FortiGate trafiğini buraya
göndermeyin; kaynak varken ikinci etkin üretim kopyası olarak çalıştırmayın.
Üretime geçiş ayrı prosedürdür.

0.76.1 kabulünde kaynak erişilemezken çevrimdışı temiz hedefte tam paket ve normal
reboot sınandı. O VM koşusunda şifreli dış paketle kurtarma ayrıca tekrarlanmadı.
Resmî kararlı arşiv, kabulü doğrulanmış runtime eşitliğiyle taşır; VM'de tekrar
koşulmadı. Sınırlar için [kurulum kabulüne](../docs/installation.tr.md) ve
[tam yedekleme/kurtarma rehberine](../docs/system-backup-restore.tr.md) bakın.

## Eski yedekler, hatalar ve sorun giderme

`.recovery` içermeyen `fls-system-…tar.gz.KEYID.age` gibi bir ad, tam paket değil
eski **iç yedek** olabilir. Ayrı indirilen, eşleşen sekiz dosyalı kitini koruyun.
Yerelde tam özgün `.tar.gz` adına açın, kendi rapor/checksum'unu doğrulayıp
[eski bağımsız kit akışını](../docs/system-backup-restore.tr.md#eski-bağımsız-kitle-provayı-çalıştırma)
izleyin. Tam paket çıkarma betiğini buna uygulamayın. Önceki `v0.76.0` dosyaları ve
eski yedek/kit çiftleri değişmez; uygulamayı güncellemek onları yeniden paketlemez.

Her kit, yedeğinin/runtime'ın kesin hash'lerine ve kaynak makinenin hash'lenmiş
kimliğine bağlıdır. Önceden tek hedef VM'ye veya disk UUID'sine bağlı değildir:
saklanan eşleşen paket başka uyumlu temiz hedefte kullanılabilir. Kaynak makine
reddedilir. Denetimleri aşmak için kimlik, plan hash'i veya tekrar işaretlerini değiştirmeyin.

| Belirti | Yapılacak işlem |
| --- | --- |
| Yalnız `.age` ve `.encryption.json` var | Bunlar beklenen eş dosyalardır. Ayrı saklanan kurtarma özel anahtarını bulun; rapor anahtar değildir. |
| Yanlış anahtar / `age` açamıyor | Raporun key ID'sini ve anahtar değişiminden önce saklanan eski anahtarları kontrol edin. Özgün şifreli dosyayı koruyun. Kayıp özel anahtar için reset/yeniden çıkarma kısayolu yoktur. |
| Boyut/SHA-256 uyuşmuyor | Çıkarma/başlatmadan önce durun. Aktarımın tamamlandığını ve raporun tam bu dosyaya ait olduğunu kontrol edin. |
| Çıktı veya hedef dizin zaten var | Üzerine yazmayın. Denemeyi koruyun; incelemeden sonra gerçekten yeni özel yol seçin. |
| Beklenmeyen arşiv üyesi veya iç yedek eksik | Durun. Özgün 13 dosyayı düzeniyle birlikte tutun; denetimi gevşetmek yerine yeni eşleşen paket alın. |
| `openssl_required` veya `age` eksik | Güvenilen temel OS araçlarını temiz hedefte hazırlayın. Şifreli runtime, şifre açma işlemini başlatamaz. |
| Kaynak kimliği / kullanılmış hedef / eski kurtarma durumu reddediliyor | Kendi OS kimliği olan ayrı, gerçekten temiz hedef kullanın. Denemeyi tekrarlatmak için durum silmeyin veya kimlik denetimini değiştirmeyin. |
| `running · packages` veya geciken apply yanıtı | Aynı işin durumunu okuyun; ikinci apply yollamayın. Gerçek hata kodu ve süre aşımlarını koruyun. |
| `8444` erişilemiyor | Hedef konsolunu, seçilen bind adresini ve yönetim erişimini kontrol edin. Sihirbazı herkese açmayın veya sertifika/kod denetimlerini değiştirmeyin. |
| Geri yükleme hatalı veya sonucu belirsiz | Sabit aşama/hatayı ve özel `/var/lib/fls-recovery` kanıtını saklayın; sır içerebilir. Önce tanı koyun, sonra yeni deneme için temiz **hedef** snapshot'ına dönün. |

Kurtarma paketini, özel anahtarı, tek kullanımlık kodu veya özel tanı dizinlerini
GitHub issue'larında yayımlamayın. Günlük veritabanı dump'ı yararlıdır ama bu tam
uygulama kurtarma paketinin yerine geçmez.
