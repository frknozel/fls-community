# FLS Community system backup and recovery rehearsal

[English](system-backup-restore.md) · [Türkçe](system-backup-restore.tr.md)

FLS System Backup preserves the application, database schemas, users and permissions,
device and transfer settings, FLS database accounts, and the required credential,
signing and TLS keys. Only configuration-table rows are copied from the database.
Raw logs, events, report history, archives, timestamp evidence, receiver queues,
sessions, caches and earlier backup files are excluded. This is not an Ubuntu disk
image and does not recover the boot layout or historical logs.

For a short explanation of the kit and its relationship to a selected backup, see
[Recovery](../recovery/README.md). The supported automated restore is a **single-disk,
paused rehearsal on a separate clean target**, not production activation or an
in-place restore.

## Automatic complete recovery packages

From 0.76.1, the application creates `fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz`
with every new system backup. It includes the verified original backup, its exact
kit and plan, offline runtime, checksums, verification report and instructions.
The backup job succeeds only after the complete package verifies; a missing kit
or failed dependency download is a failed job, with the verified inner backup
retained for diagnosis. Earlier published `v0.76.0` assets retain the separate-kit
workflow below; existing archives are not changed by an application update.

Use the panel's **Recovery package / Kurtarma paketi** link and keep the package,
its SHA-256 and report outside the source server. FTPS transfers the same complete
package. With backup encryption active, the entire package is encrypted; keep the
external private key separately. Before opening an encrypted outer package, use a
trusted `age` installation, the saved `.age` checksum and its encryption report.
For offline recovery, that decryption tool must already be available on the target.
The package does not contain its own external recovery key.

The first backup automatically downloads missing runtime dependencies using trusted
APT metadata; it does not update source package lists, install or upgrade packages,
or change services. Later backups verify and reuse the cache. An unavailable or
stale package repository causes an explicit failure. Every saved package freezes
its own code, runtime and backup hashes, so later source upgrades do not change it.

On a separate clean target meeting the prerequisites below, use the actual saved
package filename in place of the timestamp placeholder:

```sh
sudo -i
sha256sum --check fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz.sha256
mkdir -m 0700 /root/fls-recovery-new
tar -xzf fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz -C /root/fls-recovery-new
python3 /root/fls-recovery-new/fls-recovery/start.py
```

The source may be unavailable. The included backup is loaded automatically, so no
second browser upload is needed. Compare the console's TLS fingerprint, sign in to
the HTTPS wizard with its newly generated one-time code, then explicitly validate,
review and confirm the restore. The result remains a paused single-disk rehearsal;
collection, paid work and external transfers do not start automatically. The
scope and historical-log exclusions at the beginning of this guide still apply.

## Earlier releases: separate backup and kit

1. Sign in as an administrator and choose **Settings → Archive and Backup → FLS
   System Backup**. In the current Turkish panel these are **Ayarlar → Arşiv ve
   Yedekleme → FLS System Backup**. Creation runs in the background. Use only a
   backup marked **Verified / Doğrulandı**.
2. Download the backup, its SHA-256 file and verification report. Keep them outside
   the FLS server. The panel's FTPS option uses the configured, verified destination.
3. Prepare the runtime described below, then use **Restore from backup / Yedekten
   geri dön** for that selected backup. Save the resulting kit outside the server
   too; do this while the source panel is still available.
4. If encryption is enabled, also keep the `.age` copy and its verification files.
   Keep the `age` recovery private key separately. A backup cannot replace a lost
   recovery key after that key has been removed from the source.

**The system backup contains secrets.** It includes FLS signing and credential keys,
TLS private keys, password hashes and database account information. `.tar.gz` is
compression, not encryption. Encrypted connection credentials can be opened with
the credential key inside the backup. Never upload the backup, keys, or private
recovery metadata to GitHub, a public web directory, or an issue report. The FLS
keys inside the backup are different from the separately retained `age` private
key; that external recovery key is not added to the backup or kit.

Check the downloaded backup against its saved checksum, using the actual filename:

```sh
sha256sum --check fls-system-YYYYMMDD-HHMMSSZ.tar.gz.sha256
```

Keep the checksum and report from the trusted source download. A checksum obtained
from an untrusted location is not proof of origin. The report verifies payload
hashes, an independent restore into temporary network-isolated MariaDB, exact
configuration rows, empty non-configuration tables, SQL accounts and key pairs.
It does not replace an end-to-end restore on another Ubuntu machine.

## What the kit is bound to

The standalone panel action produces an eight-file kit; the new complete package includes the same kit layout. Its five Python files and offline
Ubuntu 24.04 amd64 / PHP 8.3 runtime are reusable code and dependencies. Its
`plan.json` binds the kit to the selected backup's filename, size and SHA-256,
the source machine's hashed identity, the runtime hash, and any validated encrypted
copy descriptors. Encrypted-copy metadata contains public recipient/key identifiers,
not the recovery private key. `README.txt` also names the selected backup.

The kit is **not pre-bound to one recovery VM or target disk UUID**. The same kit
and matching backup may be used on another compatible, clean target; changing the
target alone does not require a new kit. Each wizard session binds itself to the
actual target identity and checks it throughout the operation. A different backup
requires its own matching kit/plan. Do not edit hashes or machine identifiers to
make a mismatched combination pass.

The kit contains neither the backup nor the external recovery private key. There
is currently **no standalone generic recovery kit download**. A GitHub source ZIP,
source tarball or full Community installation release is not this recovery kit.
A future split into a public common kit and a private plan is a design possibility,
not the workflow shipped here.

## Prepare the offline runtime on the source

For earlier releases, the normal installer does not automatically prepare this
large runtime. The standalone kit requires the preparation below. Updated backup
creation performs this preparation automatically and requires the complete
package before reporting success; existing legacy downloads remain available.

On the **installed Community source**, with internet access, run:

```sh
sudo python3 /var/www/fls/tools/prepare-recovery-packages.py --plan &&
sudo python3 /var/www/fls/tools/prepare-recovery-packages.py --prepare
```

The plan is read-only. Preparation downloads authenticated packages into a new
private working directory, checks the offline dependency closure with an empty
APT package state, and publishes the runtime using the installed helper. It does
not install or upgrade source-host packages, alter installed FLS files, or start
or stop source services. Run it on the source, **not on the empty recovery target**.

The current tool requires Community 0.76.1 / schema 47. It checks the root-owned installation
receipt against the complete installed file inventory, including file hashes and
modes; its two imported helpers also have independent fixed hashes. The plan shows
`source_version` and `source_inventory_sha256`. Do not bypass these checks for a
modified installation. The tool is included from RC7 onward. Historical RC6 can
use the separately obtained, trusted preparation script:

```sh
sudo python3 prepare-recovery-packages.py --plan &&
sudo python3 prepare-recovery-packages.py --prepare
```

The signed RC6 release itself has not been changed. Preparation uses the source's
existing Ubuntu package lists; it does not refresh them. If a download fails because
old package URLs return HTTP 404, preserve the failed run and its private
`guest-debs-download.log`, refresh stock Ubuntu metadata with `sudo apt-get update`,
then run preparation again. This refresh does not itself install or upgrade
packages. Other errors need their actual cause checked; do not remove hash,
permission or dependency checks. Each attempt uses a fresh private work directory.

For controlled manual/offline preparation, inspect the required package list first:

```sh
sudo python3 /var/www/fls/bin/prepare-recovery-runtime.py
```

Collect compatible, authenticated Ubuntu 24.04 amd64 `.deb` files and **all** their
clean-target dependencies in a trusted root-owned directory. Then publish with the
actual directory in place of this example:

```sh
sudo python3 /var/www/fls/bin/prepare-recovery-runtime.py \
  --publish --packages /root/fls-recovery-packages
```

This helper checks the supplied packages and `age` executable and builds the
runtime; it does not install OS packages. Supplying only the top-level packages is
insufficient. Runtime bytes can change between preparations, so keep the complete
kit you downloaded with its matching plan rather than mixing runtime files from
another generation. After successful preparation, download the selected backup's
kit from the panel.

## Prepare a separate clean target

Use Ubuntu Server 24.04 amd64 with a plain ext4 root partition and a unique,
verifiable WWN, WWID or stable serial in udev/sysfs. LVM, RAID and encrypted root
layouts are outside this automated profile. VirtualBox and ESXi targets must meet
the same checks; ESXi is not required. See [installation](installation.md) for disk
identity requirements.

Use the tested 8 GiB RAM profile and sufficient CPU/disk space. The recovery engine
requires at least 8 GiB free initially; the bootstrap also checks more than three
times the backup size plus four times the runtime size plus 1 GiB. Expanded backup
contents have an additional free-space check. The installer's 40 GiB free-space
requirement is a different check, not a substitute for these recovery calculations.

The target must have no FLS installation, existing MariaDB data directory,
application database or previous partial recovery state. **Do not run the regular FLS installer first.** A cloned target
needs its own OS machine identity; the source machine is rejected. Take a clean
target snapshot before restoring. Avoid IP conflicts, keep the source protected,
and do not redirect FortiGate logs to the rehearsal target.

Python 3, OpenSSL, systemd and iproute2 must already be available. On a minimal
**new target only**, install the stock base-OS prerequisites before starting the kit:

```sh
sudo apt-get update
sudo apt-get install -y python3 openssl systemd iproute2
```

The bundled offline FLS dependencies do not replace these bootstrap prerequisites.

## Run a legacy standalone-kit rehearsal

1. Copy the trusted matching kit to the new target. Keep the matching backup and,
   if needed, the external `age` key accessible from the management computer.
2. Replace `/path/to/SELECTED-KIT.tar` below with the actual kit path. Use a new
   private directory; these commands run **only on the recovery target**:

   ```sh
   sudo -i
   mkdir -m 0700 /root/fls-recovery-new
   tar -xf /path/to/SELECTED-KIT.tar -C /root/fls-recovery-new
   cd /root/fls-recovery-new/fls-recovery
   python3 start.py
   ```

3. Keep the console open. It prints an HTTPS address on port `8444`, a TLS SHA-256
   fingerprint and a one-time login code. From the management computer, compare
   the presented certificate fingerprint with that console before entering the
   code. The session lasts at most eight hours; that is a session limit, not a kit
   expiry or target-VM binding. Never put the code or private key in a URL, shell
   argument or chat message.
4. Upload the selected `.tar.gz` or a `.age` copy recognized by this kit. For an
   encrypted copy, select the external `age` key file in the wizard. The recovery
   flow uses it in target memory rather than saving it as a key file on disk.
5. Choose **Validate backup and preview / Yedeği doğrula ve önizle**. Review the
   target identity, version and scope. Enter the exact confirmation `TAMAM`, then
   choose **Start rehearsal restore / Prova geri yüklemesini başlat**. The engine
   validates archive paths, member inventories and hashes; old network, boot,
   `fstab` and HDD mount settings are not blindly applied to the new hardware.
6. Package installation can take several minutes in `running · packages`. Disabled
   upload/apply controls are expected while a job is running. Use **Read status
   again / Durumu yeniden oku** after a delayed response; do not submit another
   apply, change its request identity, or terminate an operation merely because
   the browser response is late.
7. On success, open the separate HTTPS rehearsal application on port `8443`.
   It uses a new target certificate. Sign in with an administrator from the backup
   and the password that was valid when that backup was created. Check users,
   device settings and version. Empty historical logs are expected.
8. After checking the restored state, test a normal reboot of this target and
   verify the same state and `8443` panel again. The temporary `8444` wizard stops
   on reboot; the enabled `fls-rehearsal-web` service continues serving the paused
   application. A manually powered-on VM is not by itself proof that an automatic
   normal reboot completed.

## Expected state and failure handling

The rehearsal remains paused. The collector and normal data-producing workers
remain masked/stopped; TCP 5514 must not accept logs. Paid timestamping, automatic
packaging, external transfers, old power requests and pending operational jobs are
not automatically activated. Fresh replay-protection state is created for the new
target. Source configuration and keys are preserved, with the documented safe
resets for disabled external work. Never treat the restored copy as a second
active production FLS while the source is running. Production activation is a
separate procedure outside this wizard.

The supported rehearsal UI identifies disabled workers without pretending that a
fresh disk-worker inventory exists. Intake, disk-management and power writes are
blocked before they can queue jobs, with `recovery_rehearsal_read_only`. The engine
creates a random temporary administrator only for its self-test and removes that
account afterwards; the kit contains no shared bootstrap administrator password.

If a restore fails, retain the fixed error code, phase and private evidence under
`/var/lib/fls-recovery`. Do not publish that directory: it can contain credentials,
backups and private traces. Do not clear markers, relax identity/hash checks, or
replay an unknown/partial apply. Diagnose first; for a new attempt use the clean
**target** snapshot and a corrected, matching kit. Preserve the source and old
disks. Do not format them or change the live source to repair a rehearsal.

## 0.76.1 automatic package acceptance

The local 0.76.1 QA candidate passed real backup creation with an initially absent runtime cache. Its saved complete package restored a separate clean target without internet while the source was inaccessible. Shipped `start.py` ingested the included backup with no manual upload and one explicit apply. Independent before/after observations verified the installed inventory and nine keys, 14 exact original configuration tables, documented reset values and row counts in six further tables, and 23 SQL credential logins. Non-reset columns in those six tables were not independently compared with the original backup. The restored state remained equal after a normal reboot without a hypervisor reset or power cycle. The observer's TLS checks were GET-only; it did not authenticate or repeat the UI POST contract. See the [installation acceptance scope](installation.md) for counts and limits. The official 0.76.1 package is published. Runtime-byte, mode and path equivalence was verified before publication; anonymous signed-asset readback passed afterwards. The final archive was not rerun on a VM; the local QA candidate was not published.

## Historical accepted scope and earlier releases

The [publication record](publication-status.json) separates historical attempts
from the final acceptance. A new backup and kit from signed RC10 completed an
actual clean-target restore, verified the configuration with its safe reset rules
and nine key files, kept five event/archive tables and raw/queue/archive-manifest
paths empty, and
passed the rehearsal UI checks, including six rejected write requests and temporary
admin cleanup. A later separate normal reboot passed full state/UI equality with
three rehearsal services active and zero failed units. The earlier first automatic
return failure and subsequent manual cold-start recovery remain separate records;
they were not relabelled as a successful normal reboot.

The stable 0.76.0 package was published after runtime file bytes and modes were
verified equal to that tested RC10 candidate. This is an acceptance bridge through
verified runtime equivalence, **not a claim that the final stable package itself
was run again in a separate VM**. It does not establish production activation,
restoration of the original two-disk layout, or arbitrary power-loss/media-corruption
guarantees.

Historical RC6 backup creation, single-disk restore and post-reboot access also
passed. Its backup omitted the physical depot mount unit, so it was not evidence
for reconstructing that original hybrid layout. The supported single-disk engine
creates a new target-bound `system-root` layout instead. RC6's older application
also lacked the later rehearsal UI: disk state could show `state_invalid` and an
intake control could appear usable while its worker remained masked. A new kit
does not upgrade application files inside an old backup. For such a backup,
`rehearsal_ui_supported: false` records the missing UI contract. The newer RC10
backup/kit acceptance above covers the corrected UI; earlier signed packages and
backups remain unchanged.

## Archive and installed-source contract

| Backup member | Purpose |
| --- | --- |
| `backup/system.tar` | Application, required service/configuration files and keys |
| `backup/database.sql.gz` | Table schemas and original configuration rows |
| `backup/database-accounts.sql` | FLS SQL accounts and their scoped grants |
| `backup/restore-safe.sql` | Safe initial state for a new restored target only |
| `backup/MANIFEST.json`, `backup/inventory/` | Scope, hashes, accounts, directories and package inventories |
| `backup/RESTORE.md` | Guide retained with the backup |

Archive-supplied Python is data; it is not imported as the trusted recovery engine.
Never apply `restore-safe.sql` to the live source or a database containing existing
logs. Community does not require Git history: `deploy/release-files.json` lists the
installed release's source hashes and modes, which the backup verifies. Missing,
modified, unexpected or incorrectly permissioned source files can stop validation;
bypassing the inventory is not a repair method.

A daily log-free **DB dump** helps with table/configuration recovery but does not
contain the full software, SQL-account passwords and file keys. It cannot replace
this system recovery set. Historical log/archive retention and [second-disk
migration](storage-migration.md) are managed separately.
