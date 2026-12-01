# Installation and acceptance on a clean Ubuntu VM

**English** | [Türkçe](installation.tr.md)

`v0.76.0` is the first stable Community release for Ubuntu 24.04 amd64, a plain ext4 root partition and a verified persistent physical disk identity. Different block-device names for the same kernel partition are accepted; root ownership, the real block device, a unique UUID and persistent physical identity remain required. A target containing FLS or a database is rejected. The installer does not upgrade an existing installation.

## 0.76.1 automatic recovery package acceptance

A locally signed `v0.76.1-rc.1` QA candidate, with application version `0.76.1`, passed a fresh source installation and the real first-administrator/password flow. The first backup job prepared its missing offline runtime automatically, created the verified complete recovery package and passed six authenticated downloads. No separate manual runtime preparation was used.

After the source received a graceful poweroff request and became inaccessible, the actual saved package restored a separate clean Ubuntu target without internet access. The shipped `start.py` loaded its sibling backup automatically: zero browser uploads and one explicit apply. Independent observations before and after a controlled normal reboot verified 388 installed release files, nine key files, 14 configuration tables exactly against the original backup, the documented reset values and row counts in six further tables, and 23 SQL credential logins. Non-reset columns in those six tables were not independently compared with the original backup. The restored state, including their current configuration digests, remained equal across reboot. The new target's system-root identity, masked external workers, empty event/job history and raw/queue/archive-manifests paths, three rehearsal services, no failed units and no TCP 5514 listener passed. Verified loopback HTTPS GETs covered the login page and assets; this independent observer did not authenticate or issue UI POSTs. The normal reboot returned without a hypervisor reset or power cycle, while the source remained inaccessible.

The exported source passed all 22 public workflow fixture scripts with PHP 8.3: 482 tests, including 479 executed and three intentionally skipped opt-in HTTPS tests. These local fixtures all ran as root under the accidental-live-access guard; this does not reproduce GitHub's unprivileged-user execution. The official 0.76.1 package was published after its runtime bytes, modes and paths were verified equal to this tested candidate outside 13 reviewed documentation/inventory metadata paths. Anonymous HTTPS readback verified all four assets and the tagged installer, including the official signature. The public Community GitHub workflow also passed. **The final stable archive itself was not rerun on a VM; the local QA candidate was not published as a release.** Production activation, the original two-disk topology, an encrypted-package recovery run and external FTPS/provider operation are outside this acceptance.

## Historical 0.76.0 acceptance scope

The stable package retains the tested RC10 application, storage, recovery and native runtime bytes and file modes, apart from reviewed release metadata, build tooling and download constants. Package signatures, the complete inventory and this equivalence were verified before publication. **The exact stable archive was not installed and rerun on a VM.** Its runtime acceptance carries forward from the candidates described below. [Publication status](publication-status.json) records the current evidence separately from historical observations.

The unchanged RC9 collector/intake/storage code passed real FortiGate intake, exact raw/index content and positions for 192 records, migration to a second disk, managed depot stop/repair, quiesced ext4 read-only startup protection/repair, and physical depot absence at cold boot followed by reattachment/repair. The installed collector passed 23 isolated transient-fault scenarios with no skips. The first capacity timeout remains recorded; successful follow-up runs kept the original time bound.

The signed RC10 candidate passed 12 clean-install phases, 16 health checks, a normal reboot with intake paused, and equality checks for 19 protected files. The first administrator password was changed through the real HTTP form; the old password was rejected and the new password worked. A new log-free backup was created through the API and checked through three authenticated downloads, including 80 table definitions, 20 configuration tables, keys and the included source inventory.

That exact backup and its backup-bound kit were restored through the shipped HTTPS workflow on a separate clean Ubuntu target. Before and after a later normal reboot, checks covered configuration and nine key files, empty `events`, `source_files`, `timestamp_attempts`, `timestamp_stamps` and `archive_packages` history, empty raw/queue/archive-manifests paths, the new target's system-root identity, masked external workers and three healthy rehearsal services. The 8443 login/banner/assets/API checks, six mutating POST rejections with HTTP 409, database equality and temporary QA-account cleanup passed. This is single-disk, read-only rehearsal acceptance; it does not activate the original two-disk production layout.

The first normal-reboot request for this native backup/kit was accepted but did not return to SSH; the reported VM state was not distinguished between Aborted and Powered Off. A manual Start without snapshot restore then passed full cold-boot state/UI checks. A separate subsequent normal reboot returned and passed the full checks again. These three observations remain distinct. An earlier QEMU/TCG package-install timeout at the original 1200-second limit, earlier host/SSH failures and the deferred reboot investigation also remain historical records.

The supported fault scope is transient queue/raw-output failure, repair and controlled shutdown/restart. A completed TCP send is not a durable application receipt. Arbitrary crashes, power loss or media corruption do not carry a general exactly-once guarantee. Optional TSA SDK/provider setup is outside core stable acceptance; provider and external-transfer jobs are not enabled automatically.

## Prepare the VM

- Use Ubuntu Server 24.04 LTS amd64, 8 GiB RAM and a disk that can grow with usage, with at least 40 GiB free.
- Select a plain ext4 system partition in the Ubuntu installer. LVM, RAID and encrypted block devices are outside this initial profile. EFI/boot partitions may exist; FLS does not change them.
- Give the virtual disk a unique, persistent serial number or WWID. Do not clone disk identities across VMs. Installation stops if udev/sysfs cannot verify the physical identity.
- Provide a fixed/reserved IPv4 address, HTTPS access from the management computer, and access to Ubuntu/GitHub downloads. The installer does not change network, DNS or hypervisor settings.
- **Take a clean-OS snapshot before installation.** Start with one disk; add the second disk later.

The logical data root is `/srv/fls-server`. MariaDB/indexes and the temporary delivery queue stay on the system disk under that root. The separate depot mounts at `/srv/fls-storage`; log and backup paths are bound from it. Moving from an earlier RC to 0.76.0 requires a clean Ubuntu snapshot and a fresh installation; `--apply` does not convert an old backup or upgrade an existing FLS.

On VMware ESXi, if the guest exposes no disk WWN/serial, shut down the test VM. In **Edit Settings → VM Options → Advanced → Configuration Parameters**, set `disk.EnableUUID` to `TRUE`, then start it. Check `lsblk -o NAME,TYPE,WWN,SERIAL`. This does not require recreating the filesystem. See [Broadcom's instructions](https://knowledge.broadcom.com/external/article/418101/mapping-a-linux-guest-os-disk-to-its-cor.html). A long ESXi NAA identity is retained as the full WWID; it is not truncated to 16 digits.

Use the pinned installation command in the [README](../README.md). The installer adds no separate package repository/PPA. It uses Ubuntu's PHP 8.3, MariaDB 10.11 and other packages. Ubuntu's system rsyslog remains separate; the release installs FLS's collector with the checked-write patch under its private `/opt/fortigate/` prefix. Native tools are shipped in the verified release archive, rather than the source repository.

When several suitable network addresses exist, the installer does not choose one automatically:

```sh
sudo bash fls-install.sh --apply \
  --bind-ip 192.0.2.10 --hostname fls.example.invalid \
  --management-network 192.0.2.0/24
```

Replace the documentation addresses with your own values. The bind address must be assigned to the machine; the management CIDR defines panel access. The installer creates no DNS record. It generates a new per-installation CA and SAN certificate. The CA is initially untrusted by the browser: verify `/etc/nginx/fls-tls/ca.crt` on the management device and install it as trusted, or use your own certificate-management process.

## Preflight and retry rules

The downloaded bootstrap script can fetch and check the signed package without applying it:

```sh
sudo bash fls-install.sh --check
```

A successful check exits 0; a blocker exits 2. `blockers` lists unmet conditions, while `probe_errors` identifies unreadable system information. Apart from downloading and temporary extraction, this check writes no target configuration and installs no package, service or database. It can report traces of an existing installation.

If `--apply` stops at preflight, it returns `installation_started:false`, `target_modified:false` and `retry:fix_preflight_and_retry`. No password file is expected. Fix the condition and check again. **A preflight-only blocker does not require restoring a clean snapshot.** If package/service installation has begun, preserve the evidence and restore the clean snapshot before retrying. Do not apply the installer over a partial or completed installation.

The final installer health check runs the disk worker once and verifies a fresh, present system-disk inventory through the panel's PHP read model, in addition to HTTPS/version checks. Failure is not reported as a completed installation. This check runs only against the new installation database with no disk jobs.

## First boot and acceptance sequence

The current product UI uses Turkish labels; they are retained below so the controls can be found exactly.

1. Read the initial `admin` password with `sudo cat /etc/fls/bootstrap-credentials.txt`, then change it in the panel. The installer does not print the password into its output log.
2. Confirm one system disk, no events and **paused intake**. Check that ordinary users cannot access disk/backup/power administration.
3. Reboot only the test VM. Check HTTPS, the panel, disk roles and that intake is still paused. Keep a separate snapshot of this installed state.
4. **Before applying the first source admission**, choose **Log sunucusu → Log alımı → Başlat** (Log server → Intake → Start) and wait for **Çalışıyor** (Running). The receiver must be running when the first source permission is applied in this release.
5. Add the test FortiGate with its real serial and VDOM. It may remain **Hazırlık / devre dışı** (Preparation / disabled); an API key is not required for the first syslog test. Configure sender admission and separately grant the administrator account permission to view this device.
6. Inventory the FortiGate configuration below, then select a genuinely unused extra syslog target. Preserve the existing FLS target and global/VDOM routing while sending an extra copy to the test VM on TCP 5514. Verify raw files, visible records, advancing indexes and no queue/write errors. A Running indicator alone is not intake acceptance.
7. Reboot the test VM with intake enabled; verify HTTPS, services and that existing records are read without being inserted again.
8. Create a log-free FLS System Backup and a daily DB dump. Test downloads and, where used, a test FTPS transfer. If encryption is enabled, keep the recovery private key outside the server.
9. Add a new empty second virtual disk and follow the [migration guide](storage-migration.md). Check reboot and missing-depot protection separately.
10. If anything fails, record the error code, phase and relevant service diagnostics without sharing secrets. Restore the clean snapshot and start with the corrected release. A started/partial installation is not retried automatically.

### View logs without an API key

**Etkin** (Enabled) activates FortiGate API polling and therefore requires an enabled API key. Syslog intake and log access for authorized users do not require that state. A device in Preparation / disabled can supply logs while API/live checks remain pending.

Complete three separate actions: configure the extra FortiGate target; use **Kaynağı kaydet ve sunucuya uygula** (Save source and apply to server) to admit the TCP sender; and grant device-view permission to the user account. After admission, verify newly generated matching records.

The default **Engeller ve kayıtlar** (Blocks and records) filter may show security blocks only. For the first check, choose **Hangi kayıtlar? → Tüm kayıtlar** (Which records? → All records), a suitable time range and the correct FortiGate. An empty filtered result alone does not prove that intake stopped.

### Inventory the extra FortiGate test target

Use the [FortiGate connection guide](fortigate-setup.md) for the complete commands, admission checks, stop procedure and separate read-only API account. Start with the read-only OS/version query:

```text
get system status
```

Read all four existing syslog targets. Use the ordinary CLI context when multi-VDOM is disabled, or the global context when it is enabled:

```text
show full-configuration log syslogd setting
show full-configuration log syslogd2 setting
show full-configuration log syslogd3 setting
show full-configuration log syslogd4 setting
```

A VDOM named `root` in FLS does not prove that multi-VDOM is disabled on the FortiGate. With multi-VDOM enabled, also read that VDOM's `syslog-override`, `override-setting` and `override-filter` state. Do not enable override or change a global target without understanding the current flow. If a command is unsupported, retain the error and CLI context; do not work around it by applying unrelated configuration.

Do not assume `syslogd2` is unused. A disabled target with a configured server may still have an intended purpose. Prepare commands only after the version, VDOM context and existing targets are known. See [Fortinet: multiple targets per VDOM](https://docs.fortinet.com/document/fortigate/latest/administration-guide/610676/configuring-multiple-fortianalyzers-or-syslog-servers-per-vdom) and [VDOM override behavior](https://docs.fortinet.com/document/fortigate/7.2.7/administration-guide/557920/override-fortianalyzer-and-syslog-server-settings).

The full API-account setup is not required for the syslog test. If an account such as `FLS_API_1` is already used by production FLS, choose a different account for this test.

The root-private installation journal is `/var/lib/fls-community-install/journal.json`. Intent is persisted before each phase. Completed phases are not automatically rolled back after a failure; this VM acceptance process uses a clean snapshot. `--apply` is not an upgrade command.

## Backup and recovery boundary

The [log-free backup and recovery guide](system-backup-restore.md) describes the included software, system database/configuration and required keys. It does not replace the daily log archive. Provider SDKs and the paid license core are not mandatory Community backup inputs. Git history is not required; the installed release inventory is verified.

The panel kit's offline dependency bundle is prepared separately with `bin/prepare-recovery-runtime.py`; a missing bundle is not advertised as ready. Use the kit bound to the backup you will restore. File/identity checks alone do not replace a full restore on another Ubuntu target. The current candidate acceptance above is complete within its stated scope; repeat backup/restore acceptance for your own deployment. Two-disk production restore/activation and a direct VM rerun of the exact stable archive are not claimed.

## Trust chain

The bootstrap downloads pinned `release.json` metadata and its Ed25519 signature, verifies the embedded publisher public key, then checks archive length and SHA-256. Traversal paths, links, device files and unexpected modes are rejected; the installation engine checks the complete inventory again. The GitHub account/tag from which you obtain the bootstrap is the initial trust source. The signature does not replace trust in that source.

## Historical candidate results

These observations describe the candidate at the time; they do not reopen completed stable acceptance.

- RC5 migration copied data and mounted it, then stopped at service startup because depot-parent permissions prevented the receiver from checking storage. It remained under `migration_reconciliation_required`; do not rerun that job or remove pause markers. RC6 corrected traversal permissions and added a receiver-account startup check.
- On 16 November 2026, RC6 passed clean ESXi/Ubuntu installation, migration from a 200 GiB system disk to a 100 GiB second disk, automatic intake after reboot and log-free backup/download. The receiver's `syslog:adm` guard reported hybrid storage with the queue on the system disk; six log/backup binds and healthy services were observed. Open disk details and scroll position survived refreshes.
- The RC6 backup passed 18 content hashes, 950 system-file checks and the 362-file signed inventory's hashes/modes. Its SQL contained 80 table definitions and 14 configuration rows across the allowed tables; the other 60 tables were empty. The existing backup omitted the physical depot mount unit despite including six binds/dependencies. RC8 added that unit to future backups without rewriting RC6 assets or the old VM. The single-disk rehearsal constructs target storage instead of replaying the source mounts.
- RC8 fixed a GitHub service-account fixture to include the new `super_read_only` field; it did not change storage runtime behavior. Its 17 November isolated tests showed raw-output recovery for 96 exact synthetic records, but the old queue-writer ENOSPC case lost all 96 records after repair/restart. That failure blocked stable release at the time and motivated RC9; it is not the behavior of the accepted collector. The RC8 browser fixture passed 10 cases/106 checks; those were not a VM restore.
- RC9 passed 23 isolated syscall scenarios: queue/raw writes and sync, partial writes, reader metadata/read, checkpoint write/sync/rename/directory sync, rollover stat/unlink, disk/message capacity, SIGTERM during a fault and corrupt-checkpoint startup. Recovery checked 96 records, or 128 in capacity cases, with exact raw bytes and no duplicates. Physical output order is not guaranteed. Raw bytes included Unicode, quotes, backslashes, tabs and line endings.

The accepted synchronous disk-queue/raw-output profile preserves pending bytes across open, partial-write and sync failures and resumes after repair. Reader metadata/read retries preserve position; an unknown deserialization error stops without treating the record as consumed. Configured queue capacity applies backpressure; a bad persistent checkpoint must not fall back to direct intake. Stale impstats is reported as unknown rather than an empty live queue.

These syscall fixtures did not fill a physical VM disk and do not simulate arbitrary writeback damage. While a fault persists, a normal stop can remain blocked: repair storage, observe pending work, then perform controlled stop/restart. Input/queue counters and completed TCP sends are not durable receipts. Keep both disks in a consistent snapshot for migration tests. A snapshot containing an installed FLS, such as `BeforeStorageMigration`, is not a fresh target; use a clean Ubuntu snapshot rather than applying the installer over an earlier RC.
