# Disk roles and migration to a second disk

**English** | [Türkçe](storage-migration.tr.md)

| Layout | On the system disk | On the separate depot disk |
| --- | --- | --- |
| One disk (`system-root`) | Ubuntu, FLS, MariaDB/indexes, temporary durable queue and all logs/backups | None yet |
| Two disks (`hybrid`) | Ubuntu, FLS, MariaDB/indexes and a durable queue limited to 10 GB | Raw records, archives, metrics, log-free backups and daily DB dumps |
| Three disks | The same system and primary depot | The third disk is only an hourly rsync copy of the primary depot |

## Current acceptance and its limits

Stable Community `v0.76.0` carries the unchanged, tested RC9 collector/intake/storage runtime. On the RC9 VM, the same 192 records retained exact raw/index content, all checked fields, event IDs and byte offsets after migration and depot repairs, with no missing or duplicate records. Managed depot stop/repair, a quiesced ext4 superblock read-only startup/repair test, and cold boot with the physical depot absent followed by reattachment/repair passed. The installed collector also passed 23 isolated transient-fault cases with no skips. The exact stable archive was not rerun on a VM: acceptance is carried through verified runtime-byte/mode equivalence. See [publication status](publication-status.json) and the [installation acceptance scope](installation.md).

These are controlled fault/repair observations, not a guarantee for arbitrary crashes, power loss or corrupted media. The read-only test checked the real ext4 superblock while writers were quiesced; a service namespace's per-mount read-only view alone is not equivalent. The physical-absence test was separate from a normal service/mount stop. Test your own installation in a snapshotted VM before depending on this layout. Third-disk disconnection/hourly mirroring and restoring the original two-disk layout into production are separate acceptance tasks.

The logical data root is fixed at `/srv/fls-server`, with the separate depot mounted at `/srv/fls-storage`. MariaDB stays at `/srv/fls-server/database/mysql` and the temporary queue at `/srv/fls-server/queue` on the system disk. `/opt/fortigate` and `/etc/fortigate` remain the collector runtime and configuration locations.

## Add the second disk in the panel

In the current Turkish UI, open **Yönetici → Ayarlar → Disk ve depolama** (Administrator → Settings → Disk and storage). It shows disk identities, roles and paths. On a one-disk installation, an eligible extra disk offers **hazırla ve kayıtları taşı** (prepare and move records). No extra disk is selected or erased automatically.

The preview shows the model, serial/WWID, complete capacity and that **all contents of the selected disk will be permanently erased**. Enter the exact uppercase confirmation `TAMAM`. The server also verifies the role, CSRF, expiry and an inventory-bound signed token. A changed identity, the system disk, an in-use/read-only/removable device or insufficient capacity is rejected. The target need not be as large as the system disk; it must fit the data being moved plus the required free-space allowance.

The depot's root-owned `FLS-Logs` and `FLS-Backups` parents use mode `0711`, allowing services to verify required descendants. Private backup/DB-dump permissions and copied-file ACLs are not widened. Writers do not resume until the receiver's `syslog` account also passes the storage guard.

The worker creates GPT with one ext4 partition. It pauses intake and the relevant writer services/timers; the panel, MariaDB and job tracking remain available. The pause survives reboot. Migration switches paths only after comparing ACLs, xattrs, hardlinks, ownership and file contents. Source inode/checkpoint mappings are adjusted to prevent reindexing the same events; event IDs and byte offsets are preserved.

| Logical path | Depot path |
| --- | --- |
| `/srv/fls-server/raw` | `/srv/fls-storage/FLS-Logs/raw` |
| `/srv/fls-server/archive` | `/srv/fls-storage/FLS-Logs/archive` |
| `/srv/fls-server/metrics` | `/srv/fls-storage/FLS-Logs/metrics` |
| `/srv/fls-server/backups` | `/srv/fls-storage/FLS-Backups/staging` |
| `/var/lib/fls-recovery-download` | `/srv/fls-storage/FLS-Backups/published` |
| `/srv/fls-server/db-dumps` | `/srv/fls-storage/DB-Dump` |

Persistent bind mounts retain the application's paths. Both the filesystem UUID and physical identity are verified; an absent depot must not silently redirect writes into empty SSD directories. The old SSD data remains beneath the bind mounts and **is not deleted automatically**. Reclaiming that old copy's space needs separate verification and maintenance.

Automatic settings refreshes retain open details and scroll position while the disk job is polled independently.

After an error or power interruption, the root journal `/var/lib/fls-disks/primary-migration.json` records started/completed steps, the fixed operation/unit name and exit status. Command output and secret arguments are not put in that report; intake remains paused. The worker does not automatically repeat formatting, inode changes or rollback. Once the target may have received new writes, do not blindly switch back to old data. Preserve evidence and restore a consistent snapshot during rehearsal; production requires manual reconciliation.

## Third disk

An eligible third disk at least as large as the primary depot is prepared as one ext4 partition with the same explicit erase confirmation. It cannot take another role. Hourly rsync avoids rewriting unchanged files and uses the current day's scope plus a final previous-day sync. Source deletions may propagate: rsync is not a versioned backup. FTPS copies and log-free system backups are separate functions. Physical-device, disconnection and hourly-copy acceptance must be tested separately on your VM.

`bin/storage_migration_plan.py` is a separate development tool for evaluating the old schema-1 JSON contract offline, not an alternative to real disk management. New installations and the panel worker use schema 2 with verified WWN/WWID/serial identities. LVM/RAID and non-plain-ext4 targets are unsupported.

## Historical RC5/RC6 observations

On 16 November 2026, the RC6 ESXi/Ubuntu test VM migrated from a 200 GiB system disk to a 100 GiB depot through the panel. Intake resumed after a panel reboot. The receiver-account guard verified the ext4 depot, six log/backup binds and SSD queue; five core services were running with no failed unit. The user also confirmed stable open details and scroll position. Complete-record and absent-depot acceptance were still pending **at that time**; the later RC9 results above completed the stated controlled scope.

RC5 had stopped after copying/mounting because parent permissions prevented service startup. With `new_writes_possible=true`, new target data may already exist. Do not return to the old system-disk copy, replay the migration request or remove its protection markers. When repeating candidate acceptance, restore both disks to a consistent clean snapshot and install on clean Ubuntu; an installed RC5 snapshot is not a fresh installer target. See the [backup/recovery boundary](system-backup-restore.md).
