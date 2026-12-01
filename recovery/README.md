# Recovery

[English](README.md) · [Türkçe](README.tr.md)

This directory explains the recovery workflow. **It is not a downloadable recovery
kit and contains no backup, private key or installation-specific plan.**

FLS Community currently creates a kit from the administrator panel for a selected,
verified system backup. Use **Settings → Archive and Backup → FLS System Backup →
Restore from backup**; the current Turkish panel calls the last action **Yedekten
geri dön**. This downloads a kit; it does not restore anything on the source.

## What to keep outside the source server

- The verified system backup, SHA-256 file and verification report.
- The kit downloaded for that backup, including its original `plan.json`.
- If encryption is used, the `.age` copy and its verification files, with the
  recovery **private key stored separately**.

Download the recovery set while the source is available. The backup contains
application credentials, SQL accounts and private keys: never put it, the private
key or private recovery metadata in GitHub or an issue report.

## Is the kit specific to one installation or target VM?

The kit combines reusable code with a backup-specific plan:

| Member | Role |
| --- | --- |
| `start.py` and four `bin/*.py` helpers | Recovery bootstrap and trusted code |
| `runtime.tar.gz` | Offline Ubuntu 24.04 amd64 / PHP 8.3 dependencies and `age` |
| `plan.json` | Source-machine hash, pinned backup/runtime and encrypted-copy public metadata |
| `README.txt` | Instructions naming the selected backup |

It contains neither the backup nor the `age` private key. No shared bootstrap
password is shipped: a one-time code and TLS certificate are generated on the target.

**It is not pre-bound to a target VM's hardware or disk UUID.** The same kit and
matching backup can be used on more than one compatible clean target. Changing the
target alone does not require generating another kit. Each running wizard binds
to its current target and rejects a changed identity or the source machine.

**A different backup needs its matching kit/plan.** Do not replace the backup or
runtime with a similarly named file, edit the expected hashes, or disable identity
checks. The eight-hour limit is for a running wizard session, not an expiry of the
saved kit or a lock to one target VM.

## Where do I download it?

Use the selected backup's panel action after [preparing the source runtime](../docs/system-backup-restore.md#prepare-the-offline-runtime-on-the-source).
There is currently no separate generic recovery-kit asset on GitHub. GitHub's
source ZIP/tarball and the full Community installation release are not substitutes.
Splitting a future common downloadable kit from a private plan is not implemented.

The existing matching kit can be stored offline and reused without regenerating
it merely because the recovery target changed. Keep its plan and provenance
alongside the matching backup; do not publish them as a universal kit.

## Start on a clean target

Use a separate clean Ubuntu 24.04 amd64 target with plain ext4 and a verifiable,
unique disk identity. Do not install FLS there first. The supported result is a
paused single-disk rehearsal, with collection and external jobs disabled, not
production activation. Historical logs and the original two-disk layout are not
restored by this workflow.

Follow the [backup and recovery guide](../docs/system-backup-restore.md) for source
preparation, target prerequisites, extraction, the HTTPS wizard on port `8444`,
the restored application on `8443`, and normal-reboot checks. [Publication
status](../docs/publication-status.json) records the accepted RC10 runtime scope
and its verified equivalence to the stable package.
