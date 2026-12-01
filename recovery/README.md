# Recovery

[English](README.md) · [Türkçe](README.tr.md)

This directory documents recovery; it does not contain installation secrets or a
universal recovery kit.

## One package for each new system backup

0.76.1 adds the automatic package workflow below. A local QA candidate passed a real offline clean-target restore and normal reboot while its source was inaccessible. The official 0.76.1 release is published. Runtime-byte, mode and path equivalence was verified before publication; anonymous signed-asset readback passed afterwards. Its final archive was not rerun on a VM; see the [acceptance scope](../docs/installation.md).

The automatic package workflow creates
`fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz` for every new system backup. It contains
that verified backup, its matching recovery kit and plan, offline dependencies,
checksums, verification report and instructions. Download **Recovery package** and
its SHA-256 file from **Settings → Archive and Backup → FLS System Backup** and keep
them outside the source server. The FTPS action transfers this complete package.

The backup job succeeds only after the complete package has been verified. If
runtime preparation or packaging fails, the job fails and retains the verified
inner backup for diagnosis; it never reports a complete recovery package. Runtime
packages are downloaded automatically if absent, using the source's authenticated
APT metadata without installing or upgrading host packages. A valid cached runtime
is verified and reused. Existing saved packages retain their original code and
runtime, even after the source is upgraded.

The recovery package contains FLS credentials and private signing/TLS keys. Store
it privately. With backup encryption enabled, download or transfer the encrypted
**complete package** instead. Keep its external `age` recovery private key
separately; it is never added to the package. A clean target needs a trusted `age`
installation to decrypt the outer package before opening it. For an entirely
offline recovery, prepare that tool beforehand.

## Restore when the source no longer boots

Use a separate clean Ubuntu 24.04 amd64 target, 8 GiB RAM, sufficient free disk
space, plain ext4 and a verifiable unique disk identity. Do not install FLS first.
Verify the saved checksum from your trusted source, then extract the package into
a new private directory as root:

```sh
sudo -i
sha256sum --check fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz.sha256
mkdir -m 0700 /root/fls-recovery-new
tar -xzf fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz -C /root/fls-recovery-new
python3 /root/fls-recovery-new/fls-recovery/start.py
```

The included backup is loaded automatically; the wizard does not need another
browser upload. Follow the console's HTTPS URL on port `8444`, compare its TLS
fingerprint, and use its newly generated one-time code. Review **Validate backup
and preview**, then explicitly confirm the restore. No connection to the source
server or a running source panel is needed.

The result remains a paused single-disk rehearsal on port `8443`. Collection,
paid timestamping and external transfers stay disabled for administrator review.
Historical logs and the old disk/boot layout are excluded from FLS System Backup.
See the [complete guide](../docs/system-backup-restore.md) for prerequisites,
encryption, checks and the supported scope.

## Existing backups and kit binding

Earlier backups use the separate backup + matching eight-file kit workflow. Keep
those original pairs; this update does not retrofit existing archives. The legacy
panel action **Restore from backup / Yedekten geri dön** remains available.

Every kit binds its exact backup and runtime hashes and the source machine's
hashed identity. It is not pre-bound to a target VM or disk UUID: the same saved
package can be used on another compatible clean target. Each running wizard
checks its target identity and rejects the source machine. A different backup
needs its own matching plan. Never edit these identity or hash checks.

The published `v0.76.0` assets are immutable and use the earlier separate-kit
workflow; the automatic package change requires an updated application release.
