# FLS Community — FortiGate Log Sniffer

**English** | [Türkçe](README.tr.md)

Open source software for collecting, exploring, verifying and archiving FortiGate logs. FLS application code is licensed under **Apache-2.0**. The Community edition has no time limit or paid feature locks.

**[FLS Community 0.76.0](https://github.com/frknozel/fls-community/releases/tag/v0.76.0) is the first stable Community release.** It supports a clean Ubuntu 24.04 amd64 installation. Existing FLS installations cannot be upgraded in place. The web interface currently uses Turkish labels; the guides explain the relevant controls in English.

**0.76.1 publication preparation:** automatic recovery packages combine each new backup, its matching kit and verification files in one download. A local QA candidate passed fresh installation, real backup creation, recovery on a separate clean target without internet or the source server, and a normal reboot. Final signed-package runtime equivalence and publication remain pending; no 0.76.1 release is claimed published here. See the [acceptance scope](docs/installation.md).

## Features

- Device and VDOM log explorer with filters, record inspection and CSV export.
- Traffic, security, mail and VPN views, plus policy and profile change history.
- Ed25519 archive integrity chains, optional timestamping and FTPS transfer.
- Administrator-only system backups without historical logs, daily database dumps, capacity monitoring and maintenance.
- Migration from one disk to a separate storage disk through the panel, with optional hourly rsync to a third disk. See [storage migration](docs/storage-migration.md).

Timestamp provider accounts, credits and separately licensed client SDKs are not included. The free software license does not cover those external costs. FLS alone is not a certificate of legal compliance.

## Supported installation

Use **Ubuntu 24.04 LTS amd64**, **8 GiB RAM**, at least **40 GiB free space** and a plain **ext4 system partition**. Do not select LVM or RAID when installing Ubuntu. The system disk must expose a unique, persistent serial number or WWID; installation stops when its identity cannot be verified. One disk is sufficient, and installation does not erase other disks. On VMware ESXi, enable `disk.EnableUUID=TRUE` while the VM is powered off. See the [installation guide](docs/installation.md) for the full profile and acceptance history.

The commands below are pinned to the prepared `v0.76.1` release and require its published assets. Until publication, the [published 0.76.0 release](https://github.com/frknozel/fls-community/releases/tag/v0.76.0) remains available. Install the download tools, then fetch the pinned installer:

```sh
sudo apt-get update
sudo apt-get install -y curl ca-certificates openssl python3
curl --fail --show-error --location --proto '=https' \
  https://raw.githubusercontent.com/frknozel/fls-community/v0.76.1/install.sh \
  -o fls-install.sh
sudo bash fls-install.sh --check
```

When the preflight check succeeds, start installation explicitly:

```sh
sudo bash fls-install.sh --apply
```

`--check` does not install packages or services. It reports `blockers` and `probe_errors` when the target is unsuitable. `--apply` also stops before installation if preflight fails. Optional `--bind-ip`, `--hostname` and `--management-network` settings are described in the guide.

The installer verifies the package signature and file hashes, then prepares the stock Ubuntu PHP 8.3 and MariaDB 10.11 packages, FLS, service accounts, database and local HTTPS certificate. It does not change network or DNS settings. A target with an existing FLS installation or database is rejected. Read the initial administrator password locally:

```sh
sudo cat /etc/fls/bootstrap-credentials.txt
```

Change the password at first login. Log intake starts paused. Follow the [first boot and acceptance steps](docs/installation.md), then the [FortiGate setup guide](docs/fortigate-setup.md). Sender admission, user access to a device and the device's optional API access are separate controls. A syslog test does not require a FortiGate API key. External transfers and paid timestamp jobs do not start automatically.

The data root is `/srv/fls-server`; a separate storage disk uses `/srv/fls-storage`. A source checkout does not contain the compiled release components. In a source checkout, `bash install.sh --plan` provides a read-only preflight; `--apply` uses the signed release package.

## Backup and recovery

A system backup preserves application configuration, accounts and application signing/TLS keys, but excludes historical logs, queue contents and archive history. It is not a disk image. From 0.76.1, every new backup automatically produces one verified recovery package containing that backup, its matching kit, offline runtime and instructions. The job succeeds only after the whole package verifies. Download the package and its checksum, and keep them outside the source server. A clean compatible target loads the included backup without another browser upload; restoration still requires explicit confirmation. Existing 0.76.0 backups retain their separate backup + matching kit workflow. Keep the external `age` recovery private key separately; it is never included in the package. With encryption enabled, the whole recovery package is encrypted.

See the [recovery overview](recovery/README.md) and [backup and restore guide](docs/system-backup-restore.md). Restoration opens an isolated rehearsal with external jobs disabled and a read-only HTTPS panel on port 8443; restoring a backup does not automatically enable production log intake.

Collector failure acceptance covers controlled transient storage faults, repair and graceful recovery. A stop may wait while a storage fault persists. Completion of a TCP send is not a durable delivery acknowledgement. There is no universal exactly-once guarantee for process crashes, power loss or arbitrary disk corruption. The [installation guide](docs/installation.md) records the tested versions and limits.

## Documentation and contributing

- [Installation and acceptance](docs/installation.md)
- [FortiGate setup](docs/fortigate-setup.md)
- [Storage migration](docs/storage-migration.md)
- [Backup and restore](docs/system-backup-restore.md)
- [Development and verification](docs/development.md), [contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)
- [Publication status](docs/publication-status.json)

## License and distribution

FLS uses the [Apache-2.0 license](LICENSE). Third-party components retain their own licenses; see [NOTICE](NOTICE) and `third_party/`. Signed release archives, `release.json` and the collector's corresponding source archive are distributed through GitHub Releases. The source repository excludes installation secrets, real logs, SQL dumps and private keys. This is not an official Fortinet product.
