# Development and verification

**English** | [Türkçe](development.tr.md)

Default tests use temporary files, synthetic inventories and fake service/SQL adapters; they do not install the application on the server:

```sh
export PYTHONDONTWRITEBYTECODE=1
python3 -B tests/community_install_check.py
python3 -B tests/community_install_engine_check.py
python3 -B tests/community_storage_plan_check.py
python3 -B tests/community_release_check.py
python3 -B tests/community_release_build_check.py
python3 -B tests/community_edition_check.py
```

PHP 8.3 CLI, Python 3.12, Node and OpenSSL are required. Node is only a development dependency. `sudo python3 -B tests/community_inventory_check.py` uses temporary metadata instead of real udev/sysfs data. `sudo python3 -B tests/community_migration_check.py`, `tests/community_runtime_check.py` and `tests/recovery_engine_check.py` verify root ownership for disk adapters. These are temporary-file tests that run as root; they do not write to real devices. `tests/recovery_bootstrap_check.py` skips network probes unless separately enabled.

`tests/community_schema_check.py --mariadb-prefix /tmp/extracted/usr` creates a new `/tmp` database and socket using MariaDB 10.11 tools **extracted without installation** from Ubuntu packages. TCP is disabled, and there is no option to target an external database. It requires root and checks all 80 tables, repeatable schema application and service SQL privileges.

Passing CI is not acceptance of a clean VM installation, physical storage migration, full recovery or a timestamp provider. The [VM acceptance sequence](installation.md) runs separately. Do not run every `provision-*.py` file in sequence; the installer calls only the reviewed roles and steps.

## Building release components

In an Ubuntu 24.04 amd64 build environment, prepare the build packages listed in `third_party/rsyslog/source.json` and Go 1.24 or later. The first release was built with Go **1.27.4**. Download the three original Ubuntu source archives identified in that JSON into a cache directory; the script checks their sizes and SHA-256 hashes again:

```sh
python3 tools/build-components.py --source "$PWD" \
  --cache /tmp/rsyslog-source-cache --output /tmp/fls-components \
  --go /path/to/go/bin/go
```

The script uses a new scratch directory to run `go test`, build the static native component and build rsyslog with the checked-write patch applied over Ubuntu's patches. `make install` writes only inside the scratch `DESTDIR`; it does not change system services. The complete collector source archive includes licenses, distribution patches and the build recipe. No binaries are taken from an existing `/opt` installation. Output hashes must match `deploy/installer-components.json`; different compiler output requires a new release and reviewed pin updates.

The publisher uses `tools/build-release.py` with a clean source inventory. The private signing key stays outside the repositories with mode 0600. The release archive, signed `release.json` and corresponding collector source archive are published together. The public key in the repository verifies release packages; it is unrelated to customer backup encryption keys.

## RC9 disk capacity diagnostic

`tests/community_capacity_diagnostic.py` investigates one disk capacity scenario using a temporary collector copy on an RC9 test VM whose hashes have been verified. Supply the expected hardware fingerprint explicitly with `--dmi-prefix`. It does not change the installed application or services; it preserves temporary files and its JSON report for diagnosis. After repair, it observes sender, record and queue progress every five seconds for at most 120 seconds. If the original 30-second bound was exceeded, later recovery does not turn the original test into a pass, and the exit code remains 1. After successful content verification, it tests a controlled restart of only its own temporary processes. On failure, it preserves and reports running temporary processes and their paths for inspection. This tool is not an installer or a general capacity certification.

## Synthetic intake and reboot acceptance with real services

`tests/community_vm_intake_proof.py` sends two separate series of 96 records from an assigned local IPv4 address to TCP 5514, only on an explicitly identified RC9 test VM. The first `init` call requires the expected `--target`, `--dmi-prefix`, `--release-manifest-sha256`, `--collector-sha256` and `--installation-id` values. The receipt's `release_sha256` is the hash of the installed `deploy/release-files.json` bytes. The tool preserves private, root-owned state in `/var/tmp/fls-rc9-intake` across reboot. Add the unique `RC9TEST_…` serial from `init` to the panel as a separate disabled device that is not the default, has no API key and uses VDOM `root`. Use the test VM for the TLS hostname, connection IP and source/peer/receiver/API trust IP fields, with HTTPS port 443. Admit the local TCP source through the UI and grant your own viewing access.

The sequence is `send-before`, `check-before`, normal reboot, `check-reboot`, `send-after`, `check-after`. Each send attempt is marked once; do not resend the same series when its outcome is uncertain. Verification requires exact UTF-8 raw bytes, SHA-256, every parsed field, timestamps, SQL index IDs and matching file locations/checkpoints. The first 96 index IDs and locations must remain unchanged after reboot; the final total must be 192 with zero missing or duplicate records. The tool does not write SQL directly, change services/configuration or reboot the VM; sending creates synthetic raw records and indexes through the real application. Verification reads local raw files and issues read-only queries through MariaDB's root Unix socket. The default total read budget per scan is 256 MiB. Measure file sizes first; on an acceptance VM exceeding that budget, explicitly select `--max-raw-scan-mib 512`. All history and integrity checks remain in place; exceeding the bound produces no successful proof. This is not a general scanner for a busy machine or large historical datasets. Share only the short JSON proof.

In the source tree, `community_collector_check.py` waits at most 10 seconds for the real queue to reach its configured disk capacity in that scenario. It retains the 30-second sender bound after repair and uses the actual completion timestamp. If reaching capacity or completing the send fails, sender, raw-series and queue observations are added to the JSON report before cleanup. This source test improvement does not change files installed from the RC9 package.

See [contributing](../CONTRIBUTING.md) for review expectations and the [recovery overview](../recovery/README.md) for the backup-specific kit structure. English is the primary documentation language; keep `.tr.md` companions and command blocks aligned.
