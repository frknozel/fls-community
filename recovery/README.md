# Recover from an encrypted FLS Community backup

**English** | [Türkçe](README.tr.md)

This guide covers the **complete recovery package introduced in Community 0.76.1**,
including its encrypted `.age` copy. Use it on a separate clean recovery target.
It requires no working source FLS server or source-panel download during recovery.
The published [0.76.1 release](https://github.com/frknozel/fls-community/releases/tag/v0.76.1)
and [acceptance record](../docs/installation.md) describe the tested scope. This
GitHub directory is documentation, not a backup or a universal recovery kit.

## 1. Check what you saved

These are expected names; replace the timestamp and key ID with your own values:

| File | Meaning |
| --- | --- |
| `fls-system-YYYYMMDD-HHMMSSZ.recovery.tar.gz.KEYID.age` | Encrypted **complete package**: the backup, matching kit/plan, offline runtime and instructions |
| Same name followed by `.encryption.json` | Encryption report linking the ciphertext to its original plaintext package |
| Same `.age` name followed by `.sha256` | Optional separate ciphertext checksum download; the report also records that hash |
| Separately saved `fls-backup-recovery-KEYID.txt` | `age` recovery **private key**, downloaded when encryption was activated |

`KEYID` is 32 lowercase hexadecimal characters. It identifies the public recipient;
it is not a password or private key. Having the `.age` file and encryption report
is expected, but those two files **cannot replace the separate private key**.
The active source retains only the public recipient after key handoff. An old
package may need an older saved key after key rotation; retain those keys while
their backups are retained. A lost private key cannot be regenerated from the
recipient, key ID, report, GitHub release or backup.

Keep the private key separately from the package. Never put it in GitHub, an issue,
a chat, a screenshot or a public upload. The commands below read its **local file
path**, not pasted key contents. Use a trusted recovery target; keep any local key
copy private, normally mode `0600` in a root-only directory.

The report uses `schema: fls-backup-age-v1` and `algorithm: age-x25519`:

| Report fields | What to compare |
| --- | --- |
| `filename`, `bytes`, `sha256` | The encrypted `.age` file, its byte count and SHA-256 |
| `source_filename`, `source_bytes`, `source_sha256` | The decrypted **outer `.recovery.tar.gz`**, not the inner backup |
| `key_id`, `recipient` | Which saved recovery key is needed |
| `custody_confirmed` | The operator confirmed key custody at activation |

This JSON is unsigned transport metadata, not a publisher signature. Retain it
with the package from your trusted backup source. Its custody flag does not prove
you still have the key, and encryption success is not a full recovery rehearsal.

## 2. Prepare the clean target and decryption tool

Use **Ubuntu 24.04 amd64, 8 GiB RAM, plain ext4 and a verifiable unique disk
identity**. The target must have its own OS machine identity and no FLS installation,
MariaDB data or earlier recovery state. Take a clean-target snapshot first. Do not
run the ordinary FLS installer. Required free space depends on the backup/runtime
sizes and expanded contents; see the [target prerequisites](../docs/system-backup-restore.md#prepare-a-separate-clean-target).
This is the Community profile; do not apply it as a compatibility claim for a
private-edition kit with different PHP or disk-identity requirements.

Python 3, OpenSSL, systemd and iproute2 must already work. For encrypted packages,
**trusted `age` must also be present before decryption**. The copy inside the
encrypted runtime cannot decrypt its own enclosing package. On a clean target
that still has internet, prepare the stock Ubuntu tools:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends age python3 openssl systemd iproute2
age --version
```

For an offline target, prepare these tools in its clean OS image beforehand, or
bring the matching authenticated Ubuntu packages and their dependency closure
through your approved offline process. Do this before disconnecting it. Do not
download an arbitrary decryptor or depend on the failed source server.

## 3. Put the files in a private working directory

The following steps use a root Bash session on the **target only**. The directory
must be new; an existing directory is a reason to stop and inspect, not overwrite:

```sh
sudo -i
set -euo pipefail
umask 077
mkdir -m 0700 /root/fls-recovery-input
cd /root/fls-recovery-input
```

Place the encrypted package and its matching encryption report in this directory
using your trusted local transfer process. Make the separately retained private
key available as a local file outside the package directory. No key upload is
required. In the next block, replace the timestamp, `KEY_ID` and `KEY` path with
your real local values; `PLAIN` must exactly equal the report's `source_filename`.
Do not rename ciphertext to `.tar.gz` as a substitute for decryption.

Create the small read-only checker and verify the **ciphertext first**. It does
not open the private key, contact a server or restore anything. Continue only when
it prints `ciphertext verified`:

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

A filename, size or hash mismatch means stop. Do not edit the report to force a
match. Retrieve the original matching files from your trusted saved copy.

## 4. Decrypt, then verify the plaintext package

Run this in the same root Bash session. `noclobber` creates a new output and
refuses to replace an existing file. Plaintext goes to the private file, never
the terminal. Continue only if `age` exits successfully **and** the checker prints
`plaintext verified`:

```sh
(set -o noclobber; age --decrypt --identity "$KEY" "$CIPHER" > "$PLAIN") &&
python3 verify-recovery-file.py plaintext "$PLAIN" "$REPORT"
```

If decryption fails, a partial output may remain. Preserve the error and inspect
that file before another attempt; do not extract it or blindly repeat into the
same path. Check the saved key for the report's key ID. The private key is separate
from the application credential/signing/TLS keys stored inside the backup.

## 5. Extract only the expected package files

Keep the input files and key private. The following checks the plaintext again,
then writes **only the expected 13 regular files** into a new `0700` directory.
It rejects unexpected names, duplicate members, links, devices, path traversal,
wrong modes and oversized members; no archive ownership is applied. If it fails,
leave the partial directory for inspection and do not run anything from it.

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

The resulting layout is:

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

For a complete package that was never encrypted, follow the runnable
[plaintext-package instructions](../docs/system-backup-restore.md#automatic-complete-recovery-packages)
with its trusted `.recovery.tar.gz.sha256` and `.verification.json`. That flow
needs no encryption report or private key. The JSON checker above is specifically
for an encryption report; do not run it against a plaintext verification report.
Do not request or generate an encryption key for a plaintext backup.

## 6. Start the included wizard and explicitly confirm

Only after successful verification/extraction, start the **actual included**
bootstrap on the clean target:

```sh
python3 "$DEST/fls-recovery/start.py" --kit "$DEST/fls-recovery"
```

`--kit` points at the extracted kit; without it, `start.py` uses its own directory.
The only other startup option is `--bind` (default `0.0.0.0`); an explicit value
must be loopback or an address assigned to the target. Loopback binding requires a
local browser or an appropriately secured management tunnel. This option controls
the `8444` wizard; it does not change the rehearsal application's `8443` binding.
Keep recovery ports restricted to trusted management access.

Keep the console open. It prints an HTTPS URL on port **8444**, the TLS SHA-256
fingerprint and a newly generated one-time login code. Compare the browser's
certificate fingerprint with that console before entering the code. Do not put
the code in a URL, command argument or public message. The session lasts at most
eight hours; that is a session limit, not a package expiry.

The complete package automatically loads the sibling `backup/` file through the
normal filename, size and hash checks. **No second browser upload or private-key
upload is needed**: the outer package was decrypted locally. Keep `manifest.json`,
`backup/` and `fls-recovery/` together.

1. Sign in with the console's one-time code.
2. Choose **Yedeği doğrula ve önizle** (Validate backup and preview). Check the
   target identity, expected backup, version and scope. A preview alone is not a
   completed restore.
3. Enter exactly `TAMAM`, then choose **Prova geri yüklemesini başlat** (Start
   rehearsal restore). This is the explicit step that installs/restores on the target.
4. During `running · packages`, wait and use **Durumu yeniden oku** (Read status
   again). A delayed response is not permission to resubmit apply, change its
   request identity, terminate the job or remove its markers.
5. On success, open the separate HTTPS rehearsal panel on **8443**. Verify its
   target certificate and use an administrator/password from the backup; the
   wizard's one-time code is not an FLS account password.

## 7. Check the result and keep it a rehearsal

Confirm the read-only rehearsal banner, paused intake, masked external workers,
three healthy rehearsal services, no failed units and no TCP 5514 listener. Check
configuration, administrator access and signing/TLS keys. Confirm that `raw`,
`queue` and `archive/manifests` are empty and no historical event/archive rows
were restored. Historical logs are intentionally excluded. Test a normal target reboot
and repeat the checks before accepting recovery. Original network, boot, `fstab`
and two-disk mount settings are not blindly restored to the new target.

This remains a **paused single-disk rehearsal**. Restoring does not enable
production intake, paid timestamping or external transfers. Do not send real
FortiGate traffic to it or run it as a second active production copy while the
source exists. Production activation is a separate procedure.

The 0.76.1 acceptance used a complete package on an offline clean target while the
source was inaccessible, including a normal reboot. That VM run did not separately
repeat an encrypted-outer-package recovery. The official stable archive carries
acceptance through verified runtime equivalence; it was not rerun on a VM. See
[installation acceptance](../docs/installation.md) and the
[full backup/restore guide](../docs/system-backup-restore.md) for limits.

## Existing backups, failures and troubleshooting

A name without `.recovery`, such as `fls-system-…tar.gz.KEYID.age`, may be an older
**inner backup**, not the complete package. Keep its separately downloaded matching
eight-file kit. Decrypt it locally to the exact original `.tar.gz` filename, verify
its own report/checksum, then follow the [legacy standalone-kit flow](../docs/system-backup-restore.md#run-a-legacy-standalone-kit-rehearsal).
Do not run the complete-package extractor on it. Earlier `v0.76.0` assets and old
backup/kit pairs remain unchanged; updating an application does not retrofit them.

Every kit is tied to its exact backup/runtime hashes and the hashed source machine
identity. It is not pre-bound to one target VM or disk UUID: a saved matching
package can be reused on another compatible clean target. The source machine is
rejected. Do not edit identities, plan hashes or replay markers to bypass checks.

| Symptom | Action |
| --- | --- |
| Only `.age` and `.encryption.json` are available | Those are expected companions. Find the separately saved recovery private key; the report is not that key. |
| Wrong key / `age` cannot decrypt | Check the report's key ID and older retained keys after rotation. Preserve the original ciphertext. A lost private key has no reset/reissue shortcut. |
| Size/SHA-256 mismatch | Stop before extraction/start. Check transfer completeness and that the report belongs to this exact file. |
| Output or destination already exists | Do not overwrite it. Preserve the attempt; choose a genuinely new private path after inspection. |
| Unexpected archive member or missing bundled backup | Stop. Keep all 13 original files and their layout; recover a fresh matching package instead of weakening the check. |
| `openssl_required` or missing `age` | Prepare trusted base-OS tools on the clean target. The encrypted runtime cannot bootstrap decryption. |
| Source identity / used target / existing recovery state rejected | Use a separate genuinely clean target with its own OS identity. Do not delete state or alter identity checks to replay an attempt. |
| `running · packages` or a delayed apply reply | Read status for the same job; do not submit another apply. Preserve actual error codes/timeouts. |
| `8444` cannot be reached | Check the target console, selected bind address and management access. Do not expose the wizard publicly or replace its certificate/code checks. |
| Restore failed or outcome is unknown | Keep the fixed phase/error and private `/var/lib/fls-recovery` evidence; it may contain secrets. Diagnose first, then restore a clean **target** snapshot for a new attempt. |

Never publish recovery packages, private keys, one-time codes or private diagnostic
directories in GitHub issues. A daily database dump is useful but does not replace
this full application recovery package.
