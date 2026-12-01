# Connect a FortiGate to FLS

**English** | [Türkçe](fortigate-setup.tr.md)

This guide adds a second syslog copy to FLS while preserving the existing log destination, then optionally sets up read-only API access. CLI examples target FortiOS 7.6.x; fields can differ by model, version and VDOM scope. Read the complete guide and replace documentation values before applying commands.

Real FortiGate records were accepted by the Community test installation without an API key. Broader installation/storage/recovery acceptance is documented in the [installation guide](installation.md). This does not establish that every API permission below is sufficient on every FortiOS/model, or that your own deployment has passed those checks.

## 1. Distinguish addresses and roles

These are documentation addresses, not values to use unchanged.

| Item | Example | Meaning |
| --- | --- | --- |
| FLS receiver IP | `192.0.2.10` | Server reached by the FortiGate on TCP 5514 |
| FortiGate syslog source IP | `192.0.2.254` | Address assigned to a FortiGate interface and usable on that route |
| TCP source IP seen by FLS | `192.0.2.254` | May be the translated sender address when NAT is involved |
| FLS egress IP for API access | `192.0.2.10` | Source seen by the FortiGate for HTTPS; determine it separately under NAT |
| FortiGate TLS hostname | `fg.example.invalid` | Replace with the real name matching the HTTPS certificate |
| API connection IP / HTTPS port | `192.0.2.254` / `443` | Existing HTTPS management address and port |
| Advanced FLS API egress bind IP | `192.0.2.10` | If used, a local address assigned to Linux; not the FortiGate source IP |
| Device identity / VDOM | `FGT_EXAMPLE_001` / `root` | Replace with the real serial number and the VDOM name in the logs |

Syslog travels **FortiGate → FLS**; API requests travel **FLS → FortiGate**. Syslog source, TCP peer and API egress addresses serve different purposes. Permission for one does not authorize the others. The device's advanced egress-IP field takes a local Linux address; do not copy the FortiGate syslog source IP there. A VDOM named `root` does not prove that multi-VDOM is disabled.

## 2. Prepare the FLS receiver and device access

Start on a separate test VM. Keep both the clean-OS snapshot and a successful FLS-installation snapshot. Restoring a snapshot also rolls back subsequent records; do not treat it as your ongoing production log archive.

The current FLS UI uses Turkish labels:

1. Choose **Log sunucusu → Log alımı → Başlat** (Log server → Intake → Start) and wait for **Çalışıyor** (Running). The receiver must be running when the first source permission is applied.
2. Under **Ayarlar → FortiGate'ler ve API anahtarları** (Settings → FortiGates and API keys), add the real serial number and VDOM. **Hazırlık / devre dışı** (Preparation / disabled) is suitable for initial syslog intake.
3. In **Kurulum ve doğrulama → Log gönderimi ve sunucu izni** (Setup and verification → Log sending and server admission), enter the syslog source IP, TCP peer IP seen by the server and FLS receiver IP. The API trusted-host field takes the API connection's egress IP. Select the syslog target using the inventory below.
4. Select **Bu TCP kaynağına izin ver** (Allow this TCP source), then **Kaynağı kaydet ve sunucuya uygula** (Save source and apply to server). Filling in the form alone does not apply permission; check the result.
5. Under **Kullanıcı hesapları** (User accounts), grant your account view access to this FortiGate. The administrator role does not remove the need for a device assignment.

**Etkin** (Enabled) activates FortiGate API polling and requires an enabled API key. It is not required for syslog intake or authorized log viewing. API/live checks may remain pending until API access is configured.

## 3. Read the existing FortiGate targets

First collect read-only information in the FortiGate web CLI console:

```text
get system status
show full-configuration log syslogd setting
show full-configuration log syslogd2 setting
show full-configuration log syslogd3 setting
show full-configuration log syslogd4 setting
```

Record the FortiOS version, **Virtual domain configuration** state and existing targets. Do not change the active production destination. A disabled target that still contains a server or other settings is not automatically unused; establish its purpose. Stop here if no suitable unused slot exists.

**The application example below is only for a device with multi-VDOM disabled and a genuinely unused `syslogd2` slot.** If you choose another unused slot, replace every `syslogd2` occurrence consistently in the apply, filter, verification and stop blocks, and match the FLS form. Read the selected target's filter first:

```text
show full-configuration log syslogd2 filter
```

With multi-VDOM enabled, evaluate the global targets separately from that VDOM's override targets. Read the existing state in the relevant VDOM:

```text
config vdom
    edit "root"
        show full-configuration log setting
        show full-configuration log syslogd2 override-setting
        show full-configuration log syslogd2 override-filter
    next
end
```

Replace the VDOM name with an existing scope; do not use `edit` to create a new VDOM. Enabling override can change that VDOM's current log routing. Do not enable it or apply the single-device block until the existing `syslog-override` and global/VDOM flow are understood. Select the correct scope in FLS and prepare VDOM-specific commands separately. Preserve unsupported-command errors and their CLI context instead of trying unrelated settings. See [Fortinet: syslog targets per VDOM](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/610676/configuring-multiple-fortianalyzers-or-syslog-servers-per-vdom).

## 4. Send TCP syslog to the unused extra target

Single-device / multi-VDOM-disabled example:

```text
config log syslogd2 setting
    set status enable
    set server "192.0.2.10"
    set mode reliable
    set port 5514
    set facility local7
    set source-ip "192.0.2.254"
    set format default
    set priority default
    set max-log-rate 0
    set enc-algorithm disable
    set interface-select-method auto
    set vrf-select 0
end

config log syslogd2 filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
end

show full-configuration log syslogd2 setting
show full-configuration log syslogd2 filter
```

`source-ip` must be an assigned address the FortiGate can use. This example uses VRF 0 and automatic interface selection; adapt those fields before applying it on a network with different routing/VRF requirements. `max-log-rate 0` imposes no rate limit: monitor test-server capacity and volume. Check how these settings interact with any existing custom filters. A forwarding filter does not create traffic logs that the firewall policy never generated; use existing logged traffic for the first test.

`reliable` means TCP transport. This example uses **unencrypted syslog on TCP 5514**, not TLS syslog. Use a trusted management network or protected path. The API's HTTPS certificate does not encrypt this stream. See [Fortinet: syslog target CLI fields](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/141516630/config-log-syslogd-setting).

If FortiGate warns about using 5514 instead of 514 and asks `Do you want to continue? (y/n)`, confirm that this is the correct target and port **5514**, then answer `y`. Recheck the destination, port and mode in the final `show` output.

## 5. Verify the first real record

After source admission is applied in FLS, run **Bağlantıyı ve yeni logu sına** (Test connection and new log). Check sender admission and matching new records separately. Without an API key, not every setup check is expected to turn green.

In **Engeller ve kayıtlar** (Blocks and records), select the correct FortiGate, **Hangi kayıtlar? → Tüm kayıtlar** (Which records? → All records) and **Bugün** (Today), then apply filters. The default security-blocks filter can be empty when the test produces ordinary traffic only. Check timestamps and serial/VDOM matching. On **Log sunucusu** (Log server), inspect raw-data/index progress and queue/write errors. A Running indicator is not end-to-end intake proof.

## 6. Add an optional read-only API account

The API reads live device details, policies and profiles through the FortiGate's existing HTTPS management service. It does not require exposing management on the WAN or replacing the production FLS account's key. The administrator creating the account needs `super_admin`; the new FLS API account receives the read-only profile below, not `super_admin`.

First verify that these names are unused:

```text
show system accprofile "FLS_COMMUNITY_RO"
show system api-user "fls_community"
```

If either exists, do not edit it or regenerate its key. Choose distinct new names and replace all uses together. Do not share an account with another FLS installation. On a multi-VDOM device, separately verify the profile/account creation context; the following is a single-device / multi-VDOM-disabled example.

```text
config system accprofile
    edit "FLS_COMMUNITY_RO"
        set comments "FLS Community read-only monitoring"
        set fwgrp read
        set utmgrp read
        set vpngrp read
        set netgrp read
        set sysgrp read
        set authgrp none
        set loggrp none
        set ftviewgrp none
        set secfabgrp none
        set wanoptgrp none
        set wifi none
        set cli-config disable
        set cli-exec disable
        set cli-diagnose disable
        set cli-get disable
        set cli-show disable
    next
end

config system api-user
    edit "fls_community"
        set accprofile "FLS_COMMUNITY_RO"
        set vdom "root"
        config trusthost
            edit 1
                set ipv4-trusthost 192.0.2.10 255.255.255.255
            next
        end
    next
end

show system accprofile "FLS_COMMUNITY_RO"
show system api-user "fls_community"
```

The trusted host must be **the FLS egress address FortiGate will see for API requests**. Do not widen the `/32` example to a broad network allowance. Only the five required permission groups are `read`; the remaining groups stay `none`. Grant no write or CLI access. Verify that these groups cover FLS's endpoints on your model/version. Stop and check the version's CLI reference if a field is unsupported. See [Fortinet: access profiles](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/309990135/config-system-accprofile) and [REST API administrators](https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/399023/rest-api-administrator).

Generate a key **once**, for the correct new account:

```text
execute api-user generate-key fls_community
```

Enter it only in that device's **+ API anahtarı** (Add API key) field in FLS. Do not share it in chat, screenshots, issues or general logs, or put it in a URL, source code or plaintext notes. Repeating this command can replace the existing key; do not use regeneration as a connection troubleshooting step. See [Fortinet: API-key generation](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/302621566/execute-api-user).

The FLS TLS hostname must match the FortiGate HTTPS certificate's SAN/name. Enter the connection IP and actual HTTPS management port separately. For a private CA, obtain its public CA certificate from its administrator, verify its identity independently, then install it in the FLS server's trust store. For example, on Ubuntu, replace the input path with your verified CA certificate:

```sh
sudo install -m 0644 /path/to/verified-organization-ca.crt \
  /usr/local/share/ca-certificates/fls-fortigate-ca.crt
sudo update-ca-certificates
```

Use PEM format, a `.crt` extension and one certificate per file. This is the CA's **public certificate**; do not copy its private key to the server. Trusting a CA does not repair a wrong TLS hostname or an expired certificate. See [Ubuntu: install a root CA in the trust store](https://ubuntu.com/server/docs/how-to/security/install-a-root-ca-certificate-in-the-trust-store/).

Configure the FortiGate HTTPS certificate with the correct name and chain; do not disable verification. Save the key as enabled and run **Sına** (Test). Then set the device to **Etkin** (Enabled) and verify live/policy reads. TLS errors, HTTP 401 and HTTP 403 have different causes; functioning syslog alone does not verify API access.

## 7. Diagnose issues and stop the test copy

| Symptom | First check |
| --- | --- |
| Enabling the device asks for an API key | Keep Preparation state for a syslog test; add a separate key if API access is needed. |
| Menus are unavailable / no selectable device | Assign device-view permission to the user and refresh the panel. |
| Receiver is running but no new records arrive | Check source admission was applied, the real TCP peer, the TCP 5514 route and the extra target. |
| Raw data exists but reports are empty | Check serial/VDOM, selected device, time range, All records and index progress. |
| Sender is admitted but no new log matches | Wait for a record generated after admission; check FortiGate filters and logged traffic. |
| API certificate error | Check TLS hostname, SAN, validity and CA chain. |
| API 401 / 403 | Check key validity / required read-only permissions respectively, plus the trusted-host address. |

Stop only the extra destination you added. Do not alter the original destination or another installation's account. This is again a **single-device / `syslogd2`** example:

```text
config log syslogd2 setting
    set status disable
end
show full-configuration log syslogd2 setting
```

This disables sending without deleting the extra target. If you used another slot or a VDOM override, stop it in the same slot and scope. Removing FLS source admission and user access are separate actions; check other devices before removing a shared source.

After the first record, separately test reboot with intake enabled, queue/write behavior, log-free backup/download, [second-disk migration](storage-migration.md) and a full [recovery rehearsal](system-backup-restore.md) on another Ubuntu target. A first visible log alone does not complete these steps.
