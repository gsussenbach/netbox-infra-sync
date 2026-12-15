# Architecture

## One pattern, four sources

The Aruba, Firebox and Azure syncs are built the same way. The vCenter sync wraps an existing tool
(netbox-sync) and adds a guard and a report around it.

Every run goes through the same steps:

1. **Read NetBox** with a read-only token.
2. **Read the source**: switch REST APIs, config backup files, or Azure Resource Graph.
3. **Compare and plan.** Each difference becomes either a planned change or a report-only finding.
4. **Guard.** If the plan is larger than the limit (40 changes by default), nothing is written.
5. **Write** with the sync's own NetBox user, one change at a time. A change whose parent failed is held.
6. **Journal.** Every write is saved with its previous value in `/var/log/<sync>/sync-<stamp>.json`.
7. **Report** by email: what was written, what was held, what failed, and what is only reported.

Each sync has three modes:

| Mode | What it does |
|---|---|
| `shadow` | Reads, compares and prints. Writes nothing. |
| `sync` | Plans, guards, writes, journals and mails. `--plan-only` stops before writing. |
| `undo <journal>` | Shows how a run would be reverted. `--apply` reverts it. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 4 | A write was rejected by NetBox (the other writes stand) |
| 5 | The run was held by the guard |

The systemd units treat 4 and 5 as success (`SuccessExitStatus=4 5`): both are reported by email, and a
failed unit would only add noise.

## Shared modules

| File | Used for |
|---|---|
| `bin/nb_client.py` | Read-only NetBox client, `KEY=VALUE` and JSON config readers |
| `bin/aruba_write.py` | NetBox writer, `apply` (journal entries) and `undo`; used by all three custom syncs |
| `bin/netbox_sync_report.py` | The vCenter report, and the mail and redaction helpers the other reports reuse |

## Files on the host

| Path | Content |
|---|---|
| `/opt/netbox-sync/bin` | The scripts in `bin/` |
| `/opt/netbox-sync/tools` | The scripts in `tools/` |
| `/opt/netbox-sync/venv`, `/opt/netbox-sync/netbox-sync` | netbox-sync and its virtualenv (vCenter only) |
| `/opt/netbox-sync/cache` | netbox-sync's cache and the Aruba Central token cache |
| `/etc/netbox-sync` | All configuration and credentials (`0640 root:netbox-sync`) |
| `/var/log/netbox-sync`, `aruba-sync`, `firebox-sync`, `azure-sync` | Logs and journals (`0750`, kept 30 days) |

Everything runs as the unprivileged system user `netbox-sync`.

## Accounts

Use a separate account for every direction, so access can be removed one piece at a time and the NetBox
changelog shows which sync made a change.

| Account | Where | Rights |
|---|---|---|
| read-only NetBox user (token in `token.env`) | NetBox | View everything |
| `svc-netbox-sync` | NetBox | What netbox-sync needs (see its documentation) |
| `svc-aruba-sync` | NetBox | Write: interfaces, IP addresses, inventory items, devices, journal entries |
| `svc-firebox-sync` | NetBox | Write: interfaces, VM interfaces, IP addresses, the VPN models |
| `svc-azure-sync` | NetBox | Write: see [Azure](06-azure.md) |
| `svc-netbox-sync@vsphere.local` | vCenter | Read-only |
| `svc-netbox-ro` | Each switch | Local user in the built-in `operators` group |
| Central API client | Aruba Central | Read |
| a domain account | File share | Read-only on the configuration folder |
| app registration | Entra ID | `Reader` on each subscription, no API permissions |

Local NetBox users are used on purpose: a token inherits its owner's rights, so do not tie a sync to a person's
SSO account.

## Ownership of data

More than one sync can touch the same object. The rules that keep them apart:

- **vCenter** only manages objects tagged `NetBox-synced`.
- **Azure** tags everything it creates `azure-sync` and only updates or deletes those.
- **Aruba** only writes devices whose manufacturer matches Aruba / HPE and that are not hypervisors.
- **Firebox** only writes devices and VMs it matched to a configuration backup. On FireboxCloud VMs it only
  touches the BOVPN interfaces; the NICs belong to the Azure sync.
- Virtual firewalls (FireboxV) are excluded from the vCenter sync and maintained by the Firebox sync.
