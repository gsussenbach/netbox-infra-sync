# vCenter

The vCenter sync is [netbox-sync](https://github.com/bb-Ricardo/netbox-sync) by bb-Ricardo, run behind a guard
and followed by a report. This repository adds the guard, the report and the systemd unit; it does not
change netbox-sync.

## How a run works

`netbox-sync.service` never starts netbox-sync on its own:

1. **Snapshot.** `netbox_sync_guard.py` reads everything in NetBox that must survive a sync.
2. **Sync.** netbox-sync reads vCenter and writes the differences.
3. **Snapshot again and compare.** If an invariant moved, the guard exits non-zero and the unit fails.
4. **Report.** `netbox_sync_report.py` runs from `ExecStopPost=`, so it runs whether the job passed or
   failed. It reads this run's journal, builds the summary and mails it with the log attached.

A report arrives every night. No email means the job did not run.

## What is synced

| vCenter | NetBox |
|---|---|
| ESXi hosts | Devices (matched by serial) |
| Virtual machines | Virtual machines, with vCPUs, memory, platform and disks |
| VM network adapters | VM interfaces and MAC addresses |
| Guest IP addresses | IP addresses, only inside `permitted_subnets` |
| Clusters | Clusters, mapped to sites with `cluster_site_relation` |

Objects netbox-sync creates are tagged `NetBox-synced`. An object vCenter stops reporting is tagged as orphaned
and deleted after `prune_delay_in_days`.

## The guard

Each check compares the snapshot before the sync with the snapshot after.

| # | Fails when |
|---|---|
| 0 | An IP comes off an interface that still exists and is not orphaned, with no new address on it |
| 1 | A link-local address appears in the global table |
| 2 | A VRF loses addresses or prefixes |
| 3 | A virtual chassis changes master, members or tags, or disappears |
| 4 | A device the sync did not create disappears or gains the sync tag |
| 5 | A watched VM changes role, loses an interface name, or exists twice |
| 6 | Tunnels or tunnel terminations fall in number |
| 7 | More than `--max-orphans` objects are orphaned in one run |
| 8 | More than `--max-new-objects` objects are created in one run |

Exit codes: `0` held, `1` an invariant moved, `2` the sync itself failed, `3` NetBox could not be read.

- **Watched VMs** (check 5) come from `GUARD_WATCHED_VMS` in `token.env`. List the VMs that another sync or a
  person maintains, such as virtual firewalls.
- **Allowed exceptions** to check 0 go in `/etc/netbox-sync/allow-unassign.txt`, one address per line.

Print the guard's view of NetBox without changing anything:

```bash
sudo -u netbox-sync bash -c 'set -a; . /etc/netbox-sync/token.env; \
  /usr/bin/python3 /opt/netbox-sync/bin/netbox_sync_guard.py check'
```

## Things to configure carefully

- **Addresses in VRFs.** netbox-sync has no idea of VRFs. If you keep link-local or overlapping space in VRFs,
  exclude it in `permitted_subnets`, or it is written to the global table.
- **Cluster addresses.** A Windows failover or SQL cluster address is reported by both nodes. netbox-sync
  cannot pick an owner, so it detaches the address and it flips between nodes. Exclude each one with
  `!<ip>/32`, remove the sync tag from the address in NetBox, and leave it unassigned with the role VIP.
- **Virtual firewalls.** Put them in `vm_exclude_filter`. netbox-sync matches vCenter adapters to existing
  interfaces by MAC and would overwrite the firewall's interface names, descriptions and addresses.
- **Site mapping.** Anchor the patterns in `cluster_site_relation` (`^Prod$`), or "Prod" also matches
  "Production".
- **Long outages.** A VM that is off for longer than the prune delay loses its IP records, because VMware
  Tools stops reporting them.
- **Log level.** The report needs netbox-sync's debug lines, and at that level netbox-sync prints its
  configuration, including the token and password. Keep `/var/log/netbox-sync` private (`0750`); the report
  removes those values from the attached log.

## Setup

1. **vCenter account.** Create a read-only user, for example `svc-netbox-sync@vsphere.local`, with the
   read-only role at the vCenter level.
2. **NetBox account.** Create the local user `svc-netbox-sync`, give it the permissions netbox-sync asks for
   in its README, and create a token.
3. **Install netbox-sync** in its own virtualenv:

   ```bash
   git clone https://github.com/bb-Ricardo/netbox-sync.git /opt/netbox-sync/netbox-sync
   python3 -m venv /opt/netbox-sync/venv
   /opt/netbox-sync/venv/bin/pip install -r /opt/netbox-sync/netbox-sync/requirements.txt
   ```

4. **Settings.** Copy `config-examples/vcenter-settings.ini` to `/etc/netbox-sync/settings.ini`
   (`0640 root:netbox-sync`) and fill it in. Check the option names against the `settings-example.ini` of the
   netbox-sync release you installed.
5. **Dry run.** netbox-sync has its own dry-run switch (`-n`). Run it and read the log:

   ```bash
   sudo -u netbox-sync env REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
     /opt/netbox-sync/venv/bin/python /opt/netbox-sync/netbox-sync/netbox-sync.py \
     -c /etc/netbox-sync/settings.ini -n
   ```

6. **Unit.** Install `systemd/netbox-sync.service` and `netbox-sync.timer`. Adjust the paths and the two guard
   limits on the `ExecStart` line.
7. **First run by hand**, after a database backup: `systemctl start netbox-sync.service`, then read the email.

## Reading the report

| Subject | Meaning |
|---|---|
| `[vCenter sync] OK - no changes in …` | Nothing created, updated, orphaned or deleted |
| `[vCenter sync] OK - 12 updated in …` | Normal |
| `[vCenter sync] FAILED - 1 invariant moved` | The guard caught something; read "Invariants that moved" |
| `[vCenter sync] FAILED - sync exited N, invariants not checked` | netbox-sync itself failed |

One failure signature is reported but not counted: netbox-sync 1.8.x recreates MAC address objects and cannot
detach one that an interface uses as its primary MAC. NetBox rejects the change and the live assignment stays
correct. Set `SUPPRESS_KNOWN=0` in `report.env` to count it as an error.
