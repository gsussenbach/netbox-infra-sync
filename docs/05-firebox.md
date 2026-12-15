# WatchGuard Fireboxes

`fw_sync.py` keeps Firebox interfaces, IP addresses and BOVPN tunnels in NetBox current from the Fireware
configuration backups.

## Why the configuration backups

Fireboxes managed with WatchGuard System Manager have no API that returns interfaces and addresses. If you
save a configuration backup (the XML from Policy Manager) before and after every change, the newest backup of
each Firebox is an accurate copy of its configuration. The sync reads those files and never logs in to a
Firebox.

> The process depends on the backups. A change that is not followed by a backup is not seen, and a stale
> backup (a test save that was rolled back) is taken as the truth. Save a backup after every change, and
> after every rollback.

## The share

The sync expects a folder mounted read-only at `/mnt/fwconfig`, laid out by year and then any subfolder:

```
/mnt/fwconfig/2026 Configurations/<site>/<anything>.xml
/mnt/fwconfig/2025 Configurations/<site>/<anything>.xml
```

- Year folders are named `2026` or `2026 Configurations`. The two newest are read (`--years`).
- File and folder names do not matter. Files are grouped by the **Fireware system name inside the XML**, and
  the newest file (by modification time) of each Firebox is used.

## How a run works

1. Wait while the vCenter or Aruba sync is running. The unit requires the mount.
2. Read the header of every XML, group by system name, and fully parse the newest file of each Firebox.
3. Match each Firebox to NetBox: hardware by **serial number**, virtual Fireboxes by **VM name**.
4. Compare interfaces, addresses and tunnels; plan, guard, write, journal and mail.

## What is synced

| Item | Rule |
|---|---|
| Interface description | The configuration wins: the Fireware description, else the interface name |
| Interface enabled, MTU, LAG | From the configuration |
| Interfaces missing in NetBox | Created, except unused physical ports (disabled, no IP, not in a LAG) |
| IPs missing in NetBox | Added. An unassigned NetBox address is reused; one assigned to another object in the same VRF is held |
| IP on the wrong interface, wrong mask | Moved or fixed |
| IPs in NetBox, not in the config | Unassigned, never deleted, and only where the config is the truth (static interfaces, BOVPN, VLAN, loopback) |
| BOVPN tunnels | Created and kept current (below) |
| Firmware | A firmware custom field, only where it already has a value |
| Report only | NetBox interfaces not in the config, VLAN membership, zones |

### How NetBox holds a Firebox

- **Interface names** are the Fireware device names: `eth0`, `vlan201`, `bond0`, `bvpn33`, `lo0`.
- **FireClusters** are a virtual chassis with one device per member, each with its serial. Interfaces and
  addresses live on one member; the other carries only its own management and HA addresses.
- **VRFs.** Cluster HA addresses go in a VRF named `FireCluster-HA`, and link-local BOVPN tunnel addresses in a
  VRF named `BOVPN-LinkLocal`. Create both VRFs before the first run.
- **FireboxV** (VMware) and **FireboxCloud** (Azure) are NetBox virtual machines. On FireboxCloud only the
  BOVPN interfaces are synced: the NICs and their addresses come from Azure.

### BOVPN tunnels

Every BOVPN gateway in a configuration gets its NetBox tunnel (`fw_tunnels.py`):

| Object | Built as |
|---|---|
| Tunnel | Name = the gateway name, encapsulation IPsec tunnel, status active or disabled, description `peer <public IP>; routed BOVPN on bvpnN (<tunnel IP>); remote nets: <VPN routes>` |
| Firebox end | Termination on the `bvpnN` interface, role peer, outside IP = the Firebox's address on the gateway's local interface |
| Crypto | `Profile-<name>` with `IKEv1-<name>` or `IKEv2-<name>` and `IPSEC-<name>`, phase 1 proposals `IKE-<name>-<enc>-<hash>-dh<group>`, phase 2 proposals by their Fireware name |

- **Pre-shared keys are never read into NetBox.**
- **Existing tunnels** have their status, description and crypto kept current. On a tunnel between two of your
  own Fireboxes only one end updates the shared profile (the end the profile is named after, else the hub).
- **A new gateway whose peer is one of your Fireboxes** joins that Firebox's tunnel as a second end.
- **Policy-based gateways** (no virtual interface) are matched by name.
- **Mobile VPN gateways** (peer "Any") are skipped.
- **Unknown algorithms:** only AES and SHA are mapped. A gateway using another algorithm is held and the report
  shows the Fireware code.
- **Nothing is deleted.** A tunnel whose gateway is gone from the configuration is reported.

## Site settings

`/etc/netbox-sync/firebox.json` is optional (see `config-examples/firebox.json`):

| Key | Meaning |
|---|---|
| `ignore` | Fireware system names that are never compared or written |
| `vm_names` | Fireware system name → NetBox VM name, when a virtual Firebox is named differently in NetBox |
| `accepted_duplicate_ips` | `["<system name>", "<ip>"]` pairs: the same address on two interfaces on purpose |

## The guard

| Rule | Effect |
|---|---|
| More than 40 changes in one run | Whole run held, exit 5 |
| More than 5 unassigns in one run | Unassigns held; the rest is written |
| An IP held by another object in the same VRF | That change is held and listed |
| A write rejected by NetBox | Reported, exit 4 |

## Setup

1. **Share access.** Create a domain account with read-only access to the configuration folder.
2. **Mount.** Install `cifs-utils`, write the credentials file, add the line from
   `config-examples/fwconfig.fstab` to `/etc/fstab`, and check it is read-only:

   ```bash
   apt-get install -y cifs-utils
   install -o root -g root -m 0600 /dev/null /etc/netbox-sync/fwconfig.cred   # then edit
   mkdir -p /mnt/fwconfig && mount /mnt/fwconfig
   ls /mnt/fwconfig && touch /mnt/fwconfig/x      # touch must fail: Read-only file system
   ```

3. **NetBox objects.** Each hardware Firebox must exist as a device with its **serial number** (a FireCluster as
   a virtual chassis). Create the VRFs `FireCluster-HA` and `BOVPN-LinkLocal`.
4. **Inventory.** See which file is used for each Firebox and how it matches NetBox:

   ```bash
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_probe.py
   ```

   Put Fireboxes you do not manage in `firebox.json` under `ignore`.
5. **Shadow run:**

   ```bash
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_sync.py shadow
   ```

   The last lines include a crypto check: how many existing tunnels match what the sync would generate.
6. **NetBox write user.** Create `svc-firebox-sync` with:
   - view, add, change (and delete, for undo) on DCIM interface, Virtualization VM interface, IPAM IP address,
     and the VPN models: tunnel, tunnel termination, IKE proposal, IKE policy, IPsec proposal, IPsec policy,
     IPsec profile;
   - change on DCIM device (firmware custom field);
   - view on device, virtual chassis, virtual machine and VRF.

   Put its token in `/etc/netbox-sync/firebox-netbox.env`.
7. **Plan, then write:**

   ```bash
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_sync.py sync --plan-only --no-mail
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_sync.py sync --max-changes 200
   ```

8. **Timer.** Install and enable `firebox-sync.service` and `firebox-sync.timer`.

## Adding a Firebox

1. Create it in NetBox with its serial number.
2. Save its configuration backup to the share.
3. Run `fw_sync.py sync --plan-only --no-mail --firebox <system name>` and check the plan. A new Firebox usually
   needs a first run by hand with `--max-changes` above 40.

## Troubleshooting

| Symptom | Cause |
|---|---|
| A Firebox shows an old or test state | The newest backup is a test or pre-rollback file. Save a fresh backup |
| "NOT COMPARED: no NetBox device with serial …" | The device is missing in NetBox or has no serial |
| An IP is "held: assigned to …" | Another object holds the address in the same VRF. Decide which is right |
| "VRF … not in NetBox" | Create the `FireCluster-HA` and `BOVPN-LinkLocal` VRFs |
| "unknown Fireware algorithm" | Add the code to `IKE_ENC` / `IKE_HASH` / `ESP_ENC` / `ESP_HASH` in `fw_tunnels.py` |

`tools/fw_tunnel_probe.py --firebox <system name> --have bvpn1` prints how one gateway looks in the
configuration and in NetBox, with secrets masked. Use it to check the mapping on your Fireware version.
