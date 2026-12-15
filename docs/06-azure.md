# Microsoft Azure

`azure_sync.py` brings the Azure network and virtual machines into NetBox, read through Azure Resource Graph
with a service principal that only has the `Reader` role.

## What is synced

| Azure | NetBox |
|---|---|
| Subscription | A cluster of type `Azure`, named like the subscription |
| Region in use | A site `AZURE-<REGION>` |
| VNet address spaces | Prefixes with status container |
| Subnets | Prefixes with status active |
| Virtual machines | Virtual machines: status (active, or offline when deallocated), vCPUs and memory from the VM size, platform from the guest OS, size and resource group in the comments |
| Managed disks | Virtual disks `OS disk` and `Data disk LUN <n>` |
| Network interfaces | VM interfaces, MAC addresses, private IPs, primary IPv4 |
| Public IPs on a NIC | IP addresses on that interface |
| Other public IPs | IP addresses described by the resource that holds them (firewall, gateway, load balancer, Bastion, NAT gateway); unattached ones are reported |
| VPN gateways | Devices (type `Azure VPN Gateway`, role `VPN Gateway`), one virtual interface per IP configuration and one per connection |
| Site-to-site connections | Tunnels, named like the Azure connection |

Not synced: network security groups and VNet peerings.

### Routing tables

A VNet whose address space sits inside `AZURE_GLOBAL_RANGES` (in `azure.env`) is written to NetBox's global
table. Every other VNet gets its own VRF, `AZ-<vnet name>`, so overlapping lab ranges do not collide with your
real ones.

### VPN tunnels

| Connection | Result |
|---|---|
| Between two of your Azure gateways | One tunnel per pair, with both ends (hub and spoke) |
| To a device that already has the tunnel in NetBox (a firewall end whose description names the gateway's public IP) | The Azure end is added to that existing tunnel |
| To anything else | A tunnel with only the Azure end (role peer), the peer and remote networks in the description |

Shared keys are never read. Local network gateways with no connection are reported.

### Rules

- Every object the sync creates is tagged `azure-sync`.
- On a VM that already exists in NetBox under the same name, it updates the status and size and fills empty
  fields; disks are added only when the VM has none.
- It never deletes and never unassigns.
- Interfaces named like firewall interfaces (`bvpnN`, `loN`, `vlanN`, `bondN`) on a VM are left alone.
- Disk sizes are written in decimal megabytes (GB × 1000), the same unit netbox-sync uses.

## Guard

More than 40 changes in one run holds the whole run (exit 5). The first run creates hundreds of objects:
run it by hand with a higher `--max-changes`.

## Setup

### 1. App registration (Azure portal)

1. **Entra ID → App registrations → New registration.** Name it, for example, `svc-netbox-azure-ro`. Single
   tenant, no redirect URI.
2. Note the **Application (client) ID** and the **Directory (tenant) ID** from the Overview page.
3. **Certificates & secrets → New client secret.** Copy the secret **value** now; it is shown once. Put the
   expiry date in your calendar.
4. Add **no** API permissions. The app only needs an Azure role.

### 2. Reader role

For each subscription (or once on a management group above them):

**Subscription → Access control (IAM) → Add role assignment → Reader → select the app.**

A new subscription needs its own assignment before the sync can see it.

### 3. Credentials and check

Copy `config-examples/azure.env` to `/etc/netbox-sync/azure.env`, fill it in, and run the check. The negative
test tries to create a resource group and expects to be refused, which proves the access is read-only:

```bash
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/azure_check.py --negative-test
```

### 4. NetBox objects and write user

1. Create the **cluster type** `Azure` and the **device role** `Virtual Machine` (with "VM role" enabled).
   Without them the sync holds every VM and says so.
2. Create the local user `svc-azure-sync` with two permissions:
   - **write** (view, add, change) on: site, platform, MAC address, VRF, prefix, IP address, cluster,
     virtual machine, VM interface, virtual disk, tag, manufacturer, device type, device role, device,
     interface, tunnel, tunnel termination, IKE policy, IPsec policy, IPsec profile;
   - **delete** on the same types, limited with the constraint `{"tags__slug": "azure-sync"}`, so `undo` can
     only remove what the sync created.
3. Put its token in `/etc/netbox-sync/azure-netbox.env`.

### 5. Probe, shadow, first run

```bash
# read-only comparison of Azure and NetBox
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/azure_probe.py
# the plan, nothing written
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/azure_sync.py shadow
# database backup, then the first write
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/azure_sync.py sync --max-changes 1000
# a second shadow should show no changes
sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/azure_sync.py shadow --quiet
```

`azure_vpn_probe.py` prints the VPN gateways, their connections and who holds each peer address in NetBox.

### 6. Timer

Install and enable `azure-sync.service` and `azure-sync.timer`.

## Troubleshooting

| Symptom | Cause |
|---|---|
| "no subscriptions visible" | Reader is not assigned yet, or has not propagated (wait a few minutes) |
| `AADSTS7000215` at login | The secret ID was copied instead of the secret value |
| "cluster type Azure not in NetBox" | Create the cluster type `Azure` |
| "IP … already on …" held | The address is on another object in NetBox. Decide which is right |
| A new subscription is missing | Assign Reader on it |
