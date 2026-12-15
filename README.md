# netbox-infra-sync

Keep [NetBox](https://github.com/netbox-community/netbox) current, automatically, from the systems that already know your network:

| Source | What it brings into NetBox | Reads from |
|---|---|---|
| **VMware vCenter** | ESXi hosts, VMs, NICs, IPs, disks, CPU, memory | [netbox-sync](https://github.com/bb-Ricardo/netbox-sync), run behind a guard |
| **Aruba CX switches** | Ports, VLAN modes, LAGs, IPs, transceivers, serials, firmware | Each switch's AOS-CX REST API (Aruba Central as fallback) |
| **WatchGuard Fireboxes** | Interfaces, IPs, BOVPN tunnels with their IKE / IPsec settings | The Fireware configuration backups (XML) on a file share |
| **Microsoft Azure** | VNets, subnets, VMs, disks, NICs, public IPs, site-to-site VPNs | Azure Resource Graph, with a read-only service principal |

Each sync runs nightly from a systemd timer, writes only what changed, and emails a report.
There is also a small module that maps Entra ID app roles to NetBox groups at SSO login.

Everything except netbox-sync itself is plain Python 3 using only the standard library.

## How it fits together

```mermaid
flowchart LR
    vc[vCenter] -->|netbox-sync + guard| nb[(NetBox)]
    sw[Aruba CX switches] -->|REST API, read-only| as[aruba_sync.py]
    ac[Aruba Central] -.->|fallback, compare only| as
    as --> nb
    share[Firebox config backups on a share] -->|read-only mount| fs[fw_sync.py]
    fs --> nb
    az[Azure Resource Graph] -->|Reader role| azs[azure_sync.py]
    azs --> nb
    nb --> mail[Nightly email reports]
```

The four timers are chained: each sync waits for the earlier ones, so two never write at the same time.

| Time | Unit | Sync |
|---|---|---|
| 02:30 | `netbox-sync.timer` | vCenter |
| 03:15 | `aruba-sync.timer` | Aruba switches |
| 03:45 | `firebox-sync.timer` | Fireboxes |
| 04:15 | `azure-sync.timer` | Azure |

## Safety model

NetBox usually also holds data that no source system knows about. The syncs are built so that a bad
night cannot damage it:

- **Read-only at the source.** Nothing is ever written to a switch, a Firebox, vCenter, Aruba Central or Azure.
- **Never delete.** The Aruba, Firebox and Azure syncs create and update; things that disappeared are reported.
  Only the vCenter sync prunes, after 30 days, and only objects it created.
- **A guard on every run.** A run that wants to make more than 40 changes writes nothing and reports
  `HELD`. The vCenter sync has its own guard that checks a set of invariants before and after.
- **A journal and an undo.** Every write is stored with its previous value. `undo <journal> --apply` reverts one run.
- **One NetBox user per sync**, so the changelog shows who changed what.
- **Shadow mode.** Every sync can print what it would do without writing.
- **Secrets stay out.** Pre-shared keys and passwords in Firebox configs are never read into NetBox, and
  tokens are removed from the logs attached to reports.

## Repository layout

```
bin/              the syncs and their shared modules (install to /opt/netbox-sync/bin)
tools/            read-only probes and checks (install to /opt/netbox-sync/tools)
systemd/          services, timers and tmpfiles rules
config-examples/  every file that goes in /etc/netbox-sync, with placeholders
docs/             how each integration works and how to set it up
```

## Documentation

1. [Architecture](docs/01-architecture.md): the shared pattern, files and accounts.
2. [Setup](docs/02-setup.md): step-by-step installation.
3. [vCenter](docs/03-vcenter.md)
4. [Aruba switches](docs/04-aruba.md)
5. [Fireboxes](docs/05-firebox.md)
6. [Azure](docs/06-azure.md)
7. [SSO roles](docs/07-sso-roles.md)
8. [Operations](docs/08-operations.md): reports, undo and troubleshooting.

## Requirements

- NetBox 4.x (built and run against 4.7), reachable over HTTPS from the host that runs the syncs.
- Linux with systemd and Python 3.9 or later. `curl` for sending mail.
- For each source you use: the read-only access described in its document.

You can install only the integrations you need. The Aruba, Firebox and Azure syncs are independent of each other;
they share `nb_client.py`, `aruba_write.py` (the NetBox writer, journal and undo) and `netbox_sync_report.py` (mail).

## Status and limits

This was built for one environment and then generalised. Read these before relying on it:

- **Aruba:** tested on AOS-CX 10.13 (6000, 6100, 6200, 6300 series, standalone and VSF). Classic Central API only.
- **Fireboxes:** reads Fireware XML configurations saved from Policy Manager (tested with Fireware 12.x).
  Cloud-managed Fireboxes have no XML backup and are not covered. Only AES and SHA algorithms are mapped
  for tunnel crypto; a gateway using anything else is held and reported with its Fireware code.
- **Azure:** network security groups and VNet peerings are not synced.
- **Interface and VPN models:** NetBox lets an interface terminate one tunnel only, so every tunnel end gets
  its own virtual interface (`bvpnN` on a Firebox, one per connection on an Azure VPN gateway).
- There is no test suite in this repository. Use shadow mode first, on every integration.

## License

MIT. See [LICENSE](LICENSE).
