# Aruba CX switches

`aruba_sync.py` keeps the switch data in NetBox current from the switches themselves.

## Sources

1. **The switch's AOS-CX REST API** (primary), over HTTPS with a read-only local user. It returns structured
   data for everything the sync needs.
2. **Aruba Central, Classic API** (fallback), for switches the server cannot reach. Central's monitoring data
   has no port descriptions, LAG members, prefix lengths or transceivers, so a switch read from Central is
   **compared only and never written**.

## How a run works

1. Wait while the vCenter sync is running.
2. Read every NetBox device whose manufacturer matches Aruba / HPE, except hypervisors. Each switch or VSF
   stack is one unit, read once at its primary IP.
3. Read each unit from its REST API; fall back to Central if it cannot be reached.
4. Compare, plan, guard, write, journal and mail (see [Architecture](01-architecture.md)).

## What is synced

| Area | Written to NetBox | Report only |
|---|---|---|
| Ports | Description, enabled, MTU, LAG membership, 802.1Q mode, untagged and tagged VLANs | Interfaces that exist on one side only |
| IP addresses | New interface IPv4 addresses, with prefix length | IPs the switch no longer has; management IP differences |
| Transceivers | Inventory items (vendor, part number, serial) | Items whose transceiver is gone |
| Inventory and stacks | Device serials, an existing firmware custom field | Hostnames, stack membership and roles |
| VLANs | - | VLAN names, VLANs on one side only |
| LLDP | - | Neighbours with no cable in NetBox |

Rules:

- Only units read from the switch itself are written.
- Nothing is deleted.
- An empty switch description never overwrites NetBox's.
- The management IP and IPv6 addresses are not written.

### Mapping notes

- **VLAN mode** uses the switch's applied values (`applied_vlan_mode`, `applied_vlan_tag`,
  `applied_vlan_trunks`). Native VLAN with a trunk list becomes NetBox `tagged`; with no trunk list, `tagged-all`.
- **LAG members** report their LAG's VLANs, so VLANs are compared on the LAG only.
- **Stacks:** VSF member number = NetBox virtual chassis position. Serials come from `/system/subsystems`.
- **Requests** use `depth=2` with no attribute list: AOS-CX rejects a whole request if one named attribute is
  unknown on that firmware.
- `/system/vsf_members` returns 400 on a non-stacking model. That is normal.

## What NetBox must already hold

The sync updates switches; it does not create them.

- A device per switch, with a device type whose manufacturer name contains Aruba, HPE or Hewlett.
- For a VSF stack: a virtual chassis, one device per member, positions equal to the VSF member numbers.
- A **primary IP** on each unit (on the VC master for a stack), reachable from the sync host. The convention
  used here is an interface named `mgmt`, management only, holding that address.
- The site's VLANs, so port VLAN assignments can be resolved.

## The guard

| Rule | Effect |
|---|---|
| More than 40 changes in one run | Whole run held, exit 5 |
| More than 2 serial changes | Serial changes held; the rest is written |
| A write rejected by NetBox | Reported, exit 4 |

Set another limit for one run with `--max-changes N`, or for the service with `ARUBA_SYNC_MAX_CHANGES`.

## Accepted differences

`/etc/netbox-sync/aruba-shadow-ignore.txt` holds one substring per line. A finding that contains one is counted
as "Ignored" and never written. Use it for differences you keep on purpose, and keep it short.

## Setup

1. **Switch user.** On every switch (or in the Central group configuration), create a local user in the
   built-in `operators` group and enable the HTTPS server on the management VRF:

   ```
   user svc-netbox-ro group operators password plaintext <password>
   https-server vrf mgmt
   ```

   Allow HTTPS from the sync host to the switch management addresses.
2. **Credentials.** Copy `config-examples/aruba-switch.env` to `/etc/netbox-sync/aruba-switch.env`.
3. **Central (optional).** Create an API client in Central, then copy `config-examples/aruba-uswest.env` to
   `/etc/netbox-sync/aruba-<region>.env`, one file per region. Check it with `aruba_sync.py probe`.
4. **Reachability.** See which switches answer and accept the login:

   ```bash
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/reach_check.py
   ```

5. **Shadow run.** Compare everything, or one switch:

   ```bash
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/aruba_sync.py shadow --dry-run
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/aruba_sync.py shadow --dry-run --only CORE
   ```

   Sort the findings into mapping problems (fix NetBox or tell us) and real drift.
6. **NetBox write user.** Create `svc-aruba-sync` with view, add and change on: DCIM interface, inventory item,
   device; IPAM IP address; Extras journal entry. Add delete if you want `undo` to remove what a run created.
   Put its token in `/etc/netbox-sync/aruba-netbox.env`.
7. **Plan, then write:**

   ```bash
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/aruba_sync.py sync --dry-run --plan-only
   sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/aruba_sync.py sync --max-changes 200
   ```

8. **Timer.** Install and enable `aruba-sync.service` and `aruba-sync.timer`.

## Troubleshooting

| Symptom | Cause |
|---|---|
| A switch shows "from Central (report only)" | The host cannot reach port 443 or log in: check the primary IP in NetBox, routing and firewall, and the user |
| A reply is cut off (IncompleteRead, reset, timeout) | Retried after 3 s and 10 s; if it still fails the switch is compared from Central for that run |
| A hypervisor appears in the report | It is HPE hardware: give it a role whose name contains "hypervisor" |
| Central calls fail after replacing tokens | Delete `/opt/netbox-sync/cache/aruba-<region>-token.json` |

`tools/cx_probe.py <switch ip>` compares one switch with NetBox by count, and is the quickest way to check a
new model or firmware.
