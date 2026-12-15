#!/usr/bin/env python3
"""Azure -> NetBox sync.

    azure_sync.py shadow [--json plan.json] [--quiet]                       compare only, nothing written
    azure_sync.py sync [--plan-only] [--max-changes N] [--no-mail]           write, journal, mail (nightly)
    azure_sync.py undo /var/log/azure-sync/sync-<stamp>.json [--apply]       revert a run (dry run by default)

Reads Azure with svc-netbox-azure-ro (/etc/netbox-sync/azure.env, Reader on every subscription),
reads NetBox with /etc/netbox-sync/token.env, writes as svc-azure-sync
(/etc/netbox-sync/azure-netbox.env). Exit 0 ok, 4 a write failed, 5 held by the guard.

What it writes (design agreed 2026-11-17):
  sites        AZURE-<REGION> for every region in use (copies region/group/tenant of an existing AZURE- site)
  clusters     one per subscription, named like it, type Azure
  VRFs         one per isolated VNet (address space outside AZURE_GLOBAL_RANGES), named AZ-<vnet>
  prefixes     VNet address spaces (status container) and subnets (active), site = region,
               VRF = global for corporate VNets, AZ-<vnet> for isolated ones
  VMs          missing -> create (cluster, site, status active / offline when deallocated, role
               Virtual Machine, size / OS / resource group in comments); existing -> status, empty site
               vCPUs and memory (MB) from the VM size (Azure vmSizes API), always kept current;
               platform from the guest OS (instance view, else the image), created if missing,
               set when NetBox has none or on VMs this sync created
  disks        virtual disks "OS disk" and "Data disk LUN <n>", size from the managed disk (GB x 1000 = MB, same as the vCenter sync);
               existing ones resized; on VMs this sync did not create, only when NetBox has no disks
  interfaces   one per Azure NIC, named like the NIC; existing VMs: the NetBox interface that already
               holds the NIC's private IP (else same name) - never bvpn / lo / vlan (Firebox sync)
  MACs         primary MAC per interface from Azure (created, or the existing primary MAC corrected)
  IPs          NIC private IPs (mask from the subnet) and public IPs, assigned to the interface;
               an unassigned NetBox address is reused, one assigned elsewhere is held
  public IPs   on firewalls, gateways, app gateways, load balancers, Bastion, NAT gateways:
               unassigned IPAM addresses, the Azure resource in the description
  primary IP   new VMs: primary IPv4 = private IP of the primary NIC
  VPNs         each Azure VPN gateway -> device (Microsoft / Azure VPN Gateway, role VPN Gateway) with one
               interface per IP configuration, its public IP assigned to it; each connection -> tunnel
               (ipsec-tunnel, shared profile "Azure default IKEv2" / "Azure default IKEv1 policy-based"):
               Azure <-> Azure = one tunnel, both ends (hub / spoke); to one of our Fireboxes = the Azure end
               added to the Firebox's existing BOVPN tunnel; AWS / partners = one-ended tunnel, peer and
               remote nets in the description. Named like the Azure connection. Shared keys are never read.
Never deletes or unassigns. Report only: NetBox Azure VMs gone from Azure, public IPs attached to
nothing, IPs whose mask differs, VMs in another Azure cluster than their subscription.
Every object it creates carries the tag azure-sync.
"""
import argparse, ipaddress, json, os, re, socket, sys, time, zipfile
from collections import Counter, defaultdict
from io import BytesIO

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nb_client as A                                        # noqa: E402  (NetBox reader, read_env)
import aruba_write as W                                     # noqa: E402  (NetBox writer, apply, undo)
import azure_probe as AP                                    # noqa: E402  (Azure client and queries)
import azure_vpn_probe as VP                                # noqa: E402  (VPN queries)

VERSION = '1.3.2'
WRITE_ENV = '/etc/netbox-sync/azure-netbox.env'             # svc-azure-sync token
LOG_DIR = '/var/log/azure-sync'
MAX_CHANGES = 40
MAX_LINES = 25
TAG = 'azure-sync'
TAGS = [{'slug': TAG}]
# VNets inside these ranges are routed with the rest of the network and go in NetBox's global table;
# every other VNet gets its own VRF. AZURE_GLOBAL_RANGES in /etc/netbox-sync/azure.env, comma separated
# (unset = every VNet gets its own VRF).
def _ranges():
    try:
        raw = A.read_env(AP.AZ_ENV).get('AZURE_GLOBAL_RANGES', '')
    except OSError:
        raw = ''
    return [ipaddress.ip_network(n.strip()) for n in raw.split(',') if n.strip()]


CORP_RANGES = _ranges()
SKIP_IF = re.compile(r'^(bvpn\d+|lo\d+|vlan\d+|bond\d+)$')  # Firebox sync's interfaces on the Firebox VMs
REF = re.compile(r'@\{([^}]+)\}')
KIND = {'azurefirewalls': 'Azure Firewall', 'virtualnetworkgateways': 'Azure VPN gateway',
        'applicationgateways': 'Azure Application Gateway', 'loadbalancers': 'Azure load balancer',
        'bastionhosts': 'Azure Bastion', 'natgateways': 'Azure NAT gateway', 'publicipprefixes': 'Azure public IP prefix'}
Q_VM = """Resources | where type =~ 'microsoft.compute/virtualmachines'
| project id, name, subscriptionId, resourceGroup, location,
  size = properties.hardwareProfile.vmSize, os = properties.storageProfile.osDisk.osType,
  power = properties.extended.instanceView.powerState.code, nics = properties.networkProfile.networkInterfaces,
  osName = properties.extended.instanceView.osName, osVersion = properties.extended.instanceView.osVersion,
  image = properties.storageProfile.imageReference, osDisk = properties.storageProfile.osDisk,
  dataDisks = properties.storageProfile.dataDisks"""
Q_DISK = """Resources | where type =~ 'microsoft.compute/disks'
| project id, name, subscriptionId, sizeGB = properties.diskSizeGB, sku = sku.name, managedBy"""
DISK_MB = 1000                                              # NetBox MB, decimal like netbox-sync (100 GB = 100000)
Q_PIP = """Resources | where type =~ 'microsoft.network/publicipaddresses'
| project id, name, subscriptionId, resourceGroup, location, ip = properties.ipAddress,
  method = properties.publicIPAllocationMethod, sku = sku.name, attached = properties.ipConfiguration.id,
  natgw = properties.natGateway.id"""


def r(x):
    return '@{' + x + '}'


def net(p):
    try:
        return ipaddress.ip_network(p, strict=False)
    except (ValueError, TypeError):
        return None


def host(a):
    return (a or '').split('/')[0]


def par(o):
    """Parent of a nested interface object: ('dev', id) / ('vm', id) / None."""
    o = o or {}
    if o.get('device'):
        return ('dev', o['device'].get('id'))
    if o.get('virtual_machine'):
        return ('vm', o['virtual_machine'].get('id'))
    return None


def lid(x):
    return (x or '').lower()


def chg(obj, op, path, sets, text, ref=None, oid=None, before=None):
    c = W._change('azure', '', obj, op, path, sets, before or {}, text, oid)
    c['ref'] = ref
    return c


# ---------------------------------------------------------------- planning
class Plan:
    def __init__(self):
        self.ch, self.held, self.report = [], [], []
        self.refs = {}                                      # ref -> existing NetBox id

    def add(self, c):
        self.ch.append(c)
        return c


def isolated(vnet):
    spaces = [net(s) for s in vnet.get('spaces') or []]
    return not spaces or any(s is None or not any(s.subnet_of(c) for c in CORP_RANGES if s.version == c.version)
                             for s in spaces)


def os_name(vm):
    """Platform name from the guest (instance view), else from the marketplace image, else None."""
    n, v = (vm.get('osName') or '').strip(), (vm.get('osVersion') or '').strip()
    if n:
        if 'windows' in n.lower():
            return n
        return f'{n[:1].upper()}{n[1:]} {v}'.strip()
    img = vm.get('image') or {}
    pub, offer, sku = (img.get('publisher') or ''), (img.get('offer') or ''), (img.get('sku') or '')
    m = re.search(r'(20\d\d)', sku)
    if pub.lower() == 'microsoftwindowsserver' and m:
        return f'Windows Server {m.group(1)}' + (' Datacenter' if 'datacenter' in sku.lower() else '')
    m = re.search(r'(\d\d)[._](\d\d)', sku)
    if pub.lower() == 'canonical' and m:
        return f'Ubuntu {m.group(1)}.{m.group(2)}'
    if 'windows-1' in offer.lower() or 'win1' in sku.lower():
        m = re.search(r'win(?:dows)?-?(1\d)', f'{offer} {sku}', re.I)
        return f'Windows {m.group(1)}' if m else None
    return None


def vm_disks(vm, disks):
    """[(name, size MB, description)] for the OS disk and data disks of a VM."""
    out = []
    for d, name in [(vm.get('osDisk') or {}, 'OS disk')] + [
            (x, f'Data disk LUN {x.get("lun")}') for x in sorted(vm.get('dataDisks') or [], key=lambda x: x.get('lun') or 0)]:
        md = disks.get(lid((d.get('managedDisk') or {}).get('id'))) or {}
        gb = md.get('sizeGB') or d.get('diskSizeGB')
        if gb:
            out.append((name, int(gb) * DISK_MB,
                        f'Azure disk {md.get("name") or d.get("name")}, {gb} GB{", " + md["sku"] if md.get("sku") else ""}'[:200]))
    return out


def plan(az, nb):
    P = Plan()
    subs = {s['subscriptionId']: s['displayName'] for s in az['subs']}
    nics = {lid(n['id']): n for n in az['nics']}
    pips = {lid(p['id']): p for p in az['pips']}
    vrf_by_id = {v['id']: v['name'] for v in nb['vrfs']}
    vrf_by_name = {v['name'].lower(): v for v in nb['vrfs']}
    sites = {s['name'].upper(): s for s in nb['sites']}
    tpl_site = next((s for n, s in sites.items() if n.startswith('AZURE-')), None)
    ctype = next((t for t in nb['cluster_types'] if t['name'].lower() == 'azure'), None)
    azure_clusters = {c['name'].lower(): c for c in nb['clusters']
                      if 'azure' in ((c.get('type') or {}).get('name') or '').lower()}
    tpl_cluster = next(iter(azure_clusters.values()), None)
    role = next((x for x in nb['roles'] if x['name'].lower() == 'virtual machine'), None)
    platforms = {x['name'].lower(): x for x in nb['platforms']}
    vdisks = defaultdict(list)
    for d in nb['vdisks']:
        vdisks[(d.get('virtual_machine') or {}).get('id')].append(d)
    disks = {lid(d['id']): d for d in az['disks']}

    def want_platform(name):
        if not name:
            return None
        p = platforms.get(name.lower())
        if p:
            P.refs[f'platform:{name.lower()}'] = p['id']
        elif f'platform:{name.lower()}' not in {c['ref'] for c in P.ch}:
            P.add(chg('dcim.platform', 'create', '/api/dcim/platforms/',
                      {'name': name, 'slug': re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:100], 'tags': TAGS},
                      f'platform {name}', ref=f'platform:{name.lower()}'))
        return f'platform:{name.lower()}'
    vms_az = defaultdict(list)
    for v in nb['vms']:
        if (v.get('cluster') or {}).get('id') in {c['id'] for c in azure_clusters.values()}:
            vms_az[v['name'].lower()].append(v)
    ifaces = defaultdict(list)
    for i in nb['ifaces']:
        ifaces[(i.get('virtual_machine') or {}).get('id')].append(i)
    ips = defaultdict(list)
    for ip in nb['ips']:
        ips[host(ip['address'])].append(ip)
    pfx = {(p['prefix'], (p.get('vrf') or {}).get('name')) for p in nb['prefixes']}

    # tag
    if not any(t['slug'] == TAG for t in nb['tags']):
        P.add(chg('extras.tag', 'create', '/api/extras/tags/',
                  {'name': TAG, 'slug': TAG, 'color': '0078d4', 'description': 'Created by azure_sync.py (Azure -> NetBox)'},
                  f'tag {TAG}', ref='tag'))

    # sites
    locs = sorted({(o.get('location') or '').upper() for k in ('vnets', 'vms') for o in az[k] if o.get('location')})
    for loc in locs:
        name = f'AZURE-{loc}'
        if name in sites:
            P.refs[f'site:{name}'] = sites[name]['id']
            continue
        body = {'name': name, 'slug': name.lower(), 'status': 'active', 'description': f'Azure region {loc.lower()}',
                'tags': TAGS}
        for k in ('region', 'group', 'tenant'):
            if tpl_site and tpl_site.get(k):
                body[k] = tpl_site[k]['id']
        P.add(chg('dcim.site', 'create', '/api/dcim/sites/', body, f'site {name}', ref=f'site:{name}'))

    # clusters
    if ctype is None:
        P.held.append('cluster type "Azure" not in NetBox: no clusters or VMs written')
    for sid, sname in sorted(subs.items(), key=lambda x: x[1].lower()):
        c = azure_clusters.get(sname.lower())
        if c:
            P.refs[f'cluster:{sid}'] = c['id']
        elif ctype:
            body = {'name': sname, 'type': ctype['id'], 'status': 'active',
                    'description': f'Azure subscription {sid}', 'tags': TAGS}
            for k in ('group', 'tenant'):
                if tpl_cluster and tpl_cluster.get(k):
                    body[k] = tpl_cluster[k]['id']
            P.add(chg('virtualization.cluster', 'create', '/api/virtualization/clusters/', body,
                      f'cluster {sname}', ref=f'cluster:{sid}'))

    # VRFs + prefixes
    vnet_vrf, subnet_info, vrf_owner = {}, {}, {}           # vnet id -> vrf | None; subnet id -> (net, vrf); vrf -> vnet id
    for vn in sorted(az['vnets'], key=lambda v: (subs.get(v['subscriptionId'], ''), v['name'].lower())):
        sname = subs.get(vn['subscriptionId'], vn['subscriptionId'])
        vrf = f'AZ-{vn["name"]}'[:100] if isolated(vn) else None
        if vrf and vrf_owner.setdefault(vrf, lid(vn['id'])) != lid(vn['id']):
            vrf = f'AZ-{vn["name"]}-{sname}'[:100]          # same VNet name in two subscriptions
        vnet_vrf[lid(vn['id'])] = vrf
        if vrf:
            if vrf.lower() in vrf_by_name:
                P.refs[f'vrf:{vrf}'] = vrf_by_name[vrf.lower()]['id']
            elif f'vrf:{vrf}' not in {c['ref'] for c in P.ch}:
                P.add(chg('ipam.vrf', 'create', '/api/ipam/vrfs/',
                          {'name': vrf, 'enforce_unique': False, 'tags': TAGS,
                           'description': f'Azure VNet {vn["name"]} ({sname}), isolated range'},
                          f'VRF {vrf}', ref=f'vrf:{vrf}'))
        site = f'AZURE-{(vn.get("location") or "").upper()}'
        rows = [(s, 'container', f'Azure VNet {vn["name"]} address space ({sname})')
                for s in vn.get('spaces') or []]
        for sn in vn.get('subnets') or []:
            pr = sn.get('properties') or {}
            for s in ([pr['addressPrefix']] if pr.get('addressPrefix') else []) + (pr.get('addressPrefixes') or []):
                rows.append((s, 'active', f'Azure subnet {sn.get("name")} ({vn["name"]}, {sname})'))
                if net(s):
                    subnet_info[lid(sn.get('id'))] = (net(s), vrf)
        for s, status, desc in rows:
            n = net(s)
            if n is None or (str(n), vrf) in pfx:
                continue
            pfx.add((str(n), vrf))
            body = {'prefix': str(n), 'status': status, 'description': desc[:200], 'tags': TAGS,
                    'scope_type': 'dcim.site', 'scope_id': r(f'site:{site}')}
            if vrf:
                body['vrf'] = r(f'vrf:{vrf}')
            P.add(chg('ipam.prefix', 'create', '/api/ipam/prefixes/', body,
                      f'prefix {n}{" vrf " + vrf if vrf else ""}  {desc}'))

    def ip_lookup(addr, vrf):
        return [x for x in ips.get(host(addr), []) if (x.get('vrf') or {}).get('name') == vrf]

    def want_ip(addr, vrf, if_ref, vmname, nicname, kind, if_id=None, mask_known=True):
        """Plan one NIC IP; returns the ref usable as primary IP, or None."""
        hits = ip_lookup(addr, vrf)
        mine = [x for x in hits if if_id and (x.get('assigned_object') or {}).get('id') == if_id
                and x.get('assigned_object_type') == 'virtualization.vminterface']
        if mine:
            if mask_known and mine[0]['address'] != addr:
                P.report.append(f'{vmname} {nicname}: {mine[0]["address"]} in NetBox, Azure subnet gives {addr}')
            P.refs[f'ip:{vrf}:{addr}'] = mine[0]['id']
            return f'ip:{vrf}:{addr}'
        free = [x for x in hits if not x.get('assigned_object')]
        if free:
            P.add(chg('ipam.ipaddress', 'update', f'/api/ipam/ip-addresses/{free[0]["id"]}/',
                      {'assigned_object_type': 'virtualization.vminterface', 'assigned_object_id': r(if_ref)},
                      f'IP {addr} -> {vmname} {nicname} (unassigned in NetBox)', oid=free[0]['id'],
                      before={'assigned_object_type': None, 'assigned_object_id': None}))
            P.refs[f'ip:{vrf}:{addr}'] = free[0]['id']
            return f'ip:{vrf}:{addr}'
        if hits:
            ao = hits[0].get('assigned_object') or {}
            par = (ao.get('virtual_machine') or ao.get('device') or {}).get('name')
            P.held.append(f'IP {addr} ({vmname} {nicname}): already on {par} {ao.get("name")} in NetBox')
            return None
        body = {'address': addr, 'status': 'active', 'tags': TAGS,
                'assigned_object_type': 'virtualization.vminterface', 'assigned_object_id': r(if_ref),
                'description': f'Azure {vmname} {nicname} ({kind})'[:200]}
        if vrf:
            body['vrf'] = r(f'vrf:{vrf}')
        P.add(chg('ipam.ipaddress', 'create', '/api/ipam/ip-addresses/', body,
                  f'IP {addr}{" vrf " + vrf if vrf else ""} -> {vmname} {nicname} ({kind})', ref=f'ip:{vrf}:{addr}'))
        return f'ip:{vrf}:{addr}'

    # VMs
    seen_vm = set()
    for vm in sorted(az['vms'], key=lambda v: (subs.get(v['subscriptionId'], ''), v['name'].lower())):
        sid, sname = vm['subscriptionId'], subs.get(vm['subscriptionId'], vm['subscriptionId'])
        status = 'active' if (vm.get('power') or '').endswith('running') else 'offline'
        site = f'AZURE-{(vm.get("location") or "").upper()}'
        found = vms_az.get(vm['name'].lower(), [])
        vmref = f'vm:{sid}/{vm["name"]}'
        if len(found) > 1:
            P.held.append(f'VM {vm["name"]}: {len(found)} NetBox VMs with this name in Azure clusters')
            continue
        nb_vm, new = (found[0] if found else None), not found
        cpu, mem = (az['sizes'].get((sid, (vm.get('location') or '').lower(), (vm.get('size') or '').lower())) or (None, None))
        plat = want_platform(os_name(vm))
        owned = False
        if new:
            if ctype is None or role is None:
                P.held.append(f'VM {vm["name"]}: {"role Virtual Machine" if role is None else "cluster type Azure"} missing in NetBox')
                continue
            P.add(chg('virtualization.virtualmachine', 'create', '/api/virtualization/virtual-machines/',
                      {'name': vm['name'], 'cluster': r(f'cluster:{sid}'), 'site': r(f'site:{site}'), 'status': status,
                       'role': role['id'], 'tags': TAGS,
                       **({'vcpus': cpu, 'memory': mem} if cpu else {}), **({'platform': r(plat)} if plat else {}),
                       'comments': f'Azure VM, size {vm.get("size")}, OS {vm.get("os")}, resource group '
                                   f'{vm.get("resourceGroup")}, subscription {sname}.'},
                      f'VM {vm["name"]} ({sname}, {site}, {status})', ref=vmref))
        else:
            seen_vm.add(nb_vm['id'])
            P.refs[vmref] = nb_vm['id']
            cl = (nb_vm.get('cluster') or {}).get('name')
            if cl and cl.lower() != sname.lower():
                P.report.append(f'VM {vm["name"]} is in NetBox cluster {cl}, Azure subscription {sname}')
            sets, before = {}, {}
            show = {}
            if (nb_vm.get('status') or {}).get('value') != status:
                sets['status'], before['status'] = status, (nb_vm.get('status') or {}).get('value')
            if cpu and (nb_vm.get('vcpus') is None or float(nb_vm['vcpus']) != float(cpu)):
                sets['vcpus'], before['vcpus'] = cpu, nb_vm.get('vcpus')
            if mem and nb_vm.get('memory') != mem:
                sets['memory'], before['memory'] = mem, nb_vm.get('memory')
            owned = any((t.get('slug') if isinstance(t, dict) else t) == TAG for t in nb_vm.get('tags') or [])
            cur_plat = (nb_vm.get('platform') or {}).get('name')
            if plat and (not cur_plat or (owned and cur_plat.lower() != plat.split(':', 1)[1])):
                sets['platform'], before['platform'] = r(plat), (nb_vm.get('platform') or {}).get('id')
                show['platform'] = os_name(vm)
            if not nb_vm.get('site'):
                sets['site'], before['site'] = r(f'site:{site}'), None
                show['site'] = site
            elif nb_vm['site']['name'].upper() != site:
                P.report.append(f'VM {vm["name"]}: NetBox site {nb_vm["site"]["name"]}, Azure region {site}')
            if sets:
                P.add(chg('virtualization.virtualmachine', 'update',
                          f'/api/virtualization/virtual-machines/{nb_vm["id"]}/', sets,
                          f'VM {vm["name"]}: ' + ', '.join(f'{k} {before[k] if k != "platform" else cur_plat} -> {show.get(k, v)}'
                                                           for k, v in sets.items()),
                          oid=nb_vm['id'], before=before))
        have = {} if new else {d['name'].lower(): d for d in vdisks.get(nb_vm['id'], [])}
        may_add = new or owned or not have
        for dname, size, desc in vm_disks(vm, disks):
            d = have.get(dname.lower())
            if d:
                if d.get('size') != size:
                    P.add(chg('virtualization.virtualdisk', 'update', f'/api/virtualization/virtual-disks/{d["id"]}/',
                              {'size': size}, f'disk {vm["name"]} {dname}: {d.get("size")} -> {size} MB',
                              oid=d['id'], before={'size': d.get('size')}))
            elif may_add:
                P.add(chg('virtualization.virtualdisk', 'create', '/api/virtualization/virtual-disks/',
                          {'virtual_machine': r(vmref), 'name': dname, 'size': size, 'description': desc, 'tags': TAGS},
                          f'disk {vm["name"]} {dname} {size // DISK_MB} GB'))
            else:
                P.report.append(f'VM {vm["name"]}: Azure {dname} ({size // DISK_MB} GB) not added, NetBox has other disks: '
                                + ', '.join(have))
        nb_ifs = [] if new else [i for i in ifaces.get(nb_vm['id'], []) if not SKIP_IF.match(i['name'])]
        primary_ip = None
        refs = sorted(vm.get('nics') or [], key=lambda x: not (x.get('properties') or {}).get('primary', False))
        for n_i, ref_ in enumerate(refs):
            nic = nics.get(lid(ref_.get('id')))
            if not nic:
                P.report.append(f'VM {vm["name"]}: NIC {(ref_.get("id") or "?").rsplit("/", 1)[-1]} not readable')
                continue
            mac = (nic.get('mac') or '').replace('-', ':').upper()
            want = []                                       # (addr, vrf, kind, mask known)
            for ic in nic.get('ipconf') or []:
                p = ic.get('properties') or {}
                sub = subnet_info.get(lid((p.get('subnet') or {}).get('id')))
                if p.get('privateIPAddress'):
                    plen = sub[0].prefixlen if sub else 32
                    want.append((f'{p["privateIPAddress"]}/{plen}', sub[1] if sub else None, 'private', bool(sub)))
                    if not sub:
                        P.report.append(f'VM {vm["name"]} {nic["name"]}: subnet of {p["privateIPAddress"]} not found, '
                                        'mask /32 used for a new address')
                pub = pips.get(lid((p.get('publicIPAddress') or {}).get('id')))
                if pub and pub.get('ip'):
                    want.append((f'{pub["ip"]}/32', None, 'public', True))
            # which NetBox interface is this NIC
            nbif = None
            for i in nb_ifs:
                if any((x.get('assigned_object') or {}).get('id') == i['id']
                       for a, v, _, _ in want for x in ip_lookup(a, v)):
                    nbif = i
                    break
            nbif = nbif or next((i for i in nb_ifs if i['name'].lower() == nic['name'].lower()), None)
            ifref = f'if:{vmref}/{nic["name"]}'
            if nbif:
                P.refs[ifref] = nbif['id']
                pm = nbif.get('primary_mac_address') or {}
                if mac and pm.get('mac_address', '').upper() != mac:
                    if pm.get('id'):
                        P.add(chg('dcim.macaddress', 'update', f'/api/dcim/mac-addresses/{pm["id"]}/',
                                  {'mac_address': mac}, f'MAC {vm["name"]} {nbif["name"]}: {pm.get("mac_address")} -> {mac}',
                                  oid=pm['id'], before={'mac_address': pm.get('mac_address')}))
                    else:
                        P.add(chg('dcim.macaddress', 'create', '/api/dcim/mac-addresses/',
                                  {'mac_address': mac, 'assigned_object_type': 'virtualization.vminterface',
                                   'assigned_object_id': nbif['id'], 'tags': TAGS},
                                  f'MAC {mac} -> {vm["name"]} {nbif["name"]}', ref=f'mac:{ifref}'))
                        P.add(chg('virtualization.vminterface', 'update', f'/api/virtualization/interfaces/{nbif["id"]}/',
                                  {'primary_mac_address': r(f'mac:{ifref}')},
                                  f'{vm["name"]} {nbif["name"]}: primary MAC {mac}', oid=nbif['id'],
                                  before={'primary_mac_address': None}))
                if_id, ifname = nbif['id'], nbif['name']
            else:
                ifname, if_id = nic['name'][:64], None
                P.add(chg('virtualization.vminterface', 'create', '/api/virtualization/interfaces/',
                          {'virtual_machine': r(vmref), 'name': ifname, 'enabled': True, 'tags': TAGS,
                           'description': f'Azure NIC {nic["name"]}'[:200]},
                          f'interface {vm["name"]} {ifname}', ref=ifref))
                if mac:
                    P.add(chg('dcim.macaddress', 'create', '/api/dcim/mac-addresses/',
                              {'mac_address': mac, 'assigned_object_type': 'virtualization.vminterface',
                               'assigned_object_id': r(ifref), 'tags': TAGS},
                              f'MAC {mac} -> {vm["name"]} {ifname}', ref=f'mac:{ifref}'))
                    P.add(chg('virtualization.vminterface', 'update', f'/api/virtualization/interfaces/{r(ifref)}/',
                              {'primary_mac_address': r(f'mac:{ifref}')},
                              f'{vm["name"]} {ifname}: primary MAC {mac}', before={'primary_mac_address': None}))
            for addr, vrf, kind, mk in want:
                got = want_ip(addr, vrf, ifref, vm['name'], ifname, kind, if_id, mk)
                if got and kind == 'private' and primary_ip is None:
                    primary_ip = got
        if new and primary_ip:
            P.add(chg('virtualization.virtualmachine', 'update', f'/api/virtualization/virtual-machines/{r(vmref)}/',
                      {'primary_ip4': r(primary_ip)}, f'VM {vm["name"]}: primary IPv4 {primary_ip.rsplit(":", 1)[-1]}',
                      before={'primary_ip4': None}))

    # NetBox-only VMs
    for vs in vms_az.values():
        for v in vs:
            if v['id'] not in seen_vm:
                P.report.append(f'VM {v["name"]} ({(v.get("cluster") or {}).get("name")}) is in NetBox but not in Azure')

    # public IPs not on a NIC
    for p in sorted(az['pips'], key=lambda x: (subs.get(x['subscriptionId'], ''), x['name'].lower())):
        att = lid(p.get('attached'))
        if '/networkinterfaces/' in att:
            continue
        sname = subs.get(p['subscriptionId'], p['subscriptionId'])
        if p.get('natgw'):
            kind, res = 'natgateways', lid(p['natgw']).rsplit('/', 1)[-1]
        elif att and '/providers/' in att:
            parts = att.split('/providers/')[-1].split('/')
            kind, res = (parts[1] if len(parts) > 1 else '?'), (parts[2] if len(parts) > 2 else '?')
        else:
            P.report.append(f'public IP {p.get("ip") or "(none)"} {p["name"]} ({sname}) is attached to nothing')
            continue
        if not p.get('ip'):
            continue
        addr = f'{p["ip"]}/32'
        if ip_lookup(addr, None):
            continue
        desc = f'{KIND.get(kind, "Azure " + kind)} {res} ({p["name"]}, {sname})'
        P.add(chg('ipam.ipaddress', 'create', '/api/ipam/ip-addresses/',
                  {'address': addr, 'status': 'active', 'description': desc[:200], 'tags': TAGS},
                  f'IP {addr}  {desc}', ref=f'ip:None:{addr}'))
    plan_vpn(P, az, nb, subs)
    return P


# ---------------------------------------------------------------- VPNs
def plan_vpn(P, az, nb, subs):
    """Azure VPN gateways -> devices; connections -> NetBox tunnels (see the module doc)."""
    if not az.get('gws'):
        return
    pips = {lid(p['id']): p for p in az['pips']}
    lgw = {lid(x['id']): x for x in az['lgws']}
    gws = {lid(g['id']): g for g in az['gws']}
    ips = defaultdict(list)
    for ip in nb['ips']:
        ips[host(ip['address'])].append(ip)

    def ip_obj(addr):                                   # global-table address: (ref, existing object or None)
        hits = [x for x in ips.get(addr, []) if not x.get('vrf')]
        if hits:
            P.refs[f'ip:None:{addr}/32'] = hits[0]['id']
            return f'ip:None:{addr}/32', hits[0]
        if any(c.get('ref') == f'ip:None:{addr}/32' for c in P.ch):
            return f'ip:None:{addr}/32', None
        return None, None

    # catalogue objects
    def ensure(kind, path, key, name, body, text):
        found = next((x for x in nb[kind] if x[key].lower() == name.lower()), None)
        ref = f'{kind}:{name.lower()}'
        if found:
            P.refs[ref] = found['id']
        else:
            P.add(chg(path[0], 'create', path[1], dict(body, tags=TAGS), text, ref=ref))
        return ref
    mfr = ensure('manufacturers', ('dcim.manufacturer', '/api/dcim/manufacturers/'), 'name', 'Microsoft',
                 {'name': 'Microsoft', 'slug': 'microsoft'}, 'manufacturer Microsoft')
    dtype = ensure('device_types', ('dcim.devicetype', '/api/dcim/device-types/'), 'model', 'Azure VPN Gateway',
                   {'manufacturer': r(mfr), 'model': 'Azure VPN Gateway', 'slug': 'azure-vpn-gateway', 'u_height': 0},
                   'device type Azure VPN Gateway')
    drole = ensure('roles', ('dcim.devicerole', '/api/dcim/device-roles/'), 'name', 'VPN Gateway',
                   {'name': 'VPN Gateway', 'slug': 'vpn-gateway', 'color': '0078d4', 'vm_role': False},
                   'device role VPN Gateway')
    prof = {}
    for ver, label, mode in ((2, 'Azure default IKEv2', None), (1, 'Azure default IKEv1 policy-based', 'main')):
        ike = ensure('ike_policies', ('vpn.ikepolicy', '/api/vpn/ike-policies/'), 'name', label,
                     dict({'name': label, 'version': ver,
                           'description': 'Azure VPN gateway default IKE parameters (no custom policy)'},
                          **({'mode': mode} if mode else {})), f'IKE policy {label}')
        ips_ = ensure('ipsec_policies', ('vpn.ipsecpolicy', '/api/vpn/ipsec-policies/'), 'name', label,
                      {'name': label, 'description': 'Azure VPN gateway default IPsec parameters (no custom policy)'},
                      f'IPsec policy {label}')
        prof[ver] = ensure('ipsec_profiles', ('vpn.ipsecprofile', '/api/vpn/ipsec-profiles/'), 'name', label,
                           {'name': label, 'mode': 'esp', 'ike_policy': r(ike), 'ipsec_policy': r(ips_)},
                           f'IPsec profile {label}')

    # gateways -> devices + interfaces + public IPs
    devs = {d['name'].lower(): d for d in nb['devices']}
    difs = defaultdict(dict)
    for i in nb['dcim_ifaces']:
        difs[(i.get('device') or {}).get('id')][i['name'].lower()] = i
    gw_if = {}                                          # gw id -> [(ifref, public ip)]
    gw_dev = {}                                         # gw id -> (device ref, existing device id)
    ip_gw = {}                                          # public ip -> (gw id, ifref, ip ref)
    for gid, g in sorted(gws.items(), key=lambda x: x[1]['name'].lower()):
        sname = subs.get(g['subscriptionId'], g['subscriptionId'])
        site = f'AZURE-{(g.get("location") or "").upper()}'
        if f'site:{site}' not in P.refs and not any(c.get('ref') == f'site:{site}' for c in P.ch):
            ns = next((x for x in nb['sites'] if x['name'].upper() == site), None)
            if ns:
                P.refs[f'site:{site}'] = ns['id']
            else:
                P.add(chg('dcim.site', 'create', '/api/dcim/sites/',
                          {'name': site, 'slug': site.lower(), 'status': 'active', 'tags': TAGS,
                           'description': f'Azure region {site[6:].lower()}'}, f'site {site}', ref=f'site:{site}'))
        dref = f'gw:{gid}'
        d = devs.get(g['name'].lower())
        vnet = ((((g.get('ipconf') or [{}])[0].get('properties') or {}).get('subnet') or {}).get('id') or '')
        vnet = vnet.rsplit('/subnets/', 1)[0].rsplit('/', 1)[-1]
        if d and not any((t.get('slug') if isinstance(t, dict) else t) == TAG for t in d.get('tags') or []):
            P.held.append(f'VPN gateway {g["name"]}: a NetBox device with this name exists and was not created by the sync')
            continue
        if d:
            P.refs[dref] = d['id']
        else:
            P.add(chg('dcim.device', 'create', '/api/dcim/devices/',
                      {'name': g['name'], 'device_type': r(dtype), 'role': r(drole), 'site': r(f'site:{site}'),
                       'status': 'active', 'tags': TAGS,
                       'comments': f'Azure {g.get("gwtype")} gateway, {g.get("vpntype")}, SKU {g.get("sku")} '
                                   f'{g.get("gen") or ""}{", active-active" if g.get("aa") else ""}'
                                   f'{", BGP ASN " + str(g.get("asn")) if g.get("bgp") else ""}, VNet {vnet}, '
                                   f'subscription {sname}.'},
                      f'VPN gateway device {g["name"]} ({site})', ref=dref))
        have = difs.get(d['id'], {}) if d else {}
        gw_if[gid] = []
        gw_dev[gid] = (dref, d['id'] if d else None)
        for ic in g.get('ipconf') or []:
            iname = (ic.get('name') or 'default')[:64]
            ifref = f'gwif:{gid}/{iname}'
            if iname.lower() in have:
                P.refs[ifref] = have[iname.lower()]['id']
                if_id = have[iname.lower()]['id']
            else:
                if_id = None
                P.add(chg('dcim.interface', 'create', '/api/dcim/interfaces/',
                          {'device': r(dref), 'name': iname, 'type': 'virtual', 'tags': TAGS,
                           'description': 'Azure VPN gateway IP configuration'},
                          f'interface {g["name"]} {iname}', ref=ifref))
            pub = (pips.get(lid(((ic.get('properties') or {}).get('publicIPAddress') or {}).get('id'))) or {}).get('ip')
            if not pub:
                continue
            ipref, ipo = ip_obj(pub)
            if ipref is None:
                P.report.append(f'VPN gateway {g["name"]}: public IP {pub} not in NetBox')
                continue
            if not (ipo and (ipo.get('assigned_object') or {}).get('id') == if_id and if_id):
                if ipo and ipo.get('assigned_object'):
                    P.held.append(f'IP {pub} ({g["name"]} {iname}): already assigned to another object')
                else:
                    P.add(chg('ipam.ipaddress', 'update', f'/api/ipam/ip-addresses/{r(ipref)}/',
                              {'assigned_object_type': 'dcim.interface', 'assigned_object_id': r(ifref)},
                              f'IP {pub}/32 -> {g["name"]} {iname}',
                              before={'assigned_object_type': None, 'assigned_object_id': None}))
            gw_if[gid].append((ifref, pub, ipref))
            ip_gw[pub] = (gid, ifref, ipref)

    # existing tunnels
    tun_by_name = {t['name'].lower(): t for t in nb['tunnels']}
    terms = defaultdict(list)
    for t in nb['terms']:
        terms[(t.get('tunnel') or {}).get('id')].append(t)

    def has_term(tid, if_id):
        return any(x.get('termination_type') == 'dcim.interface' and x.get('termination_id') == if_id for x in terms.get(tid, []))

    def tun_if(ifref, cname):
        """One virtual interface per tunnel end (NetBox: an interface terminates one tunnel only),
        named like the Azure connection, child of the gateway IP-configuration interface."""
        gid = ifref[len('gwif:'):].rsplit('/', 1)[0]
        dref, did = gw_dev[gid]
        name = cname[:64]
        tref = f'tif:{gid}/{name.lower()}'
        if tref in P.refs or any(x.get('ref') == tref for x in P.ch):
            return tref
        ex = difs.get(did, {}).get(name.lower()) if did else None
        if ex:
            P.refs[tref] = ex['id']
            return tref
        P.add(chg('dcim.interface', 'create', '/api/dcim/interfaces/',
                  {'device': r(dref), 'name': name, 'type': 'virtual', 'parent': r(ifref), 'tags': TAGS,
                   'description': 'Azure S2S connection'},
                  f'interface {gws[gid]["name"]} {name}', ref=tref))
        return tref

    def add_term(tref, ifref, ipref, role, text, tid=None, cname=None):
        ifref = tun_if(ifref, cname)
        if tid and P.refs.get(ifref) and has_term(tid, P.refs[ifref]):
            return
        P.add(chg('vpn.tunneltermination', 'create', '/api/vpn/tunnel-terminations/',
                  dict({'tunnel': r(tref), 'role': role, 'termination_type': 'dcim.interface',
                        'termination_id': r(ifref), 'tags': TAGS}, **({'outside_ip': r(ipref)} if ipref else {})),
                  text))

    def want_tunnel(name, status, ver, desc, comments, text):
        tref = f'tun:{name.lower()}'
        t = tun_by_name.get(name.lower())
        if t:
            P.refs[tref] = t['id']
            owned = any((x.get('slug') if isinstance(x, dict) else x) == TAG for x in t.get('tags') or [])
            sets, before = {}, {}
            if owned and (t.get('status') or {}).get('value') != status:
                sets['status'], before['status'] = status, (t.get('status') or {}).get('value')
            if owned and (t.get('description') or '') != desc:
                sets['description'], before['description'] = desc, t.get('description')
            if sets:
                P.add(chg('vpn.tunnel', 'update', f'/api/vpn/tunnels/{t["id"]}/', sets,
                          f'tunnel {name}: ' + ', '.join(sets), oid=t['id'], before=before))
            return tref, t['id']
        P.add(chg('vpn.tunnel', 'create', '/api/vpn/tunnels/',
                  {'name': name, 'status': status, 'encapsulation': 'ipsec-tunnel', 'ipsec_profile': r(prof[ver]),
                   'description': desc, 'comments': comments, 'tags': TAGS}, text, ref=tref))
        return tref, None

    nconn = Counter(lid(c.get('gw1')) for c in az['conns'])
    done_pairs = set()
    for c in sorted(az['conns'], key=lambda x: x['name'].lower()):
        g = gws.get(lid(c.get('gw1')))
        if not g or g.get('_skip') or lid(c.get('gw1')) not in gw_if or not gw_if[lid(c['gw1'])]:
            continue
        gid = lid(g['id'])
        status = 'active' if (c.get('status') or '').lower() == 'connected' else 'disabled'
        ver = 1 if (c.get('proto') or '').upper() == 'IKEV1' or g.get('vpntype') == 'PolicyBased' else 2
        lg = lgw.get(lid(c.get('lgw')))
        peer = (lg or {}).get('ip') or (lg or {}).get('fqdn') or ''
        nets = ', '.join((lg or {}).get('spaces') or [])
        flags = ''.join([', BGP' if c.get('bgp') else '', ', policy-based selectors' if c.get('pbts') else '',
                         ', custom IPsec policy' if c.get('ipsec') else ''])
        local = gw_if[gid][0]
        if peer in ip_gw:                                # Azure <-> Azure
            rgid, rifref, ripref = ip_gw[peer]
            back = [x for x in az['conns'] if lid(x.get('gw1')) == rgid and
                    (lgw.get(lid(x.get('lgw'))) or {}).get('ip') in {p for _, p, _ in gw_if[gid]}]
            mine = [x for x in az['conns'] if lid(x.get('gw1')) == gid and
                    (lgw.get(lid(x.get('lgw'))) or {}).get('ip') in {p for _, p, _ in gw_if.get(rgid, [])}]
            # the side with more connections to the other owns the tunnels; ties -> the busier gateway
            if (len(back), nconn[rgid]) > (len(mine), nconn[gid]):
                continue
            key = (gid, peer)
            if key in done_pairs:
                continue
            done_pairs.add(key)
            other = gws[rgid]['name']
            desc = (f'Azure S2S {g["name"]} <-> {other} ({peer}){flags}; '
                    f'reverse: {", ".join(x["name"] for x in back) or "none"}')[:200]
            tref, tid = want_tunnel(c['name'], status, ver, desc, f'Remote nets ({g["name"]} side): {nets}',
                                    f'tunnel {c["name"]} ({g["name"]} <-> {other}, {status})')
            add_term(tref, local[0], local[2], 'hub', f'  end {c["name"]}: {g["name"]} (hub)', tid, c['name'])
            add_term(tref, rifref, ripref, 'spoke', f'  end {c["name"]}: {other} (spoke)', tid, c['name'])
            continue
        # one of our Fireboxes: the BOVPN tunnel is already in NetBox (Firebox import)
        # match: description names the Azure gateway IP, and a Firebox end either has the peer as outside IP
        # or sits on the device / VM that holds the peer IP (NATed FireboxV: outside IP is its private WAN)
        holders = {par(x.get('assigned_object')) for x in nb['ips'] if host(x['address']) == peer and x.get('assigned_object')}
        holders.discard(None)

        def fb_end(x):
            return (host(((x.get('outside_ip') or {}).get('address') or '')) == peer
                    or par(x.get('termination')) in holders)
        fb = [t for t in nb['tunnels'] if any(f'peer {p}' in (t.get('description') or '') for _, p, _ in gw_if[gid])
              and any(fb_end(x) for x in terms.get(t['id'], []))]
        if fb:
            t = fb[0]
            P.refs[f'tun:{t["name"].lower()}'] = t['id']
            add_term(f'tun:{t["name"].lower()}', local[0], local[2], 'spoke',
                     f'tunnel {t["name"]} (Firebox): add Azure end {g["name"]} ({c["name"]})', t['id'], c['name'])
            continue
        if any(host(x['address']) == peer and x.get('assigned_object') for x in nb['ips']):
            cand = [t for t in nb['tunnels'] if f'peer {local[1]}' in (t.get('description') or '')]
            seen = '; '.join(f'{t["name"]} ends: ' + ', '.join(
                f'{((x.get("termination") or {}).get("device") or (x.get("termination") or {}).get("virtual_machine") or {}).get("name")}'
                f' outside {host((x.get("outside_ip") or {}).get("address")) or "-"}' for x in terms.get(t['id'], []))
                for t in cand) or 'none'
            P.report.append(f'connection {c["name"]}: peer {peer} is in NetBox but no tunnel with "peer '
                            f'{local[1]}" was found on it; created one-ended (tunnels naming that IP: {seen})')
        desc = f'peer {peer} ({(lg or {}).get("name")}); Azure {c.get("ctype")} {c.get("proto") or ""}{flags}'
        if nets:
            desc += f'; remote nets: {nets}'
        tref, tid = want_tunnel(c['name'], status, ver, desc[:200], f'Remote nets: {nets}' if nets else '',
                                f'tunnel {c["name"]} ({g["name"]} -> {peer}, {status})')
        add_term(tref, local[0], local[2], 'peer', f'  end {c["name"]}: {g["name"]} (peer)', tid, c['name'])

    for x in az['lgws']:
        if not any(lid(c.get('lgw')) == lid(x['id']) for c in az['conns']):
            P.report.append(f'local network gateway {x["name"]} ({x.get("ip") or x.get("fqdn")}) has no connection')


# ---------------------------------------------------------------- writing
def resolve(v, ids):
    """'@{ref}' -> id (whole value) or substituted (inside a path). KeyError if the ref is unknown."""
    if isinstance(v, str):
        m = REF.fullmatch(v)
        if m:
            return ids[m.group(1)]
        return REF.sub(lambda mm: str(ids[mm.group(1)]), v)
    if isinstance(v, dict):
        return {k: resolve(x, ids) for k, x in v.items()}
    if isinstance(v, list):
        return [resolve(x, ids) for x in v]
    return v


def apply_plan(nbw, P):
    ids, journal, failed, held = dict(P.refs), [], [], []
    for c in P.ch:
        try:
            w = dict(c, set=resolve(c['set'], ids), path=resolve(c['path'], ids))
        except KeyError as e:
            held.append(f'{c["text"]}  (held: {e.args[0]} was not written)')
            continue
        if w['op'] == 'update' and w.get('id') is None:
            w['id'] = int(w['path'].rstrip('/').rsplit('/', 1)[-1])
        e = W.apply(nbw, [w])[0]
        journal.append(e)
        if not e['ok']:
            failed.append(f'{w["text"]}  -> HTTP {e["status"]} {e.get("error", "")[:160]}')
        elif w['op'] == 'create' and c.get('ref'):
            ids[c['ref']] = e['id']
    return journal, failed, held


def write_client():
    try:
        env = A.read_env(WRITE_ENV)
        nbenv = A.read_env('/etc/netbox-sync/token.env')
        return W.NetBoxWriter(env.get('NETBOX_URL') or nbenv.get('NETBOX_URL', A.DEFAULT_URL),
                              env['NETBOX_TOKEN'])
    except (OSError, KeyError):
        print(f'{WRITE_ENV} missing or has no NETBOX_TOKEN: nothing will be written', file=sys.stderr)
        return None


# ---------------------------------------------------------------- reading
def collect():
    azc = AP.Azure(A.read_env(AP.AZ_ENV))
    subs = [s for s in azc.subscriptions() if s.get('state') == 'Enabled']
    sids = [s['subscriptionId'] for s in subs]
    az = {'subs': subs, 'vnets': azc.graph(AP.Q_VNET, sids), 'vms': azc.graph(Q_VM, sids),
          'nics': azc.graph(AP.Q_NIC, sids), 'pips': azc.graph(Q_PIP, sids), 'disks': azc.graph(Q_DISK, sids),
          'sizes': {},
          'gws': azc.graph(VP.Q_GW, sids), 'lgws': azc.graph(VP.Q_LGW, sids), 'conns': azc.graph(VP.Q_CONN, sids)}
    for sid, loc in sorted({(v['subscriptionId'], (v.get('location') or '').lower()) for v in az['vms']}):
        try:
            d = azc.call('GET', f'/subscriptions/{sid}/providers/Microsoft.Compute/locations/{loc}/vmSizes'
                                '?api-version=2023-03-01')
        except Exception as e:                       # size table missing only means no CPU / memory update
            print(f'vmSizes {loc} ({sid}): {e}', file=sys.stderr)
            continue
        for x in d.get('value', []):
            az['sizes'][(sid, loc, x['name'].lower())] = (x.get('numberOfCores'), x.get('memoryInMB'))
    env = A.read_env(AP.NB_ENV)
    nb = A.NB(env.get('NETBOX_URL', A.DEFAULT_URL), env['NETBOX_TOKEN'])
    nbd = {'sites': nb.all('/api/dcim/sites/'), 'clusters': nb.all('/api/virtualization/clusters/'),
           'cluster_types': nb.all('/api/virtualization/cluster-types/'), 'roles': nb.all('/api/dcim/device-roles/'),
           'tags': nb.all('/api/extras/tags/'), 'vrfs': nb.all('/api/ipam/vrfs/'),
           'platforms': nb.all('/api/dcim/platforms/'), 'vdisks': nb.all('/api/virtualization/virtual-disks/'),
           'manufacturers': nb.all('/api/dcim/manufacturers/'), 'device_types': nb.all('/api/dcim/device-types/'),
           'devices': nb.all('/api/dcim/devices/'), 'dcim_ifaces': nb.all(f'/api/dcim/interfaces/?tag={TAG}'),
           'tunnels': nb.all('/api/vpn/tunnels/'), 'terms': nb.all('/api/vpn/tunnel-terminations/'),
           'ike_policies': nb.all('/api/vpn/ike-policies/'), 'ipsec_policies': nb.all('/api/vpn/ipsec-policies/'),
           'ipsec_profiles': nb.all('/api/vpn/ipsec-profiles/'),
           'vms': nb.all('/api/virtualization/virtual-machines/'), 'ifaces': nb.all('/api/virtualization/interfaces/'),
           'ips': nb.all('/api/ipam/ip-addresses/'), 'prefixes': nb.all('/api/ipam/prefixes/')}
    return az, nbd


# ---------------------------------------------------------------- output
LABEL = {('extras.tag', 'create'): 'tag created', ('dcim.site', 'create'): 'sites created',
         ('virtualization.cluster', 'create'): 'clusters created', ('ipam.vrf', 'create'): 'VRFs created',
         ('ipam.prefix', 'create'): 'prefixes created',
         ('virtualization.virtualmachine', 'create'): 'VMs created',
         ('virtualization.virtualmachine', 'update'): 'VMs updated',
         ('virtualization.vminterface', 'create'): 'interfaces created',
         ('virtualization.vminterface', 'update'): 'interfaces updated',
         ('dcim.platform', 'create'): 'platforms created',
         ('dcim.manufacturer', 'create'): 'manufacturers created', ('dcim.devicetype', 'create'): 'device types created',
         ('dcim.devicerole', 'create'): 'device roles created', ('dcim.device', 'create'): 'VPN gateways created',
         ('dcim.interface', 'create'): 'gateway interfaces created',
         ('vpn.ikepolicy', 'create'): 'IKE policies created', ('vpn.ipsecpolicy', 'create'): 'IPsec policies created',
         ('vpn.ipsecprofile', 'create'): 'IPsec profiles created', ('vpn.tunnel', 'create'): 'tunnels created',
         ('vpn.tunnel', 'update'): 'tunnels updated', ('vpn.tunneltermination', 'create'): 'tunnel ends created',
         ('virtualization.virtualdisk', 'create'): 'disks created',
         ('virtualization.virtualdisk', 'update'): 'disks resized',
         ('dcim.macaddress', 'create'): 'MACs created', ('dcim.macaddress', 'update'): 'MACs corrected',
         ('ipam.ipaddress', 'create'): 'IPs created', ('ipam.ipaddress', 'update'): 'IPs assigned'}


def label(c):
    return LABEL.get((c['obj'], c['op']), f'{c["obj"]} {c["op"]}')


def print_plan(P, az, quiet):
    cnt = Counter(label(c) for c in P.ch)
    print(f'Azure: {len(az["subs"])} subscriptions, {len(az["vnets"])} VNets, {len(az["vms"])} VMs, '
          f'{len(az["nics"])} NICs, {len(az["pips"])} public IPs\n')
    print('PLANNED: ' + (', '.join(f'{n} {k}' for k, n in cnt.most_common()) or 'no changes')
          + f'  ({len(P.ch)} changes)')
    if not quiet:
        for k in dict.fromkeys(label(c) for c in P.ch):
            rows = [c for c in P.ch if label(c) == k]
            print(f'\n-- {k} ({len(rows)})')
            for c in rows:
                print(f'   {c["text"]}')
    for title, rows in (('HELD (not written)', P.held), ('REPORT ONLY', P.report)):
        if rows:
            print(f'\n-- {title} ({len(rows)})')
            for x in rows:
                print(f'   {x}')


def summary(P, journal, failed, held, run_held, plan_only, secs, path, hostname, limit, az):
    ok = [e for e in journal if e['ok']]
    by_type = Counter(label(e) for e in ok)
    planned = [c['text'] for c in P.ch] if (plan_only or run_held) else []
    allheld = P.held + held
    if plan_only:
        word, rest = 'PLAN', f'{len(planned)} planned, nothing written' + (' (the guard would hold this run)' if run_held else '')
    elif failed:
        word, rest = 'FAILED', f'{len(failed)} write{"s" if len(failed) != 1 else ""} rejected by NetBox'
    elif run_held:
        word, rest = 'HELD', run_held
    else:
        bits = [f'{n} {k}' for k, n in by_type.most_common()]
        if allheld:
            bits.append(f'{len(allheld)} held')
        word, rest = 'OK', ', '.join(bits[:4]) if bits else 'no changes'
    dur = f'{secs // 60}m{secs % 60:02d}s'
    facts = [('Host', hostname), ('Duration', dur),
             ('Azure', f'{len(az["subs"])} subscriptions, {len(az["vms"])} VMs, {len(az["vnets"])} VNets, '
                       f'{len(az["pips"])} public IPs'),
             ('Guard', run_held or ('plan only, nothing written' if plan_only else f'under the limit ({len(journal)} of {limit})')),
             ('Written as', '-' if plan_only or run_held else 'svc-azure-sync')]
    return {'word': word, 'subj': f'[Azure sync] {word} - {rest} in {dur}', 'facts': facts, 'by_type': by_type,
            'written': [e['text'] for e in ok], 'failed': failed, 'held': allheld, 'planned': planned,
            'report': P.report, 'path': path, 'host': hostname}


def mail_text(m):
    out = [f'{k.lower():<16}{v}' for k, v in m['facts']] + ['']
    for key, title in (('failed', 'Write failures'), ('written', 'Written to NetBox'), ('planned', 'Planned (not written)'),
                       ('held', 'Not written (held)'), ('report', 'Report only (not changed by the sync)')):
        if m[key]:
            out.append(f'{title} ({len(m[key])})')
            out += [f'  {x}' for x in m[key][:MAX_LINES]]
            if len(m[key]) > MAX_LINES:
                out.append(f'  ... {len(m[key]) - MAX_LINES} more in the attached log')
            out.append('')
    if not m['written'] and not m['failed']:
        out += ['Nothing written.', '']
    out += ['Full detail', f'  {m["path"]}'] + ([f'  undo: azure_sync.py undo {m["path"]} [--apply]'] if m['written'] else [])
    return '\n'.join(out) + '\n'


def mail_html(rp, m):
    fg, bg, _ = rp.TONES['ok' if m['word'] in ('OK', 'PLAN') else 'bad']
    rest = m['subj'].split(' - ', 1)[-1]
    out = [rp._row(
        f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>'
        f'<td style="background:{bg};border-left:3px solid {fg};padding:11px 14px;font-family:{rp.SANS}">'
        f'<span style="font-size:15px;font-weight:700;color:{fg};letter-spacing:.02em">{rp._esc(m["word"])}</span>'
        f'<span style="font-size:14px;color:{rp.INK}">&nbsp; &nbsp;{rp._esc(rest)}</span></td></tr></table>')]
    rows = ''.join(
        f'<tr><td width="120" style="{"" if i == 0 else f"border-top:1px solid {rp.RULE};"}'
        f'padding:6px 14px 6px 0;font-family:{rp.SANS};font-size:13px;color:{rp.MUTE};line-height:18px;'
        f'vertical-align:top">{rp._esc(k)}</td><td style="{"" if i == 0 else f"border-top:1px solid {rp.RULE};"}'
        f'padding:6px 0;font-family:{rp.MONO};font-size:12px;color:{rp.INK};line-height:18px">{rp._esc(v)}</td></tr>'
        for i, (k, v) in enumerate(m['facts']))
    out.append(rp._row(f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" '
                       f'style="margin-top:16px">{rows}</table>'))

    def block(key, title, tone, note=None):
        if not m[key]:
            return
        lines = m[key][:MAX_LINES] + ([f'... {len(m[key]) - MAX_LINES} more in the attached log']
                                      if len(m[key]) > MAX_LINES else [])
        out.append(rp._section(f'{title} ({len(m[key])})'))
        out.append(rp._row(rp._block(lines, tone)))
        if note:
            out.append(rp._row(rp._note(note)))
    block('failed', 'Rejected by NetBox', 'bad', 'HTTP 403 means svc-azure-sync is missing a permission.')
    out.append(rp._section('Written to NetBox'))
    if m['by_type']:
        out.append(rp._row(rp._counts(m['by_type'], sum(m['by_type'].values()), 'changes')))
        lines = m['written'][:MAX_LINES] + ([f'... {len(m["written"]) - MAX_LINES} more in the attached log']
                                            if len(m['written']) > MAX_LINES else [])
        out.append(rp._row('<div style="height:8px"></div>' + rp._block(lines, 'code')))
    else:
        out.append(rp._row(rp._note('Nothing written.', size=13)))
    block('planned', 'Planned (not written)', 'code')
    block('held', 'Not written (held)', 'warn', 'Held: the address is on another object in NetBox, a parent '
                                                'object was not written, or a NetBox prerequisite is missing.')
    block('report', 'Report only', 'warn', 'Never changed by the sync: VMs gone from Azure, public IPs attached '
                                           'to nothing, mask or site differences.')
    out.append(rp._section('Full detail'))
    out.append(rp._row(rp._block([m['path'], 'journalctl -u azure-sync.service --no-pager']
                                 + ([f'azure_sync.py undo {m["path"]} [--apply]'] if m['written'] else []))))
    out.append(rp._row(f'<div style="font-family:{rp.SANS};font-size:11px;color:{rp.FAINT};line-height:16px;'
                       f'padding-top:18px">azure_sync.py on {rp._esc(m["host"])} &middot; source: Azure Resource '
                       f'Graph (svc-netbox-azure-ro)</div>'))
    return (f'<!doctype html><html><head><meta charset="utf-8">{rp.RESET}</head><body style="background:{rp.CANVAS}">'
            f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:'
            f'{rp.CANVAS}"><tr><td align="center" style="padding:20px 10px"><table role="presentation" class="wrap" '
            f'cellpadding="0" cellspacing="0" border="0" width="{rp.WIDTH}" style="width:{rp.WIDTH}px;background:'
            f'{rp.CARD};border:1px solid {rp.RULE}"><tr><td style="padding:18px 20px 22px"><table role="presentation" '
            f'cellpadding="0" cellspacing="0" border="0" width="100%">{"".join(out)}</table></td></tr></table>'
            f'</td></tr></table></body></html>')


def log_text(m, journal):
    out = [m['subj'], '=' * len(m['subj']), ''] + [f'{k.lower():<16}{v}' for k, v in m['facts']] + ['']
    if journal:
        out.append(f'CHANGES WRITTEN ({sum(1 for e in journal if e["ok"])} ok, {sum(1 for e in journal if not e["ok"])} failed)')
        for e in journal:
            out.append(f'  [{"ok" if e["ok"] else "FAIL " + str(e["status"])}] {e["text"]}')
            if e.get('error'):
                out.append(f'        error: {e["error"]}')
        out.append('')
    for key, title in (('failed', 'FAILED'), ('planned', 'PLANNED'), ('held', 'HELD'), ('report', 'REPORT ONLY')):
        if m[key]:
            out += [f'{title} ({len(m[key])})'] + [f'  {x}' for x in m[key]] + ['']
    if m['written']:
        out += ['Revert this run:', f'  azure_sync.py undo {m["path"]} --apply', '']
    return '\n'.join(out) + '\n'


def send_mail(m, journal, stamp, dry):
    import netbox_sync_report as rp
    buf = BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr(f'azure-sync-{stamp}.txt', log_text(m, journal))
    cfg = rp.read_env()
    cfg.setdefault('MAIL_TO', 'netops@example.com')
    cfg.setdefault('MAIL_FROM', 'netbox-sync@example.com')
    text = mail_text(m)
    if dry or not cfg.get('SMTP_URL'):
        print(text)
        return
    msg = rp.compose(cfg, m['subj'], text, mail_html(rp, m), (f'azure-sync-{stamp}.zip', buf.getvalue()))
    for attempt in range(3):                     # the relay / M365 can be briefly unavailable
        st, out = rp.send(cfg, msg)
        if not st:
            print('report sent', file=sys.stderr)
            return
        print(f'report NOT sent (curl {st}): {out}' + (', retrying in 2 min' if attempt < 2 else ''), file=sys.stderr)
        if attempt < 2:
            time.sleep(120)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('mode', choices=['shadow', 'sync', 'undo'])
    ap.add_argument('journal', nargs='?')
    ap.add_argument('--json')
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--plan-only', action='store_true')
    ap.add_argument('--max-changes', type=int, default=MAX_CHANGES)
    ap.add_argument('--no-mail', action='store_true')
    ap.add_argument('--apply', action='store_true')
    a = ap.parse_args()

    if a.mode == 'undo':
        if not a.journal:
            ap.error('undo needs the journal file')
        nbw = write_client()
        if not nbw:
            return 4
        for x in W.undo(nbw, json.load(open(a.journal)).get('journal') or [], a.apply):
            print(x)
        if not a.apply:
            print('\ndry run: add --apply to revert')
        return 0

    t0 = time.time()
    az, nbd = collect()
    P = plan(az, nbd)
    if a.mode == 'shadow':
        print(f'Azure sync v{VERSION} - SHADOW (nothing written)  {time.strftime("%Y-%m-%d %H:%M")}')
        print_plan(P, az, a.quiet)
        print(f'\nRun time {time.time() - t0:.0f}s')
        if a.json:
            with open(a.json, 'w') as fh:
                json.dump({'changes': P.ch, 'held': P.held, 'report': P.report}, fh, indent=1, default=str)
            print(f'Plan: {a.json}')
        return 0

    stamp = time.strftime('%Y%m%d-%H%M%S')
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, f'sync-{stamp}.json')
    nbw = None if a.plan_only else write_client()
    plan_only = a.plan_only or nbw is None
    run_held = (f'{len(P.ch)} changes is above the limit of {a.max_changes}; nothing was written'
                if len(P.ch) > a.max_changes else None)
    journal, failed, held = [], [], []
    if not plan_only and not run_held:
        journal, failed, held = apply_plan(nbw, P)
    m = summary(P, journal, failed, held, run_held, plan_only, int(time.time() - t0), path, socket.gethostname(),
                a.max_changes, az)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump({'generated': stamp, 'subject': m['subj'], 'journal': journal, 'changes': P.ch,
                   'held': m['held'], 'report': P.report, 'failed': failed}, fh, indent=1, default=str)
    print(f'{m["subj"]}\nfull detail: {path}', file=sys.stderr)
    send_mail(m, journal, stamp, a.no_mail)
    return 4 if failed else 5 if run_held and not plan_only else 0


def crash_report(tb):
    try:
        import netbox_sync_report as rp
        last = (tb.strip().splitlines() or ['?'])[-1][:120]
        secrets = set()
        for envf in (WRITE_ENV, '/etc/netbox-sync/token.env', AP.AZ_ENV):
            try:
                secrets |= {v for k, v in A.read_env(envf).items() if re.search('PASS|TOKEN|SECRET', k)}
            except OSError:
                pass
        tb = rp.redact(tb, {x for x in secrets if x and len(x) >= 6})
        cfg = rp.read_env()
        cfg.setdefault('MAIL_TO', 'netops@example.com')
        cfg.setdefault('MAIL_FROM', 'netbox-sync@example.com')
        text = (f'azure_sync.py crashed on {socket.gethostname()} before it finished.\n\n{tb}\n'
                'journalctl -u azure-sync.service --no-pager\n')
        if cfg.get('SMTP_URL'):
            st, out = rp.send(cfg, rp.compose(cfg, f'[Azure sync] FAILED - crashed: {last}', text))
            print(f'crash report {"sent" if not st else f"NOT sent (curl {st}): {out}"}', file=sys.stderr)
    except Exception as e:
        print(f'crash report failed: {e}', file=sys.stderr)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception:
        import traceback
        tb = traceback.format_exc()
        print(tb, file=sys.stderr)
        crash_report(tb)
        raise SystemExit(1)
