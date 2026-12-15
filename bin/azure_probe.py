#!/usr/bin/env python3
"""Azure -> NetBox shadow comparison. READ ONLY: writes nothing to Azure or NetBox.

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/azure_probe.py [--json /tmp/azure_probe.json]
                                                                              [--subscription NAME] [--vm NAME]

Azure (Resource Graph, read with svc-netbox-azure-ro from /etc/netbox-sync/azure.env):
  subscriptions, VNets + subnets, VMs, NICs (MAC, private IPs, subnet, public IP), public IPs.
NetBox (read with /etc/netbox-sync/token.env): sites, clusters, VMs, VM interfaces, IP addresses, prefixes.

What it reports, per subscription:
  cluster      NetBox cluster named like the subscription (type Azure) - exists or would be created
  regions      Azure region -> NetBox site AZURE-<REGION> - exists or missing
  prefixes     VNet address spaces and subnets: in NetBox / missing; the same range in two VNets (needs VRFs)
  VMs          matched by name in an Azure cluster / missing / name used by a NON-Azure VM (conflict)
  per VM       NICs vs NetBox interfaces, MAC, private and public IPs (missing / on another object)
  public IPs   on a NIC (handled with the VM), on another resource (LB, gateway, Bastion...: report only), unattached
  NetBox only  Azure-cluster VMs that Azure does not have any more
Secrets and tokens are never printed.
"""
import argparse, collections, ipaddress, json, os, sys, time, urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nb_client as A                                        # noqa: E402  (NB client, read_env)

VERSION = '1.0'
AZ_ENV = '/etc/netbox-sync/azure.env'
NB_ENV = '/etc/netbox-sync/token.env'
ARM = 'https://management.azure.com'

Q_VNET = """Resources | where type =~ 'microsoft.network/virtualnetworks'
| project id, name, subscriptionId, resourceGroup, location,
  spaces = properties.addressSpace.addressPrefixes, subnets = properties.subnets"""
Q_VM = """Resources | where type =~ 'microsoft.compute/virtualmachines'
| project id, name, subscriptionId, resourceGroup, location,
  size = properties.hardwareProfile.vmSize, os = properties.storageProfile.osDisk.osType,
  power = properties.extended.instanceView.powerState.code, nics = properties.networkProfile.networkInterfaces"""
Q_NIC = """Resources | where type =~ 'microsoft.network/networkinterfaces'
| project id, name, subscriptionId, resourceGroup, location, mac = properties.macAddress,
  vm = properties.virtualMachine.id, primary = properties.primary, ipconf = properties.ipConfigurations"""
Q_PIP = """Resources | where type =~ 'microsoft.network/publicipaddresses'
| project id, name, subscriptionId, resourceGroup, location, ip = properties.ipAddress,
  method = properties.publicIPAllocationMethod, sku = sku.name, attached = properties.ipConfiguration.id"""


# ---------- Azure ----------
class Azure:
    def __init__(self, env):
        body = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': env['AZURE_CLIENT_ID'],
                                       'client_secret': env['AZURE_CLIENT_SECRET'],
                                       'scope': ARM + '/.default'}).encode()
        req = urllib.request.Request(f'https://login.microsoftonline.com/{env["AZURE_TENANT_ID"]}/oauth2/v2.0/token', body)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                self.tok = json.load(r)['access_token']
        except urllib.error.HTTPError as e:
            raise SystemExit(f'Azure login failed (HTTP {e.code}): {json.load(e).get("error_description", "")[:200]}')

    def call(self, method, path, body=None):
        req = urllib.request.Request(ARM + path, data=json.dumps(body).encode() if body is not None else None,
                                     method=method, headers={'Authorization': 'Bearer ' + self.tok,
                                                             'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)

    def subscriptions(self):
        return self.call('GET', '/subscriptions?api-version=2022-12-01')['value']

    def graph(self, query, subs):
        out, skip = [], None
        while True:
            opts = {'$top': 1000, **({'$skipToken': skip} if skip else {})}
            d = self.call('POST', '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01',
                          {'subscriptions': subs, 'query': query, 'options': opts})
            out += d.get('data', [])
            skip = d.get('$skipToken')
            if not skip:
                return out


def lid(x):
    return (x or '').lower()


def net(p):
    try:
        return ipaddress.ip_network(p, strict=False)
    except ValueError:
        return None


# ---------- comparison ----------
def compare(az, nb, only_sub=None, only_vm=None):
    subs = {s['subscriptionId']: s['displayName'] for s in az['subs']}
    if only_sub:
        subs = {k: v for k, v in subs.items() if v.lower() == only_sub.lower()}
    nics = {lid(n['id']): n for n in az['nics']}
    pips = {lid(p['id']): p for p in az['pips']}
    # NetBox indexes
    azure_clusters = {c['name'].lower(): c for c in nb['clusters']
                      if 'azure' in ((c.get('type') or {}).get('name') or '').lower()}
    azure_cluster_ids = {c['id'] for c in azure_clusters.values()}
    vms_by_name = collections.defaultdict(list)
    for v in nb['vms']:
        vms_by_name[v['name'].lower()].append(v)
    ifaces_by_vm = collections.defaultdict(list)
    for i in nb['ifaces']:
        ifaces_by_vm[(i.get('virtual_machine') or {}).get('id')].append(i)
    ips_by_addr = collections.defaultdict(list)
    for ip in nb['ips']:
        ips_by_addr[ip['address'].split('/')[0]].append(ip)
    pfx = {}
    for p in nb['prefixes']:
        pfx.setdefault(p['prefix'], []).append(p)
    sites = {s['name'].upper(): s for s in nb['sites']}
    sites.update({s['slug'].upper(): s for s in nb['sites']})

    rep = {'subs': [], 'totals': collections.Counter()}
    seen_vm_ids = set()
    space_owner = collections.defaultdict(list)                 # range -> [vnet...] across all subscriptions
    for vn in az['vnets']:
        for sp in vn.get('spaces') or []:
            space_owner[str(net(sp))].append(f'{subs.get(vn["subscriptionId"], vn["subscriptionId"])}/{vn["name"]}')

    for sid, sname in sorted(subs.items(), key=lambda x: x[1].lower()):
        S = {'name': sname, 'id': sid, 'cluster': azure_clusters.get(sname.lower()), 'regions': {},
             'prefixes': [], 'vms': [], 'pip_other': [], 'pip_unattached': [], 'nb_only': []}
        T = rep['totals']
        # regions
        for kind in ('vnets', 'vms'):
            for o in az[kind]:
                if o['subscriptionId'] == sid:
                    loc = (o.get('location') or '').upper()
                    S['regions'][loc] = sites.get(f'AZURE-{loc}')
        # prefixes
        for vn in sorted((v for v in az['vnets'] if v['subscriptionId'] == sid), key=lambda v: v['name'].lower()):
            for sp in vn.get('spaces') or []:
                n = net(sp)
                dup = [o for o in space_owner[str(n)] if not o.endswith('/' + vn['name'])]
                S['prefixes'].append({'vnet': vn['name'], 'kind': 'space', 'prefix': str(n),
                                      'nb': bool(pfx.get(str(n))), 'dup': dup})
            for sn in vn.get('subnets') or []:
                pr = sn.get('properties') or {}
                for sp in ([pr['addressPrefix']] if pr.get('addressPrefix') else []) + (pr.get('addressPrefixes') or []):
                    n = net(sp)
                    S['prefixes'].append({'vnet': vn['name'], 'kind': f'subnet {sn.get("name")}', 'prefix': str(n),
                                          'nb': bool(pfx.get(str(n))), 'dup': []})
        T['prefix_missing'] += sum(1 for p in S['prefixes'] if not p['nb'])
        T['prefix_total'] += len(S['prefixes'])
        # VMs
        for vm in sorted((v for v in az['vms'] if v['subscriptionId'] == sid), key=lambda v: v['name'].lower()):
            if only_vm and vm['name'].lower() != only_vm.lower():
                continue
            cands = vms_by_name.get(vm['name'].lower(), [])
            in_az = [c for c in cands if (c.get('cluster') or {}).get('id') in azure_cluster_ids]
            other = [c for c in cands if c not in in_az]
            nbvm = in_az[0] if in_az else None
            V = {'name': vm['name'], 'rg': vm['resourceGroup'], 'loc': vm.get('location'), 'size': vm.get('size'),
                 'os': vm.get('os'), 'power': (vm.get('power') or '').replace('PowerState/', ''),
                 'status': 'match' if nbvm else ('CONFLICT' if other else 'missing'),
                 'nb_cluster': (nbvm.get('cluster') or {}).get('name') if nbvm else None,
                 'other': [f'{c["name"]} ({(c.get("cluster") or {}).get("name")})' for c in other], 'nics': [],
                 'nb_ifaces': [], 'issues': []}
            if nbvm:
                seen_vm_ids.add(nbvm['id'])
                nbif = ifaces_by_vm.get(nbvm['id'], [])
                V['nb_ifaces'] = [i['name'] for i in nbif]
                nb_macs = {((i.get('primary_mac_address') or {}).get('mac_address') or i.get('mac_address') or '').upper()
                           for i in nbif} - {''}
            else:
                nb_macs = set()
            for ref in vm.get('nics') or []:
                nic = nics.get(lid(ref.get('id')))
                if not nic:
                    V['issues'].append(f'NIC {ref.get("id", "?").rsplit("/", 1)[-1]} not readable')
                    continue
                mac = (nic.get('mac') or '').replace('-', ':').upper()
                N = {'name': nic['name'], 'mac': mac, 'ips': []}
                if nbvm and mac and mac not in nb_macs:
                    V['issues'].append(f'MAC {mac} ({nic["name"]}) not on any NetBox interface of this VM')
                for ic in nic.get('ipconf') or []:
                    p = ic.get('properties') or {}
                    for addr, kind in ((p.get('privateIPAddress'), 'private'),
                                       ((pips.get(lid((p.get('publicIPAddress') or {}).get('id'))) or {}).get('ip'), 'public')):
                        if not addr:
                            continue
                        hits = ips_by_addr.get(addr, [])
                        on_vm = [h for h in hits if nbvm and ((h.get('assigned_object') or {}).get('virtual_machine') or {}).get('id') == nbvm['id']]
                        where = ('on this VM' if on_vm else
                                 ('elsewhere: ' + ', '.join(sorted({assigned(h) for h in hits}))) if hits else 'missing')
                        N['ips'].append({'ip': addr, 'kind': kind, 'nb': where})
                        T[f'ip_{"ok" if on_vm else ("elsewhere" if hits else "missing")}'] += 1
                V['nics'].append(N)
            T[f'vm_{V["status"].lower()}'] += 1
            S['vms'].append(V)
        # public IPs not on a NIC
        for p in (x for x in az['pips'] if x['subscriptionId'] == sid):
            att = lid(p.get('attached'))
            if not att:
                S['pip_unattached'].append(p)
            elif '/networkinterfaces/' not in att:
                kind = att.split('/providers/')[-1].split('/')[1] if '/providers/' in att else '?'
                S['pip_other'].append((p, kind, att.split('/')[8] if len(att.split('/')) > 8 else '?'))
        # NetBox-only VMs in this subscription's cluster
        if S['cluster']:
            az_names = {v['name'].lower() for v in az['vms'] if v['subscriptionId'] == sid}
            S['nb_only'] = sorted(v['name'] for v in nb['vms'] if (v.get('cluster') or {}).get('id') == S['cluster']['id']
                                  and v['name'].lower() not in az_names)
        rep['subs'].append(S)
    # Azure clusters in NetBox with no subscription
    rep['orphan_clusters'] = sorted(c['name'] for k, c in azure_clusters.items()
                                    if k not in {v.lower() for v in subs.values()})
    return rep


def assigned(h):
    ao = h.get('assigned_object') or {}
    parent = (ao.get('virtual_machine') or ao.get('device') or {}).get('name')
    return f'{parent} {ao.get("name")}' if parent else f'unassigned ({h["address"]})'


# ---------- output ----------
def render(rep):
    L, T = [], rep['totals']
    for S in rep['subs']:
        c = S['cluster']
        L.append(f'== {S["name"]}  ({S["id"]})')
        L.append('   cluster   ' + (f'exists: {c["name"]}' if c else 'MISSING - would be created (type Azure)'))
        L.append('   regions   ' + ', '.join(f'{r} -> {s["name"] if s else "no site AZURE-" + r}' for r, s in sorted(S['regions'].items())))
        miss = [p for p in S['prefixes'] if not p['nb']]
        L.append(f'   prefixes  {len(S["prefixes"])} in Azure, {len(S["prefixes"]) - len(miss)} in NetBox, {len(miss)} missing')
        for p in S['prefixes']:
            if not p['nb'] or p['dup']:
                L.append(f'      {"MISSING " if not p["nb"] else "        "}{p["prefix"]:<20} {p["vnet"]} {p["kind"]}'
                         + (f'   SAME RANGE in {", ".join(p["dup"])}' if p['dup'] else ''))
        cnt = collections.Counter(v['status'] for v in S['vms'])
        L.append(f'   VMs       {len(S["vms"])} in Azure: {cnt["match"]} in NetBox, {cnt["missing"]} missing, {cnt["CONFLICT"]} name conflict')
        for V in S['vms']:
            head = f'      [{V["status"]:<8}] {V["name"]:<28} {V["loc"] or "":<14} {V["power"] or "":<12} {V["size"] or ""}'
            if V['status'] == 'CONFLICT':
                head += f'   NetBox VM with this name in: {"; ".join(V["other"])}'
            L.append(head)
            for N in V['nics']:
                ips = ', '.join(f'{i["ip"]} ({i["kind"]}: {i["nb"]})' for i in N['ips']) or 'no IP'
                L.append(f'          {N["name"]:<30} {N["mac"]:<18} {ips}')
            if V['status'] == 'match' and len(V['nb_ifaces']) != len(V['nics']):
                L.append(f'          NetBox has {len(V["nb_ifaces"])} interface(s): {", ".join(V["nb_ifaces"]) or "none"}')
            for i in V['issues']:
                L.append(f'          ! {i}')
        if S['pip_other']:
            L.append(f'   public IPs on other resources (report only): {len(S["pip_other"])}')
            for p, kind, res in S['pip_other']:
                L.append(f'      {p.get("ip") or "(dynamic, none yet)":<16} {kind:<24} {res}  ({p["name"]})')
        if S['pip_unattached']:
            L.append(f'   public IPs not attached to anything: {len(S["pip_unattached"])}: '
                     + ', '.join(f'{p.get("ip") or "-"} ({p["name"]})' for p in S['pip_unattached']))
        if S['nb_only']:
            L.append(f'   in the NetBox cluster but not in Azure: {", ".join(S["nb_only"])}')
        L.append('')
    L.append('Totals')
    L.append(f'  VMs        {T["vm_match"]} in NetBox, {T["vm_missing"]} missing, {T["vm_conflict"]} name conflicts')
    L.append(f'  IPs        {T["ip_ok"]} on the right VM, {T["ip_missing"]} missing, {T["ip_elsewhere"]} on another object')
    L.append(f'  prefixes   {T["prefix_total"] - T["prefix_missing"]} in NetBox, {T["prefix_missing"]} missing')
    if rep['orphan_clusters']:
        L.append(f'  Azure clusters in NetBox with no matching subscription: {", ".join(rep["orphan_clusters"])}')
    return '\n'.join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--json')
    ap.add_argument('--subscription')
    ap.add_argument('--vm')
    a = ap.parse_args()
    t0 = time.time()
    az_env, nb_env = A.read_env(AZ_ENV), A.read_env(NB_ENV)
    azc = Azure(az_env)
    subs = [s for s in azc.subscriptions() if s.get('state') == 'Enabled']
    ids = [s['subscriptionId'] for s in subs]
    az = {'subs': subs, 'vnets': azc.graph(Q_VNET, ids), 'vms': azc.graph(Q_VM, ids),
          'nics': azc.graph(Q_NIC, ids), 'pips': azc.graph(Q_PIP, ids)}
    nb = A.NB(nb_env.get('NETBOX_URL', A.DEFAULT_URL), nb_env['NETBOX_TOKEN'])
    nbd = {'sites': nb.all('/api/dcim/sites/?brief=0'), 'clusters': nb.all('/api/virtualization/clusters/'),
           'vms': nb.all('/api/virtualization/virtual-machines/'), 'ifaces': nb.all('/api/virtualization/interfaces/'),
           'ips': nb.all('/api/ipam/ip-addresses/'), 'prefixes': nb.all('/api/ipam/prefixes/')}
    rep = compare(az, nbd, a.subscription, a.vm)
    print(f'Azure -> NetBox shadow v{VERSION} ({time.strftime("%Y-%m-%d %H:%M")}), read only. '
          f'Azure: {len(subs)} subscriptions, {len(az["vnets"])} VNets, {len(az["vms"])} VMs, {len(az["nics"])} NICs, '
          f'{len(az["pips"])} public IPs. NetBox: {len(nbd["vms"])} VMs, {len(nbd["ips"])} IPs, {len(nbd["prefixes"])} prefixes.\n')
    print(render(rep))
    print(f'\nDone in {time.time() - t0:.0f} s. Nothing was written.')
    if a.json:
        with open(a.json, 'w') as fh:
            json.dump({'azure': az, 'report': rep}, fh, default=str, indent=1)
        print(f'JSON: {a.json}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
