#!/usr/bin/env python3
"""Firebox config backups -> NetBox.

    fw_sync.py shadow [--firebox NAME] [--json plan.json] [--quiet]     compare only, nothing written
    fw_sync.py sync [--plan-only] [--max-changes N] [--no-mail]          write, journal, mail (nightly)
    fw_sync.py undo /var/log/firebox-sync/sync-<stamp>.json [--apply]    revert a run (dry run by default)

Writes as svc-firebox-sync (token in /etc/netbox-sync/firebox-netbox.env). The guard holds
the whole run above --max-changes (default 40) and holds unassigns above 5 per run.
Exit 0 ok, 4 a write failed, 5 held by the guard.

For every Firebox we manage (firebox.json "ignore" excluded) it takes the
newest config backup on /mnt/fwconfig, works out what NetBox should hold, and
lists every change the sync would make:

  interfaces  per Fireware device name (eth0, vlan201, bond0, bvpn33, lo0):
              missing in NetBox -> create, except unused physical ports
              (disabled, no IP, not a LAG member)
              enabled, description (XML always wins: the Fireware interface description,
              or its name when it has none), LAG membership, MTU
              (MTU only where NetBox already has one)
  IPs         interface IP + secondaries, FireCluster HA1/HA2/management IPs of
              every member, BOVPN virtual-interface IPs:
              missing -> add (reuse an unassigned NetBox address, held if the
              address is assigned to another object; HA / link-local addresses
              are always created on this Firebox)
              on the wrong interface of this Firebox -> move
              wrong mask -> fix (BOVPN peer-mode tunnels: mask is NetBox's choice)
              in NetBox but not in the config -> unassign (never deleted), only on
              interfaces that have a static IP in the config, BOVPN / VLAN / loopback
              interfaces, or interfaces no longer in the config; never on a physical
              port without an IP in the config (DHCP / PPPoE / cloud NIC), never the
              device's primary / OOB IP
  firmware    only where a firmware custom field already has a value

FireboxV (VMware VMs): matched to a NetBox VM by name. Exclude them from the vCenter sync
(vm_exclude_filter in netbox-sync's settings.ini), so their interfaces and IPs come from here,
with the same rules as hardware (static IPs from the config; no LAG / interface type on VMs).
FireboxCloud VMs (Azure) stay limited to BOVPN interfaces/IPs and enabled.

BOVPN tunnels (v2.5, fw_tunnels.py): every BOVPN gateway in a config gets its NetBox tunnel, Firebox
end and IPsec profile / policies, created and kept current (status, description); never deleted.

Clusters: everything is compared on the member that holds the config in NetBox
(the one with the most IPs, as built by hand); the other member is left alone.
Report only, never written: interfaces in NetBox that are not in the config,
VLAN membership, zones.
"""
import argparse, ipaddress, json, os, re, socket, sys, time, zipfile
from collections import Counter, defaultdict
from io import BytesIO

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nb_client as A                                        # noqa: E402
import fw_probe as P                                        # noqa: E402
import aruba_write as W                                     # noqa: E402  (NetBox writer, undo)
import fw_tunnels as T                                      # noqa: E402  (BOVPN tunnels, v2.5)

WRITE_ENV = '/etc/netbox-sync/firebox-netbox.env'           # svc-firebox-sync token
LOG_DIR = '/var/log/firebox-sync'
MAX_CHANGES = 40        # whole run held above this (first run: --max-changes)
MAX_UNASSIGN = 5        # unassigns held above this: many at once means a mapping problem
MAX_LINES = 25
# Same IP on two interfaces of one Firebox on purpose (firebox.json "accepted_duplicate_ips").
# NetBox keeps the address once, on the interface it is on now; no report line.
ACCEPTED_DUP = {tuple(x) for x in P.CONFIG.get('accepted_duplicate_ips') or []}

# FireboxV XML system-name -> NetBox virtual machine (case-insensitive; same name when not listed)
FBV_MAP = P.CLOUD_MAP                      # firebox.json "vm_names"
FBV_MODELS = ('FireboxV', 'XTMv')

FW_IF = re.compile(r'^(eth\d+|vlan\d+|bond\d+|bvpn\d+|lo\d+)$')
HA_VRF, BOVPN_VRF = 'FireCluster-HA', 'BOVPN-LinkLocal'
FIRMWARE_CF = re.compile(r'firmware|software|fireware|os_?version', re.I)
DESC_MAX = 200


def host(a):
    return a.split('/')[0]


def linklocal(a):
    return host(a).startswith(('169.254.', '169.253.'))


def bovpn_mask(local, peer):
    """New peer-mode tunnel address: /30 when both ends are usable hosts of one /30, else /32."""
    try:
        net = ipaddress.ip_network(f'{local}/30', strict=False)
        hosts = set(map(str, net.hosts()))
        return 30 if local in hosts and peer in hosts else 32
    except ValueError:
        return 32


# ---------------------------------------------------------------- expected state
def expected(fw):
    """Fireware config -> {dev: {kind, enabled, desc, lag, mtu, ips: [{addr, vrf, strict, why}]}}"""
    exp = {}
    bond_of = {m: i['dev'] for i in fw['interfaces'] if i['kind'] == 'bond' for m, _ in i['members']}
    for i in fw['interfaces']:
        d = i['dev']
        if not d or not FW_IF.match(d):
            continue
        name = (i['name'] or '').strip()
        desc = (i.get('desc') or '').strip() or name      # Fireware description, else the interface name
        e = exp.setdefault(d, {'kind': i['kind'], 'enabled': i['enabled'], 'desc': desc[:DESC_MAX],
                               'lag': bond_of.get(d), 'mtu': int(i['mtu']) if (i.get('mtu') or '').isdigit() else None,
                               'ips': []})
        for a in ([i['ip']] if i['ip'] else []) + list(i.get('secondary') or []):
            e['ips'].append({'addr': a, 'vrf': HA_VRF if linklocal(a) and d in fw['ha'].values() else None,
                             'strict': True, 'why': 'interface IP'})
    for b in fw['bovpn']:
        d = b['dev']
        desc = f'BOVPN virtual interface for {b["policy"]}' + (f'; peer {b["peer"]}' if b['peer'] else '')
        e = exp.setdefault(d, {'kind': 'bvpn', 'enabled': b['enabled'], 'desc': desc[:DESC_MAX], 'lag': None,
                               'mtu': None, 'ips': []})
        if b['local']:
            bits = b['bits'] or bovpn_mask(b['local'], b['peer'])
            e['ips'].append({'addr': f'{b["local"]}/{bits}', 'vrf': BOVPN_VRF if linklocal(b['local']) else None,
                             'strict': b['bits'] is not None, 'why': f'BOVPN {b["policy"]}'})
    for m in fw['cluster']:
        for key, dev in (('ha1_ip', fw['ha'].get('ha1')), ('ha2_ip', fw['ha'].get('ha2')),
                         ('mgmt_ip', fw['ha'].get('mgmt'))):
            a = m.get(key)
            if not a or not dev:
                continue
            e = exp.setdefault(dev, {'kind': 'physical', 'enabled': True, 'desc': dev, 'lag': None, 'mtu': None,
                                     'ips': []})
            if host(a) not in {host(x['addr']) for x in e['ips']}:
                e['ips'].append({'addr': a, 'vrf': HA_VRF if key != 'mgmt_ip' else None, 'strict': True,
                                 'why': f'FireCluster {key.split("_")[0].upper()} of {m["name"]}'})
    return exp


# ---------------------------------------------------------------- NetBox state
class Target:
    """The NetBox object that holds this Firebox's config: a device (cluster member) or a VM."""

    def __init__(self, nb, kind, obj, note='', others=()):
        self.nb, self.kind, self.obj, self.note = nb, kind, obj, note
        self.cloud = False              # FireboxCloud VM: BOVPN-only rules
        self.id, self.name = obj['id'], obj['name']
        q = f'device_id={self.id}' if kind == 'device' else f'virtual_machine_id={self.id}'
        ifp = '/api/dcim/interfaces/' if kind == 'device' else '/api/virtualization/interfaces/'
        self.ifs = {i['name']: i for i in nb.all(f'{ifp}?{q}')}
        self.ips = nb.all(f'/api/ipam/ip-addresses/?{q}')
        self.primary = {(obj.get(k) or {}).get('id') for k in ('primary_ip4', 'oob_ip')} - {None}
        self.if_type = 'dcim.interface' if kind == 'device' else 'virtualization.vminterface'
        # IPs on the other cluster members (NetBox keeps e.g. member B's mgmt / HA1 IP on member B)
        self.member_ips = [ip for o in others for ip in nb.all(f'/api/ipam/ip-addresses/?device_id={o["id"]}')]


def find_target(nb, fw, serials, members_seen):
    if fw['model'].startswith('FireboxCloud') or fw['model'].startswith(FBV_MODELS):
        cloud = fw['model'].startswith('FireboxCloud')
        vm_name = (P.CLOUD_MAP.get(fw['name'], fw['name']) if cloud
                   else next((v for k, v in FBV_MAP.items() if k.upper() == fw['name'].upper()), fw['name']))
        r = nb.get(f'/api/virtualization/virtual-machines/?name__ie={A.urllib.parse.quote(vm_name)}')['results']
        if len(r) != 1:
            return None, [f'VM {vm_name}: {len(r)} found']
        t = Target(nb, 'vm', r[0], f'VM {r[0]["name"]}' + ('' if cloud else ' (FireboxV)'))
        t.cloud = cloud
        return t, []
    devs = {}
    for s in serials:
        for d in nb.get(f'/api/dcim/devices/?serial__ie={A.urllib.parse.quote(s)}')['results']:
            devs[d['id']] = d
    if not devs:
        return None, [f'no NetBox device with serial {", ".join(serials) or "(none in config)"}']
    vc = {(d.get('virtual_chassis') or {}).get('id') for d in devs.values()} - {None}
    notes = []
    if vc:
        for d in nb.all(f'/api/dcim/devices/?virtual_chassis_id={vc.pop()}'):
            devs.setdefault(d['id'], d)
    if len(devs) > 1:
        counts = {i: nb.get(f'/api/ipam/ip-addresses/?device_id={i}&limit=1')['count'] for i in devs}
        best = max(devs, key=lambda i: (counts[i], -i))
        notes.append('cluster: compared on ' + devs[best]['name'] + ', left alone: '
                     + ', '.join(devs[i]['name'] for i in devs if i != best))
    else:
        best = next(iter(devs))
    missing = [s for s in serials if s.upper() not in {(d.get('serial') or '').upper() for d in devs.values()}]
    if missing:
        notes.append(f'serial(s) {", ".join(missing)} from the config not on any member')
    others = [d for i, d in devs.items() if i != best]
    return Target(nb, 'device', devs[best], notes[0] if notes else '', others), notes[1:] if notes else []


# ---------------------------------------------------------------- compare
def neighbour_type(t, dev):
    m = re.match(r'eth(\d+)$', dev)
    if not m:
        return 'lag' if dev.startswith('bond') else 'virtual'
    n, best = int(m.group(1)), None
    for name, i in t.ifs.items():
        mm = re.match(r'eth(\d+)$', name)
        if mm and (i.get('type') or {}).get('value'):
            dist = abs(int(mm.group(1)) - n) + (0.5 if int(mm.group(1)) > n else 0)
            if best is None or dist < best[0]:
                best = (dist, i['type']['value'])
    return best[1] if best else 'other'


def plan(nb, fw, t, exp, addr_cache):
    ch = []
    if t.cloud:
        # FireboxCloud: the XML lists 8 template NICs (eth2-7 do not exist in Azure) and placeholder
        # IPs (10.0.1.5); Azure DHCP gives the real ones. Keep NetBox's NICs, IPs and descriptions;
        # take BOVPN interfaces and IPs, and enabled, from the config.
        exp = {d: (e if e['kind'] == 'bvpn' else dict(e, ips=[], desc=None))
               for d, e in exp.items() if e['kind'] == 'bvpn' or d in t.ifs}

    def add(obj, action, target, fields=None, before=None, why='', held=None, oid=None, ref=None):
        ch.append({'obj': obj, 'action': action, 'target': target, 'fields': fields or {},
                   'before': before or {}, 'why': why, 'held': held, 'oid': oid, 'ref': ref or {}})

    # interfaces
    for dev in sorted(exp, key=lambda x: (re.sub(r'\d+', '', x), int(re.sub(r'\D', '', x) or 0))):
        e, ni = exp[dev], t.ifs.get(dev)
        if ni is None and e['kind'] == 'physical' and not (e['enabled'] or e['ips'] or e['lag']):
            continue      # unused port (disabled, no IP, no LAG): not created
        if ni is None:
            f = {'name': dev, 'enabled': e['enabled'], 'description': e['desc']}
            if t.kind == 'device':
                f['type'] = neighbour_type(t, dev)
            if e['lag']:
                f['lag'] = e['lag']
            add('interface', 'create', dev, f, why=f'{e["kind"]} in the config, not in NetBox')
            continue
        f, b = {}, {}
        if bool(ni['enabled']) != e['enabled']:
            f['enabled'], b['enabled'] = e['enabled'], ni['enabled']
        if e['desc'] is not None and (ni.get('description') or '') != e['desc']:
            f['description'], b['description'] = e['desc'], ni.get('description') or ''
        if t.kind == 'device' and ((ni.get('lag') or {}).get('name')) != e['lag'] and (e['lag'] or ni.get('lag')):
            f['lag'], b['lag'] = e['lag'], (ni.get('lag') or {}).get('name')
        if ni.get('mtu') and e['mtu'] and ni['mtu'] != e['mtu']:
            f['mtu'], b['mtu'] = e['mtu'], ni['mtu']
        if f:
            add('interface', 'update', dev, f, b, oid=ni['id'])
    for name in sorted(set(t.ifs) - set(exp)):
        if FW_IF.match(name):
            add('interface', 'report', name, why='in NetBox, not in the config (never removed)')

    # IPs
    by_host = defaultdict(list)
    for ip in t.ips:
        by_host[host(ip['address'])].append(ip)
    want_all = defaultdict(list)
    for dev, e in exp.items():
        for x in e['ips']:
            want_all[host(x['addr'])].append((dev, x))
    wanted = {}
    for h, opts in want_all.items():
        cur = {(ip.get('assigned_object') or {}).get('name') for ip in by_host.get(h, [])}
        keep = [o for o in opts if o[0] in cur] or opts[:1]
        wanted[h] = keep[0]
        if len(opts) > 1 and (fw['name'], h) not in ACCEPTED_DUP:
            add('ip', 'report', f'{h}', why=f'the config puts it on {", ".join(o[0] for o in opts)}; '
                                            f'kept on {keep[0][0]}')
    member = defaultdict(list)
    for ip in t.member_ips:
        member[host(ip['address'])].append(ip)
    for h, (dev, x) in sorted(wanted.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
        have = by_host.get(h, [])
        on_dev = [ip for ip in have if (ip.get('assigned_object') or {}).get('name') == dev]
        if not on_dev and any((ip.get('assigned_object') or {}).get('name') == dev for ip in member.get(h, [])):
            continue                     # on the same port of the other cluster member: fine as it is
        if on_dev:
            ip = on_dev[0]
            if x['strict'] and ip['address'] != x['addr']:
                add('ip', 'update', x['addr'], {'address': x['addr']}, {'address': ip['address']},
                    why=f'mask on {dev} ({x["why"]})', oid=ip['id'])
            continue
        if have:
            ip = have[0]
            add('ip', 'move', x['addr'], {'interface': dev},
                {'interface': (ip.get('assigned_object') or {}).get('name'), 'address': ip['address']},
                why=x['why'], oid=ip['id'], ref={'from_if': ip.get('assigned_object_id'),
                                                  'from_type': ip.get('assigned_object_type')})
            continue
        # not on this Firebox: reuse a free address, or create
        held, reuse = None, None
        if not linklocal(x['addr']):
            if h not in addr_cache:
                addr_cache[h] = nb.get(f'/api/ipam/ip-addresses/?address={h}')['results']
            # only the same VRF counts: the same address in another VRF is a different routing domain
            other = [o for o in addr_cache[h] if (o.get('vrf') or {}).get('name') == x['vrf']]
            free = [o for o in other if not o.get('assigned_object_id')]
            used = [o for o in other if o.get('assigned_object_id')]
            if used:
                o = used[0]
                where = (o.get('assigned_object') or {})
                owner = (where.get('device') or where.get('virtual_machine') or {}).get('name', '?')
                held = f'{o["address"]} is assigned to {owner} {where.get("name", "")}'
            elif free:
                reuse = free[0]
        if reuse:
            add('ip', 'assign', x['addr'], {'interface': dev, 'address': x['addr']},
                {'address': reuse['address'], 'id': reuse['id']}, why=f'{x["why"]} (existing unassigned address)',
                oid=reuse['id'])
        else:
            add('ip', 'create', x['addr'], {'interface': dev, 'vrf': x['vrf']}, why=x['why'], held=held)
    # physical ports / bonds without an IP in the config may get one by DHCP/PPPoE (Azure NICs, WAN):
    # leave their NetBox IPs alone. BOVPN / VLAN / loopback interfaces cannot, so their config is the truth.
    static = {dev for dev, e in exp.items() if e['ips'] or e['kind'] in ('bvpn', 'vlan', 'loopback')}
    for ip in t.ips:
        dev = (ip.get('assigned_object') or {}).get('name')
        if host(ip['address']) in wanted or not dev:
            continue
        if dev in static or (FW_IF.match(dev) and dev not in exp):
            held = 'primary / OOB IP of the device' if ip['id'] in t.primary else None
            add('ip', 'unassign', ip['address'], {'interface': None}, {'interface': dev},
                why='in NetBox, not in the config' + ('' if dev in exp else ' (interface gone)'), held=held,
                oid=ip['id'], ref={'from_if': ip.get('assigned_object_id'), 'from_type': ip.get('assigned_object_type')})

    # firmware custom field
    cfs = t.obj.get('custom_fields') or {}
    for k, v in cfs.items():
        if FIRMWARE_CF.search(k) and v not in (None, '') and str(v) != fw['version']:
            add('firmware', 'update', t.name, {f'cf.{k}': fw['version']}, {f'cf.{k}': v}, oid=t.id, ref={'cf': k})
    return ch


# ---------------------------------------------------------------- report
LABEL = {('interface', 'create'): 'interfaces to create', ('interface', 'update'): 'interfaces to update',
         ('interface', 'report'): 'interfaces in NetBox only (report)', ('ip', 'create'): 'IPs to create',
         ('ip', 'assign'): 'IPs to assign (existing address)', ('ip', 'move'): 'IPs to move',
         ('ip', 'update'): 'IP masks to fix', ('ip', 'unassign'): 'IPs to unassign',
         ('firmware', 'update'): 'firmware to update', ('ip', 'report'): 'IPs used twice in the config (report)'}


LABEL.update(T.LABEL)


def line(c):
    if c['obj'] == 'tunnel':
        return T.line(c)
    held = f'   HELD: {c["held"]}' if c['held'] else ''
    if c['obj'] == 'interface' and c['action'] == 'update':
        diffs = '; '.join(f'{k}: {c["before"].get(k)!r} -> {v!r}' for k, v in c['fields'].items())
        return f'{c["target"]:<9} {diffs}{held}'
    if c['obj'] == 'interface' and c['action'] == 'create':
        f = c['fields']
        return (f'{c["target"]:<9} {"up" if f["enabled"] else "down"} {f.get("type", ""):<14} '
                f'{f["description"]!r}' + (f' lag {f["lag"]}' if f.get('lag') else '') + held)
    if c['action'] == 'report':
        return f'{c["target"]:<20} {c["why"]}'
    if c['obj'] == 'ip':
        if c['action'] == 'move':
            return f'{c["before"]["address"]:<20} {c["before"]["interface"]} -> {c["fields"]["interface"]}  ({c["why"]}){held}'
        if c['action'] == 'unassign':
            return f'{c["target"]:<20} off {c["before"]["interface"]}  ({c["why"]}){held}'
        if c['action'] == 'update':
            return f'{c["before"]["address"]} -> {c["fields"]["address"]}  ({c["why"]}){held}'
        vrf = f' vrf {c["fields"].get("vrf")}' if c['fields'].get('vrf') else ''
        return f'{c["target"]:<20} on {c["fields"]["interface"]}{vrf}  ({c["why"]}){held}'
    if c['obj'] == 'firmware':
        return '; '.join(f'{k}: {c["before"][k]} -> {v}' for k, v in c['fields'].items())
    return f'{c["target"]}  ({c["why"]})'


# ---------------------------------------------------------------- write mode
OBJ = {'device': ('dcim.interface', '/api/dcim/interfaces/', 'device'),
       'vm': ('virtualization.vminterface', '/api/virtualization/interfaces/', 'virtual_machine')}


class Run:
    """One Firebox: its target and planned changes, turned into NetBox writes."""

    def __init__(self, fw, f, t, ch, age):
        self.fw, self.f, self.t, self.ch, self.age = fw, f, t, ch, age
        self.name = fw['name']


def text_of(run, c):
    return f'{run.name} {line(c)}'


def writable(c):
    return c['action'] in ('create', 'update', 'move', 'assign', 'unassign') and not c['held']


def to_write(run, c, ifid, vrfid):
    """Planned change -> {obj, op, path, set, before, text} (aruba_write journal format), or (None, why)."""
    t = run.t
    if_type, if_path, owner = OBJ[t.kind]
    txt = text_of(run, c)
    base = {'area': 'firebox', 'unit': run.name, 'text': txt}
    if c['obj'] == 'interface':
        if c['action'] == 'create':
            f = c['fields']
            body = {owner: t.id, 'name': f['name'], 'enabled': f['enabled'], 'description': f['description']}
            if t.kind == 'device':
                body['type'] = f.get('type') or 'other'
                if f.get('lag'):
                    if f['lag'] not in ifid:
                        return None, f'LAG {f["lag"]} not in NetBox yet'
                    body['lag'] = ifid[f['lag']]
            return dict(base, obj=if_type, op='create', path=if_path, id=None, set=body, before={}), None
        sets, before = {}, {}
        for k, v in c['fields'].items():
            if k == 'lag':
                if v and v not in ifid:
                    return None, f'LAG {v} not in NetBox'
                sets['lag'] = ifid[v] if v else None
                before['lag'] = ifid.get(c['before'].get('lag')) if c['before'].get('lag') else None
            else:
                sets[k], before[k] = v, c['before'].get(k)
        return dict(base, obj=if_type, op='update', path=f'{if_path}{c["oid"]}/', id=c['oid'],
                    set=sets, before=before), None
    if c['obj'] == 'ip':
        path = '/api/ipam/ip-addresses/'
        dev = c['fields'].get('interface')
        if c['action'] in ('create', 'move', 'assign') and dev not in ifid:
            return None, f'interface {dev} not in NetBox'
        if c['action'] == 'create':
            vrf = c['fields'].get('vrf')
            if vrf and vrf not in vrfid:
                return None, f'VRF {vrf} not in NetBox'
            body = {'address': c['target'], 'status': 'active', 'vrf': vrfid.get(vrf) if vrf else None,
                    'assigned_object_type': if_type, 'assigned_object_id': ifid[dev],
                    'description': c['why'][:200]}
            return dict(base, obj='ipam.ipaddress', op='create', path=path, id=None, set=body, before={}), None
        p = f'{path}{c["oid"]}/'
        if c['action'] == 'update':
            return dict(base, obj='ipam.ipaddress', op='update', path=p, id=c['oid'],
                        set={'address': c['fields']['address']}, before={'address': c['before']['address']}), None
        if c['action'] == 'move':
            return dict(base, obj='ipam.ipaddress', op='update', path=p, id=c['oid'],
                        set={'assigned_object_type': if_type, 'assigned_object_id': ifid[dev]},
                        before={'assigned_object_type': c['ref'].get('from_type'),
                                'assigned_object_id': c['ref'].get('from_if')}), None
        if c['action'] == 'assign':
            return dict(base, obj='ipam.ipaddress', op='update', path=p, id=c['oid'],
                        set={'address': c['fields']['address'], 'assigned_object_type': if_type,
                             'assigned_object_id': ifid[dev]},
                        before={'address': c['before']['address'], 'assigned_object_type': None,
                                'assigned_object_id': None}), None
        if c['action'] == 'unassign':
            return dict(base, obj='ipam.ipaddress', op='update', path=p, id=c['oid'],
                        set={'assigned_object_type': None, 'assigned_object_id': None},
                        before={'assigned_object_type': c['ref'].get('from_type'),
                                'assigned_object_id': c['ref'].get('from_if')}), None
    if c['obj'] == 'firmware':
        k = c['ref']['cf']
        return dict(base, obj='dcim.device', op='update', path=f'/api/dcim/devices/{c["oid"]}/', id=c['oid'],
                    set={'custom_fields': {k: c['fields'][f'cf.{k}']}},
                    before={'custom_fields': {k: c['before'][f'cf.{k}']}}), None
    return None, 'not a writable change'


def guard(runs, max_changes):
    """(held_run reason or None, set of id(c) held by the unassign limit)."""
    todo = [c for r in runs for c in r.ch if writable(c)]
    if len(todo) > max_changes:
        return f'{len(todo)} changes is above the limit of {max_changes}; nothing was written', set()
    un = [c for c in todo if c['action'] == 'unassign']
    return None, ({id(c) for c in un} if len(un) > MAX_UNASSIGN else set())


def apply_run(nbw, run, held_ids, vrfid):
    """Interfaces first (new ones get ids), then IPs and firmware. Returns (journal, failed, held)."""
    journal, failed, held = [], [], []
    ifid = {n: i['id'] for n, i in run.t.ifs.items()}
    for phase in (('interface',), ('ip', 'firmware'), ('tunnel',)):
        for c in run.ch:
            if c['obj'] not in phase or not writable(c):
                continue
            if c['obj'] == 'tunnel':
                j, bad, hold = T.apply_tunnel(nbw, run, c, ifid, VPN, f'{run.name} tunnel {c["target"]}')
                journal += j
                if bad:
                    failed.append(bad)
                if hold:
                    held.append(hold)
                continue
            if id(c) in held_ids:
                held.append(text_of(run, c) + f'  (held: more than {MAX_UNASSIGN} unassigns in one run)')
                continue
            w, why = to_write(run, c, ifid, vrfid)
            if w is None:
                held.append(f'{text_of(run, c)}  (held: {why})')
                continue
            e = W.apply(nbw, [w])[0]
            journal.append(e)
            if not e['ok']:
                failed.append(f'{w["text"]}  -> HTTP {e["status"]} {e.get("error", "")[:160]}')
            elif w['op'] == 'create' and w['obj'] != 'ipam.ipaddress':
                ifid[w['set']['name']] = e['id']
    return journal, failed, held


def write_client():
    try:
        env = A.read_env(WRITE_ENV)
        nbenv = A.read_env('/etc/netbox-sync/token.env')
        return W.NetBoxWriter(os.environ.get('NETBOX_URL') or env.get('NETBOX_URL')
                              or nbenv.get('NETBOX_URL', A.DEFAULT_URL), env['NETBOX_TOKEN'])
    except (OSError, KeyError):
        print(f'{WRITE_ENV} missing or has no NETBOX_TOKEN: nothing will be written', file=sys.stderr)
        return None


# ---------------------------------------------------------------- mail
WLABEL = {('dcim.interface', 'create'): 'interfaces created', ('dcim.interface', 'update'): 'interfaces updated',
          ('virtualization.vminterface', 'create'): 'VM interfaces created',
          ('virtualization.vminterface', 'update'): 'VM interfaces updated',
          ('ipam.ipaddress', 'create'): 'IPs created', ('ipam.ipaddress', 'update'): 'IPs updated',
          ('dcim.device', 'update'): 'firmware updated'}
WLABEL.update(T.WLABEL)
VPN = {}                # NetBox VPN objects, loaded once per run (fw_tunnels.load_vpn)


def summary(runs, journal, failed, held, run_held, plan_only, secs, path, host, skipped, limit=MAX_CHANGES):
    ok = [e for e in journal if e['ok']]
    by_type = Counter(WLABEL.get((e['obj'], e['op']), f'{e["obj"]} {e["op"]}') for e in ok)
    planned = [text_of(r, c) for r in runs for c in r.ch if writable(c)] if (plan_only or run_held) else []
    report = [text_of(r, c) for r in runs for c in r.ch if c['action'] == 'report']
    held_plan = [f'{text_of(r, c)}' for r in runs for c in r.ch if c['held']]
    allheld = held_plan + held
    if plan_only:
        word, rest = 'PLAN', f'{len(planned)} planned, nothing written' + (
            ' (the guard would hold this run)' if run_held else '')
    elif failed:
        word, rest = 'FAILED', f'{len(failed)} write{"s" if len(failed) != 1 else ""} rejected by NetBox'
    elif run_held:
        word, rest = 'HELD', run_held.split(';')[0]
    else:
        bits = ([f'{len(planned)} planned, nothing written'] if plan_only else
                [f'{n} {k}' for k, n in sorted(by_type.items(), key=lambda kv: (
                    0 if kv[0].startswith('tunnel') else 2 if 'IKE' in kv[0] or 'IPsec' in kv[0] else 1, -kv[1]))])
        if allheld:
            bits.append(f'{len(allheld)} held')
        word, rest = 'OK', ', '.join(bits[:4]) if bits else 'no changes'
    dur = f'{secs // 60}m{secs % 60:02d}s'
    subj = f'[Firebox sync] {word} - {rest} in {dur}'
    ages = [r.age for r in runs]
    stale = [f'{r.name} ({r.age} d)' for r in runs if r.age > 90]
    facts = [('Host', host), ('Duration', dur),
             ('Fireboxes', f'{len(runs)} compared from the config backups'
                           + (f', newest backup {min(ages)} d, oldest {max(ages)} d' if ages else '')
                           + (f'; not compared: {", ".join(skipped)}' if skipped else '')),
             ('Guard', (f'plan only; {run_held}' if plan_only and run_held else run_held) or ('plan only, nothing written' if plan_only else
                                    f'under the limit ({len(journal)} of {limit})')),
             ('Written as', '-' if plan_only or run_held else 'svc-firebox-sync')]
    if stale:
        facts.append(('Old backups', ', '.join(stale)))
    return {'word': word, 'subj': subj, 'facts': facts, 'by_type': by_type,
            'written': [e['text'] for e in ok], 'failed': failed, 'held': allheld, 'planned': planned,
            'report': report, 'path': path, 'host': host}


def mail_text(m):
    out = [f'{k.lower():<16}{v}' for k, v in m['facts']] + ['']
    for key, title in (('failed', 'Write failures'), ('written', 'Written to NetBox'),
                       ('planned', 'Planned (not written)'), ('held', 'Not written (held)'),
                       ('report', 'Report only (not changed by the sync)')):
        if m[key]:
            out.append(f'{title} ({len(m[key])})')
            out += [f'  {l}' for l in m[key][:MAX_LINES]]
            if len(m[key]) > MAX_LINES:
                out.append(f'  ... {len(m[key]) - MAX_LINES} more in the attached log')
            out.append('')
    if not m['written'] and not m['failed']:
        out += ['Nothing written.', '']
    out += ['Full detail', f'  {m["path"]}'] + ([f'  undo: fw_sync.py undo {m["path"]} [--apply]'] if m['written'] else [])
    return '\n'.join(out) + '\n'


def mail_html(r, m):
    fg, bg, _ = r.TONES['ok' if m['word'] in ('OK', 'PLAN') else 'bad']
    rest = m['subj'].split(' - ', 1)[-1]
    out = [r._row(
        f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>'
        f'<td style="background:{bg};border-left:3px solid {fg};padding:11px 14px;font-family:{r.SANS}">'
        f'<span style="font-size:15px;font-weight:700;color:{fg};letter-spacing:.02em">{r._esc(m["word"])}</span>'
        f'<span style="font-size:14px;color:{r.INK}">&nbsp; &nbsp;{r._esc(rest)}</span></td></tr></table>')]
    rows = ''.join(
        f'<tr><td width="120" style="{"" if i == 0 else f"border-top:1px solid {r.RULE};"}'
        f'padding:6px 14px 6px 0;font-family:{r.SANS};font-size:13px;color:{r.MUTE};'
        f'line-height:18px;vertical-align:top">{r._esc(k)}</td>'
        f'<td style="{"" if i == 0 else f"border-top:1px solid {r.RULE};"}padding:6px 0;'
        f'font-family:{r.MONO};font-size:12px;color:{r.INK};line-height:18px">{r._esc(v)}</td></tr>'
        for i, (k, v) in enumerate(m['facts']))
    out.append(r._row(f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" '
                      f'width="100%" style="margin-top:16px">{rows}</table>'))

    def block(key, title, tone, note=None):
        if not m[key]:
            return
        lines = m[key][:MAX_LINES] + ([f'... {len(m[key]) - MAX_LINES} more in the attached log']
                                      if len(m[key]) > MAX_LINES else [])
        out.append(r._section(f'{title} ({len(m[key])})'))
        out.append(r._row(r._block(lines, tone)))
        if note:
            out.append(r._row(r._note(note)))
    block('failed', 'Rejected by NetBox', 'bad', 'HTTP 403 means svc-firebox-sync is missing a permission.')
    out.append(r._section('Written to NetBox'))
    if m['by_type']:
        out.append(r._row(r._counts(m['by_type'], sum(m['by_type'].values()), 'changes')))
        lines = m['written'][:MAX_LINES] + ([f'... {len(m["written"]) - MAX_LINES} more in the attached log']
                                            if len(m['written']) > MAX_LINES else [])
        out.append(r._row('<div style="height:8px"></div>' + r._block(lines, 'code')))
    else:
        out.append(r._row(r._note('Nothing written.', size=13)))
    block('planned', 'Planned (not written)', 'code')
    block('held', 'Not written (held)', 'warn',
          'Held: the address is used by another object in NetBox, the interface or VRF is missing, '
          'a primary IP, or too many unassigns in one run.')
    block('report', 'Report only', 'warn', 'Never changed by the sync: NetBox interfaces not in the config, '
                                           'and addresses the config uses twice.')
    out.append(r._section('Full detail'))
    out.append(r._row(r._block([m['path'], 'journalctl -u firebox-sync.service --no-pager']
                               + ([f'fw_sync.py undo {m["path"]} [--apply]'] if m['written'] else []))))
    out.append(r._row(f'<div style="font-family:{r.SANS};font-size:11px;color:{r.FAINT};'
                      f'line-height:16px;padding-top:18px">fw_sync.py on {r._esc(m["host"])} '
                      f'&middot; source: config backups on the share</div>'))
    inner = ''.join(out)
    return (f'<!doctype html><html><head><meta charset="utf-8">{r.RESET}</head>'
            f'<body style="background:{r.CANVAS}"><table role="presentation" cellpadding="0" '
            f'cellspacing="0" border="0" width="100%" style="background:{r.CANVAS}"><tr>'
            f'<td align="center" style="padding:20px 10px"><table role="presentation" class="wrap" '
            f'cellpadding="0" cellspacing="0" border="0" width="{r.WIDTH}" style="width:{r.WIDTH}px;'
            f'background:{r.CARD};border:1px solid {r.RULE}"><tr><td style="padding:18px 20px 22px">'
            f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">'
            f'{inner}</table></td></tr></table></td></tr></table></body></html>')


def log_text(m, runs, journal):
    out = [m['subj'], '=' * len(m['subj']), ''] + [f'{k.lower():<16}{v}' for k, v in m['facts']] + ['']
    for r in runs:
        out.append(f'{r.name}: {r.f["site"]}/{r.f["file"]} ({r.age} days old) -> NetBox {r.t.name}')
    out.append('')
    if journal:
        out.append(f'CHANGES WRITTEN ({sum(1 for e in journal if e["ok"])} ok, '
                   f'{sum(1 for e in journal if not e["ok"])} failed)')
        for e in journal:
            out.append(f'  [{"ok" if e["ok"] else "FAIL " + str(e["status"])}] {e["text"]}')
            for k, v in (e.get('set') or {}).items():
                out.append(f'        {k}: {json.dumps((e.get("before") or {}).get(k, "(new)"))} -> {json.dumps(v)}')
            if e.get('error'):
                out.append(f'        error: {e["error"]}')
        out.append('')
    for key, title in (('failed', 'FAILED'), ('planned', 'PLANNED'), ('held', 'HELD'), ('report', 'REPORT ONLY')):
        if m[key]:
            out += [f'{title} ({len(m[key])})'] + [f'  {l}' for l in m[key]] + ['']
    if m['written']:
        out += ['Revert this run:', f'  fw_sync.py undo {m["path"]} --apply', '']
    return '\n'.join(out) + '\n'


def send_mail(m, runs, journal, stamp, dry):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import netbox_sync_report as r
    blob = log_text(m, runs, journal)
    buf = BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr(f'firebox-sync-{stamp}.txt', blob)
    cfg = r.read_env()
    cfg.setdefault('MAIL_TO', 'netops@example.com')
    cfg.setdefault('MAIL_FROM', 'netbox-sync@example.com')
    text = mail_text(m)
    msg = r.compose(cfg, m['subj'], text, mail_html(r, m), (f'firebox-sync-{stamp}.zip', buf.getvalue()))
    if dry or not cfg.get('SMTP_URL'):
        print(text)
        return
    st, out = r.send(cfg, msg)
    print(f'report {"sent" if not st else f"NOT sent (curl {st}): {out}"}', file=sys.stderr)


# ---------------------------------------------------------------- main
def collect(nb, args):
    """Newest backup per managed Firebox -> list of Run (planned), list of not-compared notes."""
    ydirs, files, _ = P.discover(args.root, args.years)
    ign = {x.upper() for x in P.IGNORE}
    only = {x.upper() for x in args.firebox or []}
    runs, skipped, addr_cache = [], [], {}
    VPN.update(T.load_vpn(nb))
    for key in sorted(files, key=str.lower):
        if key in ign or (only and key not in only):
            continue
        f = max(files[key], key=lambda x: x['mtime'])
        fw = P.parse(f['path'])
        if fw is None:
            skipped.append(f'{key} (not a Fireware config)')
            continue
        serials = [m['serial'] for m in fw['cluster']] or [x['serial'] for x in P.lic_info(f['path']) if x.get('serial')]
        t, notes = find_target(nb, fw, serials, set())
        age = int((time.time() - f['mtime']) // 86400)
        if t is None:
            skipped.append(f'{fw["name"]} ({"; ".join(notes)})')
            continue
        ch = plan(nb, fw, t, expected(fw), addr_cache)
        ch += T.plan_tunnels(fw, f['path'], t, VPN, {c['target'] for c in ch
                                                     if c['obj'] == 'interface' and c['action'] == 'create'})
        run = Run(fw, f, t, ch, age)
        run.notes = ([t.note] if t.note else []) + notes
        runs.append(run)
    return ydirs, runs, skipped


def print_runs(runs, skipped, quiet):
    totals = Counter()
    for r in runs:
        cnt = Counter((c['obj'], c['action']) for c in r.ch)
        totals.update(cnt)
        held = sum(1 for c in r.ch if c['held'])
        print(f'== {r.name}  ({r.fw["model"]}, Fireware {r.fw["version"]})  {r.f["site"]}/{r.f["file"]}  '
              f'{r.age} days old')
        print(f'   NetBox: {r.t.name} ({"VM" if r.t.kind == "vm" else "device"}), {len(r.t.ifs)} interfaces, '
              f'{len(r.t.ips)} IPs')
        for n in r.notes:
            print(f'   note: {n}')
        print('   ' + (', '.join(f'{v} {LABEL[k]}' for k, v in sorted(cnt.items())) or 'no differences')
              + (f'  ({held} held)' if held else ''))
        if not quiet:
            for k in LABEL:
                rows = [c for c in r.ch if (c['obj'], c['action']) == k]
                if rows:
                    print(f'   -- {LABEL[k]} ({len(rows)})')
                    for c in rows:
                        print(f'      {line(c)}')
        print()
    for s_ in skipped:
        print(f'== NOT COMPARED: {s_}')
    print('TOTAL  ' + (', '.join(f'{v} {LABEL[k]}' for k, v in sorted(totals.items())) or 'no differences'))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('mode', choices=['shadow', 'sync', 'undo'])
    ap.add_argument('journal', nargs='?', help='undo: the sync-<stamp>.json of the run to revert')
    ap.add_argument('--root', default=P.ROOT)
    ap.add_argument('--years', type=int, default=2)
    ap.add_argument('--firebox', action='append', help='only this Firebox (XML name); repeatable')
    ap.add_argument('--json', help='shadow: write the plan as JSON')
    ap.add_argument('--quiet', action='store_true', help='summary only, no per-change lines')
    ap.add_argument('--plan-only', action='store_true', help='sync: plan and mail, write nothing')
    ap.add_argument('--max-changes', type=int, default=MAX_CHANGES, help=f'sync: guard limit (default {MAX_CHANGES})')
    ap.add_argument('--no-mail', action='store_true', help='sync: print the mail instead of sending it')
    ap.add_argument('--apply', action='store_true', help='undo: really revert (default: dry run)')
    args = ap.parse_args()

    if args.mode == 'undo':
        if not args.journal:
            ap.error('undo needs the journal file')
        nbw = write_client()
        if not nbw:
            return 4
        data = json.load(open(args.journal))
        for l in W.undo(nbw, data.get('journal') or [], args.apply):
            print(l)
        if not args.apply:
            print('\ndry run: add --apply to revert')
        return 0

    t0 = time.time()
    env = A.read_env('/etc/netbox-sync/token.env')
    nb = A.NB(os.environ.get('NETBOX_URL') or env.get('NETBOX_URL', A.DEFAULT_URL),
              os.environ.get('NETBOX_TOKEN') or env['NETBOX_TOKEN'])
    ydirs, runs, skipped = collect(nb, args)

    if args.mode == 'shadow':
        print(f'Firebox config sync - SHADOW (nothing written)  {time.strftime("%Y-%m-%d %H:%M")}')
        print(f'Source: {args.root} ({", ".join(ydirs)})\n')
        print_runs(runs, skipped, args.quiet)
        print('\n'.join(T.check_text()))
        print(f'Run time {time.time() - t0:.0f}s')
        if args.json:
            with open(args.json, 'w') as fh:
                json.dump([{'firebox': r.name, 'file': r.f['path'], 'age_days': r.age, 'target': r.t.name,
                            'changes': r.ch} for r in runs], fh, indent=1, default=str)
            print(f'Plan: {args.json}')
        return 0

    # sync
    stamp = time.strftime('%Y%m%d-%H%M%S')
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, f'sync-{stamp}.json')
    nbw = None if args.plan_only else write_client()
    plan_only = args.plan_only or nbw is None
    run_held, held_ids = guard(runs, args.max_changes)
    journal, failed, held = [], [], []
    if not plan_only and not run_held:
        vrfid = {v['name']: v['id'] for v in nb.all('/api/ipam/vrfs/')}
        for r in runs:
            j, f_, h = apply_run(nbw, r, held_ids, vrfid)
            journal += j
            failed += f_
            held += h
    secs = int(time.time() - t0)
    m = summary(runs, journal, failed, held, run_held, plan_only, secs, path, socket.gethostname(), skipped,
                args.max_changes)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump({'generated': stamp, 'subject': m['subj'], 'journal': journal,
                   'runs': [{'firebox': r.name, 'file': r.f['path'], 'age_days': r.age, 'target': r.t.name,
                             'changes': r.ch} for r in runs], 'held': m['held'], 'failed': failed},
                  fh, indent=1, default=str)
    print(f'{m["subj"]}\nfull detail: {path}', file=sys.stderr)
    send_mail(m, runs, journal, stamp, args.no_mail)
    return 4 if failed else 5 if run_held and not plan_only else 0


def crash_report(tb):
    """Anything not handled above: say so by mail instead of failing silently."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import netbox_sync_report as r
        last = (tb.strip().splitlines() or ['?'])[-1][:120]
        subj = f'[Firebox sync] FAILED - crashed: {last}'
        host = socket.gethostname()
        secrets = set()
        for envf in (WRITE_ENV, '/etc/netbox-sync/token.env'):
            try:
                secrets |= {v for k, v in A.read_env(envf).items() if re.search('PASS|TOKEN|SECRET', k)}
            except OSError:
                pass
        tb = r.redact(tb, {x for x in secrets if x and len(x) >= 6})
        text = (f'fw_sync.py crashed on {host} before it finished; no report was produced.\n'
                f'Changes already written (if any) are in the newest /var/log/firebox-sync/sync-*.json only '
                f'if the run got that far.\n\n{tb}\njournalctl -u firebox-sync.service --no-pager\n')
        fg, bg, _ = r.TONES['bad']
        html = (f'<!doctype html><html><head><meta charset="utf-8">{r.RESET}</head><body style="background:{r.CANVAS}">'
                f'<table role="presentation" width="100%" style="background:{r.CANVAS}"><tr><td align="center" '
                f'style="padding:20px 10px"><table role="presentation" width="{r.WIDTH}" style="width:{r.WIDTH}px;'
                f'background:{r.CARD};border:1px solid {r.RULE}"><tr><td style="padding:18px 20px 22px">'
                f'<table role="presentation" width="100%">'
                + r._row(f'<div style="background:{bg};border-left:3px solid {fg};padding:11px 14px;'
                         f'font-family:{r.SANS}"><span style="font-size:15px;font-weight:700;color:{fg}">FAILED</span>'
                         f'<span style="font-size:14px;color:{r.INK}">&nbsp; &nbsp;crashed: {r._esc(last)}</span></div>')
                + r._row(r._note(f'fw_sync.py crashed on {host} before it finished. The next nightly run '
                                 'starts as usual.', 13))
                + r._section('Traceback') + r._row(r._block(tb.strip().splitlines()[-25:], 'bad'))
                + r._row(r._block(['journalctl -u firebox-sync.service --no-pager']))
                + '</table></td></tr></table></td></tr></table></body></html>')
        cfg = r.read_env()
        cfg.setdefault('MAIL_TO', 'netops@example.com')
        cfg.setdefault('MAIL_FROM', 'netbox-sync@example.com')
        if cfg.get('SMTP_URL'):
            st, out = r.send(cfg, r.compose(cfg, subj, text, html))
            print(f'crash report {"sent" if not st else f"NOT sent (curl {st}): {out}"}', file=sys.stderr)
    except Exception as e:                      # the crash mail must never hide the crash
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
