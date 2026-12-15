#!/usr/bin/env python3
"""Guard rails around netbox-sync.

netbox-sync is a good tool, but it is a diff engine pointed at a database
that also holds work no source system knows about (virtual chassis, VRFs with
link-local addresses, tunnel terminations, hand-built devices). Pruning is on. This takes a snapshot of the invariants that
must survive, runs the sync, snapshots again, and fails loudly if any of them
moved.

It is deliberately stdlib only - no pip install on the NetBox host beyond
netbox-sync's own requirements.

    netbox_sync_guard.py check                 # print the invariants, change nothing
    netbox_sync_guard.py baseline -o base.json # save them
    netbox_sync_guard.py verify -b base.json   # compare now against a baseline
    netbox_sync_guard.py run -- <sync cmd...>  # snapshot, run, snapshot, verify

Addresses allowed to lose their interface assignment are listed one per line
in /etc/netbox-sync/allow-unassign.txt (--allow-unassign to move it).

Exit codes: 0 all invariants held; 1 an invariant moved; 2 the sync itself
failed; 3 could not talk to NetBox.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

# Virtual machines that other syncs or people maintain (firewall appliances, for example): the guard
# fails the run if one of them changes role, loses an interface name or exists twice.
# GUARD_WATCHED_VMS in the environment (token.env), comma separated.
PRE_EXISTING_VMS = tuple(x.strip() for x in os.environ.get('GUARD_WATCHED_VMS', '').split(',') if x.strip())
LINK_LOCAL = re.compile(r'^169\.25[34]\.')
SYNC_TAG = 'netbox-synced'
ORPHAN_HINT = 'orphan'


def make_getter(base, token, insecure=False):
    """Return a callable that GETs a NetBox API path and returns parsed JSON."""
    import ssl
    ctx = ssl._create_unverified_context() if insecure else None

    def get(path):
        url = base.rstrip('/') + path
        req = urllib.request.Request(url, headers={
            'Authorization': f'Token {token}',
            'Accept': 'application/json',
        })
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            return json.load(r)

    return get


def paged(get, path, fields):
    sep = '&' if '?' in path else '?'
    url = f'{path}{sep}limit=500&fields={fields}'
    out = []
    while url:
        page = get(url)
        out.extend(page['results'])
        nxt = page.get('next')
        if not nxt:
            break
        # keep it relative so the base URL stays in one place
        url = nxt.split('/api', 1)[1]
        url = '/api' + url
    return out


def count(get, path):
    sep = '&' if '?' in path else '?'
    return get(f'{path}{sep}brief=1&limit=1')['count']


def nm(o):
    if not o:
        return None
    return o.get('name') or o.get('display')


def assigned_to(a):
    """'vNIC 1 (vm01)' for an address's interface, or the bare id."""
    o = a.get('assigned_object') or {}
    parent = o.get('virtual_machine') or o.get('device') or {}
    name = o.get('name') or f'{a.get("assigned_object_type")}#{a.get("assigned_object_id")}'
    return f'{name} ({nm(parent)})' if nm(parent) else name


def iface_key(a):
    return f'{a.get("assigned_object_type")}:{a.get("assigned_object_id")}'


def is_orphan(o):
    return any(ORPHAN_HINT in t['slug'].lower() for t in o.get('tags') or [])


def read_allowlist(path):
    """Addresses that may lose their assignment. One per line, # comments."""
    if not path:
        return set()
    try:
        with open(path, encoding='utf-8') as fh:
            return {l.split('#', 1)[0].strip() for l in fh} - {''}
    except FileNotFoundError:
        return set()


def snapshot(get):
    """Everything that must not move when a VM sync runs."""
    s = {}

    s['counts'] = {
        'devices': count(get, '/api/dcim/devices/'),
        'vms': count(get, '/api/virtualization/virtual-machines/'),
        'device_interfaces': count(get, '/api/dcim/interfaces/'),
        'vm_interfaces': count(get, '/api/virtualization/interfaces/'),
        'addresses': count(get, '/api/ipam/ip-addresses/'),
        'prefixes': count(get, '/api/ipam/prefixes/'),
        'vlans': count(get, '/api/ipam/vlans/'),
        'tunnels': count(get, '/api/vpn/tunnels/'),
        'terminations': count(get, '/api/vpn/tunnel-terminations/'),
        'virtual_chassis': count(get, '/api/dcim/virtual-chassis/'),
        'sites': count(get, '/api/dcim/sites/'),
    }

    # --- the invariant that would break an import, not just a record ---
    addrs = paged(get, '/api/ipam/ip-addresses/',
                  'id,address,vrf,assigned_object_type,assigned_object_id,'
                  'assigned_object,tags')
    s['link_local_in_global'] = sorted(
        a['address'] for a in addrs
        if LINK_LOCAL.match(a['address']) and not a.get('vrf'))

    # --- which interface each address hangs off ---
    # Keyed by NetBox id, because an address string is not unique across VRFs.
    # On 2026-10-15 the sync met four cluster addresses reported by two VMs
    # each, could not choose, and detached them from their interfaces - then
    # tagged them for deletion. Nothing else in the snapshot saw it.
    s['ip_assignments'] = {
        str(a['id']): {'address': a['address'], 'on': assigned_to(a),
                       'iface': iface_key(a), 'orphan': is_orphan(a)}
        for a in addrs if a.get('assigned_object_id')}

    vrfs = paged(get, '/api/ipam/vrfs/', 'id,name')
    prefixes = paged(get, '/api/ipam/prefixes/', 'id,prefix,vrf')
    s['vrfs'] = {}
    for v in vrfs:
        s['vrfs'][v['name']] = {
            'addresses': sum(1 for a in addrs
                             if a.get('vrf') and a['vrf']['name'] == v['name']),
            'prefixes': sum(1 for p in prefixes
                            if p.get('vrf') and p['vrf']['name'] == v['name']),
        }

    # --- virtual chassis: no source system knows these exist ---
    devs = paged(get, '/api/dcim/devices/',
                 'id,name,virtual_chassis,vc_position,vc_priority,role,tags')
    vcs = paged(get, '/api/dcim/virtual-chassis/', 'id,name,master,tags')
    s['chassis'] = {}
    for vc in vcs:
        members = sorted(
            f"{d['name']}@{d.get('vc_position')}/{d.get('vc_priority')}"
            for d in devs
            if d.get('virtual_chassis') and d['virtual_chassis']['id'] == vc['id'])
        s['chassis'][vc['name']] = {
            'master': nm(vc.get('master')),
            'members': members,
            'tags': sorted(t['slug'] for t in vc.get('tags') or []),
        }

    # --- devices the sync did not create must not disappear ---
    s['untagged_devices'] = sorted(
        d['name'] for d in devs
        if SYNC_TAG not in {t['slug'] for t in d.get('tags') or []})

    # --- the adopted FireboxV appliances: role and interface names ---
    vms = paged(get, '/api/virtualization/virtual-machines/',
                'id,name,role,cluster,tags')
    vmifs = paged(get, '/api/virtualization/interfaces/',
                  'id,name,virtual_machine,tags')

    # --- every interface, and whether it (or its parent) is on its way out ---
    # Lets check 0 tell a real removal from the duplicate-IP fault: an address
    # whose interface was deleted or orphaned went with its VM or NIC.
    dev_orphan = {d['id']: is_orphan(d) for d in devs}
    vm_orphan = {v['id']: is_orphan(v) for v in vms}
    difs = paged(get, '/api/dcim/interfaces/', 'id,device,tags')
    s['ifaces'] = {}
    for i in vmifs:
        parent = (i.get('virtual_machine') or {}).get('id')
        s['ifaces'][f'virtualization.vminterface:{i["id"]}'] = \
            is_orphan(i) or vm_orphan.get(parent, False)
    for i in difs:
        parent = (i.get('device') or {}).get('id')
        s['ifaces'][f'dcim.interface:{i["id"]}'] = \
            is_orphan(i) or dev_orphan.get(parent, False)
    # Key interfaces by VM id, not name: NetBox uniqueness is (cluster, name),
    # so name-keying merges two records that share a name. On 2026-10-13 that
    # hid a duplication - 93 + 9 interfaces reported as one VM with 102.
    s['watched_vms'] = {}
    s['watched_vm_duplicates'] = {}
    by_name = {}
    for v in vms:
        if v['name'] in PRE_EXISTING_VMS:
            by_name.setdefault(v['name'], []).append(v)
    for name, rows in by_name.items():
        if len(rows) > 1:
            s['watched_vm_duplicates'][name] = sorted(
                f'{nm(r.get("cluster")) or "-"}#{r["id"]}' for r in rows)
        v = sorted(rows, key=lambda r: r['id'])[0]
        s['watched_vms'][name] = {
            'role': nm(v.get('role')),
            'cluster': nm(v.get('cluster')),
            'id': v['id'],
            'interfaces': sorted(i['name'] for i in vmifs
                                 if (i.get('virtual_machine') or {}).get('id')
                                 == v['id']),
        }

    # --- how much the sync has claimed, and how much it wants to delete ---
    tags = paged(get, '/api/extras/tags/', 'id,name,slug')
    s['orphan_tags'] = sorted(t['slug'] for t in tags
                              if ORPHAN_HINT in t['slug'].lower())
    s['orphaned'] = {}
    for slug in s['orphan_tags']:
        s['orphaned'][slug] = {
            'devices': count(get, f'/api/dcim/devices/?tag={slug}'),
            'vms': count(get, f'/api/virtualization/virtual-machines/?tag={slug}'),
            'addresses': count(get, f'/api/ipam/ip-addresses/?tag={slug}'),
        }
    return s


def verify(before, after, max_orphans=10, max_new_objects=5000,
           allow_unassign=frozenset()):
    """Return a list of failures. Empty list means every invariant held."""
    bad = []

    # 0. an address must not come off a LIVE interface without a reason.
    #    Fails only when all of these hold - the 2026-10-15 cluster-IP fault:
    #      - the address was on an interface before and is on none now
    #        (detached, or deleted outright)
    #      - it was not already orphaned (orphaned ones are pruning's to delete)
    #      - its interface still exists and neither it nor its VM/device is
    #        orphaned (a removed VM or NIC takes its addresses with it)
    #      - the interface gained no other address this run (a re-IP)
    #    Moving to another interface is normal churn and is not checked.
    #    Baselines written before this check existed have no keys, so skip.
    if all(k in d for d in (before, after) for k in ('ip_assignments', 'ifaces')):
        def by_iface(snap):
            out = {}
            for i, a in snap['ip_assignments'].items():
                out.setdefault(a['iface'], set()).add(i)
            return out
        had, has = by_iface(before), by_iface(after)
        lost = []
        for i, b in before['ip_assignments'].items():
            if i in after['ip_assignments'] or b.get('orphan'):
                continue
            if b['address'] in allow_unassign or \
                    b['address'].split('/')[0] in allow_unassign:
                continue
            iface = b['iface']
            if iface not in after['ifaces'] or after['ifaces'][iface]:
                continue                  # VM / NIC removed in the source
            if has.get(iface, set()) - had.get(iface, set()):
                continue                  # re-IP: the interface got a new one
            lost.append(f'{b["address"]} (was on {b["on"]})')
        if lost:
            bad.append(f'{len(lost)} IP address(es) came off an interface that '
                       f'still exists, with nothing replacing them - usually one '
                       f'address reported by two VMs, such as a cluster IP. '
                       f'Pruning will delete them: '
                       f'{", ".join(sorted(lost)[:8])}'
                       + (f' and {len(lost) - 8} more' if len(lost) > 8 else ''))

    # 1. link-local must never appear in the global table
    leaked = set(after['link_local_in_global']) - set(before['link_local_in_global'])
    if leaked:
        bad.append(f'{len(leaked)} link-local address(es) are now in the global '
                   f'table, which ENFORCE_GLOBAL_UNIQUE will reject on the next '
                   f'import: {sorted(leaked)[:5]}')

    # 2. the VRFs must not shrink
    for name, b in before.get('vrfs', {}).items():
        a = after.get('vrfs', {}).get(name)
        if a is None:
            bad.append(f'VRF {name} has disappeared')
            continue
        for k in ('addresses', 'prefixes'):
            if a[k] < b[k]:
                bad.append(f'VRF {name}: {k} fell from {b[k]} to {a[k]}')

    # 3. virtual chassis are invisible to every source, so they must be identical
    for name, b in before.get('chassis', {}).items():
        a = after.get('chassis', {}).get(name)
        if a is None:
            bad.append(f'virtual chassis {name} has disappeared')
            continue
        if a['master'] != b['master']:
            bad.append(f'chassis {name}: master changed from {b["master"]} to {a["master"]}')
        if a['members'] != b['members']:
            bad.append(f'chassis {name}: membership changed from {b["members"]} to {a["members"]}')
        if a['tags'] != b['tags']:
            bad.append(f'chassis {name}: tags changed from {b["tags"]} to {a["tags"]}')

    # 4. devices the sync did not create must still be there
    lost = set(before.get('untagged_devices', [])) - set(after.get('untagged_devices', []))
    if lost:
        bad.append(f'{len(lost)} device(s) the sync did not create are gone or '
                   f'now tagged as synced: {sorted(lost)[:5]}')

    # 5. the adopted appliances keep their role and their Fireware interfaces
    for name, b in before.get('watched_vms', {}).items():
        a = after.get('watched_vms', {}).get(name)
        if a is None:
            bad.append(f'virtual machine {name} has disappeared')
            continue
        if a['role'] != b['role']:
            bad.append(f'{name}: role changed from {b["role"]} to {a["role"]}')
        missing = set(b['interfaces']) - set(a['interfaces'])
        if missing:
            bad.append(f'{name}: {len(missing)} interface name(s) were renamed or '
                       f'removed, which detaches anything pointing at them: '
                       f'{sorted(missing)[:6]}')

    # 5b. a watched appliance must exist exactly ONCE. When every match route
    #     misses, the sync creates a sibling instead of adopting.
    for name, where in after.get('watched_vm_duplicates', {}).items():
        if name not in before.get('watched_vm_duplicates', {}):
            bad.append(f'{name} now exists {len(where)} times '
                       f'({", ".join(where)}) - the sync created a duplicate '
                       f'instead of adopting the existing record')

    # 6. tunnel terminations hang off those interface names
    for k in ('terminations', 'tunnels'):
        if after['counts'][k] < before['counts'][k]:
            bad.append(f'{k} fell from {before["counts"][k]} to {after["counts"][k]}')

    # 7. a mass orphaning means a filter or a credential broke, not that the
    #    estate vanished overnight
    for slug, a in after.get('orphaned', {}).items():
        total = sum(a.values())
        b = before.get('orphaned', {}).get(slug, {})
        was = sum(b.values()) if b else 0
        # the failure is a mass orphaning in ONE run. Testing the total
        # instead would nag on every run once the estate crossed the ceiling,
        # and a warning that fires every night is a warning nobody reads.
        if total - was > max_orphans:
            bad.append(f'the "{slug}" tag went from {was} to {total} object(s) in '
                       f'one run, more than the {max_orphans} allowed - pruning '
                       f'will delete these, so check the source filters and '
                       f'credentials before the delay expires')

    # 8. a runaway creation is as bad as a runaway deletion
    grew = sum(max(0, after['counts'][k] - before['counts'][k])
               for k in before['counts'])
    if grew > max_new_objects:
        bad.append(f'{grew} objects were created in one run, above the ceiling of '
                   f'{max_new_objects}')

    return bad


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('mode', choices=('check', 'baseline', 'verify', 'run'))
    p.add_argument('-u', '--url', default=os.environ.get('NETBOX_URL',
                                                         'https://netbox.example.com'))
    p.add_argument('-t', '--token', default=os.environ.get('NETBOX_TOKEN'))
    p.add_argument('-o', '--out', help='baseline: where to write the snapshot')
    p.add_argument('-b', '--base', help='verify: the snapshot to compare against')
    p.add_argument('-k', '--insecure', action='store_true',
                   help='skip TLS verification (do not use in service)')
    p.add_argument('--max-orphans', type=int, default=10)
    p.add_argument('--max-new-objects', type=int, default=5000)
    p.add_argument('--allow-unassign', metavar='FILE',
                   default='/etc/netbox-sync/allow-unassign.txt',
                   help='addresses allowed to lose their interface, one per '
                        'line (missing file = none)')
    if argv is None:
        argv = list(sys.argv[1:])
    _i = argv.index('--') if '--' in argv else len(argv)
    a = p.parse_args(argv[:_i])
    a.cmd = argv[_i + 1:]

    if not a.token:
        print('no NetBox token: set NETBOX_TOKEN or pass --token', file=sys.stderr)
        return 3
    get = make_getter(a.url, a.token, a.insecure)

    try:
        before = snapshot(get)
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError) as e:
        print(f'cannot read NetBox: {e}', file=sys.stderr)
        return 3

    if a.mode == 'check':
        print(json.dumps(before, indent=1, sort_keys=True))
        return 0

    if a.mode == 'baseline':
        out = a.out or 'netbox-baseline.json'
        with open(out, 'w', encoding='utf-8') as fh:
            json.dump(before, fh, indent=1, sort_keys=True)
        print(f'baseline written to {out}')
        return 0

    if a.mode == 'verify':
        if not a.base:
            print('verify needs --base', file=sys.stderr)
            return 3
        with open(a.base, encoding='utf-8') as fh:
            base = json.load(fh)
        bad = verify(base, before, a.max_orphans, a.max_new_objects,
                     read_allowlist(a.allow_unassign))
    else:  # run
        cmd = list(a.cmd)
        if cmd and cmd[0].startswith('-'):
            print('run: guard flags must come before --', file=sys.stderr)
            return 3
        if not cmd:
            print('run needs -- followed by the sync command', file=sys.stderr)
            return 3
        rc = subprocess.call(cmd)
        if rc != 0:
            print(f'the sync command exited {rc}; not applying the invariant '
                  f'checks, because a partial run says nothing useful',
                  file=sys.stderr)
            return 2
        try:
            after = snapshot(get)
        except (urllib.error.URLError, urllib.error.HTTPError, KeyError) as e:
            print(f'cannot read NetBox after the sync: {e}', file=sys.stderr)
            return 3
        bad = verify(before, after, a.max_orphans, a.max_new_objects,
                     read_allowlist(a.allow_unassign))

    if bad:
        print(f'{len(bad)} invariant(s) moved:', file=sys.stderr)
        for b in bad:
            print(f'  FAIL: {b}', file=sys.stderr)
        return 1
    print('all invariants held')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
