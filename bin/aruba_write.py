#!/usr/bin/env python3
"""Aruba switches -> NetBox, phase 2: write mode (used by aruba_sync.py sync / undo).

Plans and applies the changes that make NetBox match what each switch reports,
for the four areas approved on 2026-10-21: ports, transceivers, inventory and
stacks, and interface IPs. Rules that keep it safe:

  * Only units read from the switch itself are written. Central data is never
    written (it lacks descriptions, LAG members, prefix lengths, transceivers).
  * Nothing is ever deleted. Interfaces, IPs, transceivers or devices that are in
    NetBox but not on the switch are reported, never removed.
  * An empty switch description never overwrites NetBox's.
  * Changes are written with a dedicated NetBox user (svc-aruba-sync), token in
    /etc/netbox-sync/aruba-netbox.env, so the changelog shows who did what.
  * A guard holds the whole run (writes nothing) above a change limit, and holds
    serial changes above a smaller one: mass changes mean a mapping problem, not
    a real change in the network.
  * Every applied change is journalled with its before value in
    /var/log/aruba-sync/sync-<stamp>.json, and 'aruba_sync.py undo <file>'
    reverts the run (dry run unless --apply).
"""
from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

WRITE_ENV = '/etc/netbox-sync/aruba-netbox.env'
MAX_CHANGES = 40            # whole run held above this many changes
MAX_SERIALS = 2             # serial (unit replacement) changes held above this many
TAG = 'aruba-sync'          # description marker on objects this tool creates
XCVR_RE = re.compile(r'sfp|qsfp|xcvr|transceiver|optic', re.I)


def norm(name):
    return re.sub(r'\s+', '', str(name or '')).lower()


class NetBoxWriter:
    """Read/write NetBox client. Errors come back as (status, body), never raise."""

    def __init__(self, url, token):
        self.url, self.token = url.rstrip('/'), token

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={
            'Authorization': f'Token {self.token}', 'Accept': 'application/json',
            'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read().decode('utf-8', 'replace')
                return r.status, (json.loads(raw) if raw.strip() else None)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode('utf-8', 'replace')[:400]
        except (urllib.error.URLError, OSError) as e:
            return 0, str(e)

    def get(self, path):
        st, body = self.call('GET', path)
        return body if st == 200 else None

    def all(self, path):
        sep = '&' if '?' in path else '?'
        url, out = f'{path}{sep}limit=1000', []
        while url:
            page = self.get(url)
            if not page:
                break
            out += page['results']
            nxt = page.get('next')
            url = ('/api' + nxt.split('/api', 1)[1]) if nxt else None
        return out


# =============================================================================
# planning
# =============================================================================
def _change(area, unit, obj, op, path, sets, before, text, oid=None, extra=None):
    return dict({'area': area, 'unit': unit, 'obj': obj, 'op': op, 'path': path, 'id': oid,
                 'set': sets, 'before': before, 'text': text}, **(extra or {}))


def _hold(area, unit, text):
    return {'area': area, 'unit': unit, 'text': text}


class Context:
    """NetBox lookups the planner needs beyond what aruba_sync already loaded."""

    def __init__(self, nb, nbdata):
        self.nb, self.nbdata = nb, nbdata
        self.vrfs = {norm(v['name']): v for v in nb.all('/api/ipam/vrfs/')}
        self.manufacturers = {norm(m['name']): m for m in nb.all('/api/dcim/manufacturers/')}
        self._ip_cache = {}
        inv = nbdata.get('inventory', [])
        self.xcvr = [x for x in inv if XCVR_RE.search(
            f'{x.get("name")} {x.get("part_id")} {(x.get("role") or {}).get("name", "")}')]
        self.role = Counter((x.get('role') or {}).get('id') for x in self.xcvr
                            if x.get('role')).most_common(1)
        self.role = self.role[0][0] if self.role else None
        self.template = self._name_template()

    def _name_template(self):
        """How the manual import named transceiver items, e.g. 'SFP {port}'."""
        ifname = {i['id']: i['name'] for i in self.nbdata['interfaces']}
        seen = Counter()
        for x in self.xcvr:
            port = ifname.get(x.get('component_id')) if x.get('component_type') == 'dcim.interface' else None
            if port and port in (x.get('name') or ''):
                seen[x['name'].replace(port, '{port}')] += 1
        return seen.most_common(1)[0][0] if seen else 'SFP {port}'

    def ips_at(self, addr):
        host = addr.split('/')[0]
        if host not in self._ip_cache:
            self._ip_cache[host] = [a for a in self.nb.all(
                f'/api/ipam/ip-addresses/?address={urllib.parse.quote(host)}')
                if a['address'].split('/')[0] == host]
        return self._ip_cache[host]

    def manufacturer(self, vendor, part):
        """The manufacturer existing items with this part use, else one named like the vendor."""
        for x in self.xcvr:
            if part and norm(x.get('part_id')) == norm(part) and x.get('manufacturer'):
                return x['manufacturer']['id']
        v = norm(vendor)
        for k, m in self.manufacturers.items():
            if v and (k == v or k.startswith(v) or v.startswith(k)):
                return m['id']
        return None


def site_vlans(nbdata, site_id):
    gids = {g['id'] for g in nbdata['vlan_groups']
            if g.get('scope_type') == 'dcim.site' and g.get('scope_id') == site_id}
    return {v['vid']: v for v in nbdata['vlans']
            if (v.get('group') or {}).get('id') in gids or (v.get('site') or {}).get('id') == site_id}


def plan_unit(nu, u, ctx, idx):
    """(changes, holds) for one NetBox unit and the switch's own view of it."""
    changes, holds = [], []
    if u.get('source') != 'switch':
        return changes, holds
    label, devs = nu['label'], nu['devices']
    nb_if = {}
    for d in devs:
        nb_if.update(idx['if_by_dev'][d['id']])
    svl = site_vlans(ctx.nbdata, (nu['site'] or {}).get('id'))
    by_pos = {d.get('vc_position'): d for d in devs}

    # -- inventory and stacks --------------------------------------------------
    fw = u.get('firmware')
    for d in devs:
        cf = d.get('custom_fields') or {}
        key = next((k for k in ('software_version', 'firmware', 'firmware_version', 'os_version')
                    if cf.get(k)), None)        # only a value someone already keeps there
        if key and fw and str(cf.get(key) or '') != str(fw):
            changes.append(_change('inventory', label, 'dcim.device', 'update', f'/api/dcim/devices/{d["id"]}/',
                                   {'custom_fields': {key: fw}}, {'custom_fields': {key: cf.get(key)}},
                                   f'{d["name"]}: firmware {cf.get(key) or "none"} -> {fw}', d['id']))
    serial_by_dev = {}
    if len(devs) == 1 and not nu.get('vc'):
        sw = sorted(s for s in u['serials'] if s)
        if len(sw) == 1:
            serial_by_dev[devs[0]['id']] = (devs[0], sw[0])
        elif len(sw) > 1:
            holds.append(_hold('inventory', label, f'{label}: {len(sw)} serials on a standalone switch; not written'))
    else:
        for n, m in sorted(u['members'].items()):
            d = by_pos.get(n)
            if not m.get('serial'):
                continue
            if not d:
                holds.append(_hold('stacks', label, f'{label}: member {n} ({m["serial"]}) has no device at '
                                                      f'virtual chassis position {n} in NetBox; not written'))
                continue
            serial_by_dev[d['id']] = (d, m['serial'])
    for d, s in serial_by_dev.values():
        if norm(d.get('serial')) != norm(s):
            changes.append(_change('inventory', label, 'dcim.device', 'update', f'/api/dcim/devices/{d["id"]}/',
                                   {'serial': s}, {'serial': d.get('serial') or ''},
                                   f'{d["name"]}: serial {d.get("serial") or "none"} -> {s}'
                                   + (' (unit replaced?)' if d.get('serial') else ''), d['id'],
                                   {'serial_change': bool(d.get('serial')),
                                    'journal': f'Serial changed from {d.get("serial") or "none"} to {s} '
                                               f'(read from the switch by aruba-sync).'}))

    # -- ports -------------------------------------------------------------------
    for key, cp in sorted(u['ports'].items()):
        ni = nb_if.get(key)
        if not ni or key == 'mgmt':
            continue
        where = f'{label} {ni["name"]}'
        sets, before, why = {}, {}, []
        if cp.get('description') and (ni.get('description') or '') != cp['description']:
            sets['description'], before['description'] = cp['description'], ni.get('description') or ''
            why.append(f'description "{cp["description"]}"')
        if cp.get('enabled') is not None and ni.get('enabled') != cp['enabled']:
            sets['enabled'], before['enabled'] = cp['enabled'], ni.get('enabled')
            why.append('enabled' if cp['enabled'] else 'disabled')
        if cp.get('mtu') and ni.get('mtu') and ni['mtu'] != cp['mtu']:
            sets['mtu'], before['mtu'] = cp['mtu'], ni['mtu']
            why.append(f'MTU {cp["mtu"]}')
        nb_lag = (ni.get('lag') or {})
        if norm(cp.get('lag')) != norm(nb_lag.get('name')):
            if cp.get('lag'):
                lag = nb_if.get(norm(cp['lag']))
                if lag:
                    sets['lag'], before['lag'] = lag['id'], nb_lag.get('id')
                    why.append(f'LAG {lag["name"]}')
                else:
                    holds.append(_hold('ports', label, f'{where}: in {cp["lag"]} on the switch, '
                                                        f'{cp["lag"]} is not in NetBox; LAG not written'))
            else:
                sets['lag'], before['lag'] = None, nb_lag.get('id')
                why.append('no LAG')
        if not cp.get('lag') and cp.get('mode'):
            v_sets, v_before, v_why, v_hold = _vlan_change(cp, ni, svl)
            if v_hold:
                holds.append(_hold('ports', label, f'{where}: {v_hold}; VLANs not written'))
            else:
                sets.update(v_sets)
                before.update(v_before)
                why += v_why
        if sets:
            changes.append(_change('ports', label, 'dcim.interface', 'update', f'/api/dcim/interfaces/{ni["id"]}/',
                                   sets, before, f'{where}: ' + ', '.join(why), ni['id']))

    # -- interface IPs (IPv4 only, never removed) ---------------------------------
    for key, cp in sorted(u['ports'].items()):
        ni = nb_if.get(key)
        if not ni or key == 'mgmt' or not cp.get('ips'):
            continue
        have = idx['ips_by_if'].get(ni['id'], set())
        for addr in sorted(cp['ips']):
            if ':' in addr or addr in have:
                continue
            host = addr.split('/')[0]
            if nu.get('ip') and host == nu['ip']:
                continue                        # the address we log in to: managed with the primary IP
            where = f'{label} {ni["name"]}'
            vrf_name = cp.get('vrf')
            vrf = None
            if vrf_name and norm(vrf_name) != 'default':
                vrf = ctx.vrfs.get(norm(vrf_name))
                if not vrf:
                    holds.append(_hold('ips', label, f'{where}: {addr} is in VRF {vrf_name} on the switch, '
                                                      f'no such VRF in NetBox; not written'))
                    continue
            same_vrf = [a for a in ctx.ips_at(addr)
                        if ((a.get('vrf') or {}).get('id')) == (vrf['id'] if vrf else None)]
            mine = [a for a in same_vrf if a.get('assigned_object_type') == 'dcim.interface'
                    and a.get('assigned_object_id') == ni['id']]
            free = [a for a in same_vrf if not a.get('assigned_object_id')]
            if mine:                            # same host, different prefix length
                a = mine[0]
                changes.append(_change('ips', label, 'ipam.ipaddress', 'update', f'/api/ipam/ip-addresses/{a["id"]}/',
                                       {'address': addr}, {'address': a['address']},
                                       f'{where}: {a["address"]} -> {addr}', a['id']))
            elif free and len(same_vrf) == len(free) == 1:
                a = free[0]
                changes.append(_change('ips', label, 'ipam.ipaddress', 'update', f'/api/ipam/ip-addresses/{a["id"]}/',
                                       {'address': addr, 'assigned_object_type': 'dcim.interface',
                                        'assigned_object_id': ni['id']},
                                       {'address': a['address'], 'assigned_object_type': None,
                                        'assigned_object_id': None},
                                       f'{where}: assign existing {a["address"]} as {addr}', a['id']))
            elif same_vrf:
                owners = ', '.join(sorted({str((a.get('assigned_object') or {}).get('device', {}).get('name')
                                               or (a.get('assigned_object') or {}).get('virtual_machine', {}).get('name')
                                               or 'unassigned') for a in same_vrf}))
                holds.append(_hold('ips', label, f'{where}: {addr} is on the switch but already in NetBox on '
                                                  f'{owners}; not written'))
            else:
                body = {'address': addr, 'status': 'active', 'assigned_object_type': 'dcim.interface',
                        'assigned_object_id': ni['id'], 'description': f'{ni["name"]} ({TAG})'}
                if vrf:
                    body['vrf'] = vrf['id']
                changes.append(_change('ips', label, 'ipam.ipaddress', 'create', '/api/ipam/ip-addresses/',
                                       body, None, f'{where}: new {addr}'
                                       + (f' (VRF {vrf["name"]})' if vrf else '')))

    # -- transceivers (inventory items, by serial; never removed) -----------------
    if u.get('transceivers'):
        inv = [x for d in devs for x in idx['inv_by_dev'][d['id']]]
        by_serial = {}
        for x in inv:
            if x.get('serial'):
                by_serial.setdefault(norm(x['serial']), []).append(x)
        # a DAC cable (VSF links, uplinks) is one part: both ends report the same serial
        ends = Counter(norm(t.get('serial')) for t in u['transceivers'].values() if t.get('serial'))
        for key, t in sorted(u['transceivers'].items()):
            if not t.get('serial'):
                continue
            port = t['port']
            ni = nb_if.get(norm(port))
            pos = int(port.split('/')[0]) if re.match(r'^\d+/', port) else None
            dev = (by_pos.get(pos) if len(devs) > 1 else devs[0]) if pos or len(devs) == 1 else None
            if ni:
                dev = next((d for d in devs if d['id'] == ni['device']['id']), dev)
            if not dev or not ni:
                holds.append(_hold('transceivers', label, f'{label} {port}: transceiver {t["serial"]}, '
                                                          f'port not in NetBox; not written'))
                continue
            part = t.get('product') or t.get('part') or ''
            items = by_serial.get(norm(t['serial']), [])
            here = [i for i in items if i.get('component_type') == 'dcim.interface'
                    and i.get('component_id') == ni['id']]
            if here:
                x = here[0]                     # already on this port: only the part can differ
            elif len(items) == 1 and ends[norm(t['serial'])] == 1:
                x = items[0]                    # one item, one end: a real move
            elif items:
                continue                        # e.g. a DAC with an item per end, linked elsewhere
            else:
                x = None
            if x:
                sets, before, why = {}, {}, []
                linked = x.get('component_type') == 'dcim.interface' and x.get('component_id')
                if linked and x['component_id'] != ni['id']:
                    # only a move NetBox can see: the item is linked to another port
                    sets.update(component_type='dcim.interface', component_id=ni['id'])
                    before.update(component_type=x.get('component_type'), component_id=x.get('component_id'))
                    if (x.get('device') or {}).get('id') != dev['id']:
                        sets['device'], before['device'] = dev['id'], (x.get('device') or {}).get('id')
                    new_name = ctx.template.replace('{port}', ni['name'])
                    if x.get('name') != new_name:
                        sets['name'], before['name'] = new_name, x.get('name')
                    why.append(f'moved to {ni["name"]}')
                if t.get('hpe_part') and t.get('product') and x.get('part_id') \
                        and norm(x['part_id']) not in t.get('parts', set()) | {norm(t['product'])}:
                    sets['part_id'], before['part_id'] = t['product'], x['part_id']
                    why.append(f'part {t["product"]}')
                if sets:
                    changes.append(_change('transceivers', label, 'dcim.inventoryitem', 'update',
                                           f'/api/dcim/inventory-items/{x["id"]}/', sets, before,
                                           f'{label} {port}: {t["serial"]} ' + ', '.join(why or ['updated']), x['id']))
            else:
                body = {'device': dev['id'], 'name': ctx.template.replace('{port}', ni['name']),
                        'component_type': 'dcim.interface', 'component_id': ni['id'],
                        'serial': t['serial'], 'part_id': part, 'discovered': True,
                        'description': f'{t.get("vendor") or ""} {t.get("part") or ""} ({TAG})'.strip()}
                m = ctx.manufacturer(t.get('vendor'), part)
                if m:
                    body['manufacturer'] = m
                if ctx.role:
                    body['role'] = ctx.role
                changes.append(_change('transceivers', label, 'dcim.inventoryitem', 'create',
                                       '/api/dcim/inventory-items/', body, None,
                                       f'{label} {port}: new transceiver {t.get("vendor")} {part} {t["serial"]}'))
    return changes, holds


def _vlan_change(cp, ni, svl):
    """Mode and VLAN fields to set on one interface, or a reason not to.

    Mirrors compare_unit in aruba_sync exactly, so a clean shadow run plans
    nothing: a default VLAN 1 access port is not modelled; a native VLAN 1 with
    no untagged VLAN in NetBox is fine; NetBox's tagged list may also hold the
    native VLAN.
    """
    nb_mode = (ni.get('mode') or {}).get('value')
    nb_u = (ni.get('untagged_vlan') or {}).get('vid')
    nb_u_id = (ni.get('untagged_vlan') or {}).get('id')
    nb_t = {v['vid'] for v in ni.get('tagged_vlans') or []}
    nb_t_ids = sorted(v['id'] for v in ni.get('tagged_vlans') or [])
    cu = cp.get('untagged')
    if cp['mode'] == 'access' and cu == 1 and not nb_mode:
        return {}, {}, [], None                 # default VLAN 1 access port, not modelled
    sets, before, why = {}, {}, []
    mode_changes = nb_mode != cp['mode']
    if mode_changes:
        sets['mode'], before['mode'] = cp['mode'], nb_mode
        why.append(f'mode {cp["mode"]}')
    if cu and nb_u != cu and not (cu == 1 and not nb_u):
        if cu == 1 and 1 not in svl:
            want = None                         # VLAN 1 is not modelled at this site
        elif cu in svl:
            want = svl[cu]['id']
        else:
            return {}, {}, [], f'untagged VLAN {cu} is not in NetBox for this site'
        if want != nb_u_id:
            sets['untagged_vlan'], before['untagged_vlan'] = want, nb_u_id
            why.append(f'untagged {cu}')
    if cp['mode'] == 'tagged' and cp.get('tagged') is not None and (mode_changes or nb_mode == 'tagged'):
        want_t = set(cp['tagged'])
        if want_t - nb_t or (nb_t - want_t - ({cu} if cu else set())):
            missing = sorted(v for v in want_t if v not in svl)
            if missing:
                return {}, {}, [], f'tagged VLAN {", ".join(map(str, missing[:8]))} not in NetBox for this site'
            sets['tagged_vlans'] = sorted(svl[v]['id'] for v in want_t)
            before['tagged_vlans'] = nb_t_ids
            why.append(f'tagged VLANs {len(want_t)}')
    elif nb_t_ids and cp['mode'] in ('access', 'tagged-all') and mode_changes:
        sets['tagged_vlans'], before['tagged_vlans'] = [], nb_t_ids
    return sets, before, why, None


def guard(changes, max_changes=MAX_CHANGES, max_serials=MAX_SERIALS):
    """(changes to apply, holds, reason the run is held or None)."""
    if len(changes) > max_changes:
        return [], [_hold(c['area'], c['unit'], c['text']) for c in changes], \
            f'{len(changes)} changes is above the limit of {max_changes}; nothing was written'
    serial = [c for c in changes if c.get('serial_change')]
    if len(serial) > max_serials:
        keep = [c for c in changes if not c.get('serial_change')]
        return keep, [_hold(c['area'], c['unit'], c['text'] + ' (held: too many serial changes in one run)')
                      for c in serial], None
    return changes, [], None


# =============================================================================
# applying and undoing
# =============================================================================
def apply(nbw, changes):
    """Write each change; returns the journal (one entry per change, with the result)."""
    out = []
    for c in changes:
        body = c['set']
        st, res = nbw.call('PATCH' if c['op'] == 'update' else 'POST', c['path'], body)
        ok = st in (200, 201)
        e = dict(c, status=st, ok=ok)
        if ok and c['op'] == 'create':
            e['id'] = res.get('id')
            e['path'] = c['path'] + f'{res.get("id")}/'
        if not ok:
            e['error'] = str(res)[:300]
        if ok and c.get('journal'):
            nbw.call('POST', '/api/extras/journal-entries/', {
                'assigned_object_type': c['obj'], 'assigned_object_id': c['id'],
                'kind': 'warning', 'comments': c['journal']})
        out.append(e)
    return out


def _same(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        return all(_same(a.get(k), b.get(k)) for k in a)
    if isinstance(b, dict) and not isinstance(a, dict):
        b = b.get('id', b.get('value', b))
    if isinstance(b, list):
        b = sorted(x.get('id', x) if isinstance(x, dict) else x for x in b)
        a = sorted(a or [])
    return a == b or (a in (None, '') and b in (None, ''))


def undo(nbw, journal, do_apply=False):
    """Revert a run, newest change first. Skips anything changed again since."""
    lines = []
    for e in reversed([x for x in journal if x.get('ok')]):
        cur = nbw.get(e['path'])
        if cur is None:
            lines.append(f'skip  {e["text"]}: object no longer exists')
            continue
        if e['op'] == 'create':
            if do_apply:
                st, res = nbw.call('DELETE', e['path'])
                lines.append(f'{"done" if st == 204 else f"FAIL {st}"}  delete {e["text"]}')
            else:
                lines.append(f'would delete  {e["text"]}')
            continue
        if not all(_same(v, cur.get(k)) for k, v in e['set'].items()):
            lines.append(f'skip  {e["text"]}: changed again since this run')
            continue
        if do_apply:
            st, res = nbw.call('PATCH', e['path'], e['before'])
            lines.append(f'{"done" if st == 200 else f"FAIL {st} {str(res)[:120]}"}  revert {e["text"]}')
        else:
            lines.append(f'would revert  {e["text"]}  ({json.dumps(e["before"])})')
    return lines
