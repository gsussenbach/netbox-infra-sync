#!/usr/bin/env python3
"""BOVPN tunnels for fw_sync.py: every BOVPN gateway in a Firebox config gets its NetBox tunnel.

Built the way the existing (imported) tunnels are, so nothing has to be imported by hand:

  tunnel        name = the BOVPN gateway name, encapsulation ipsec-tunnel, status active / disabled
                (gateway enabled), description
                "peer <public IP>; routed BOVPN on bvpnN (<tunnel IP>); remote nets: <VPN routes>"
                (policy-based gateways, no virtual interface: "peer <public IP>")
  Firebox end   termination on the bvpn interface, role peer, outside IP = the Firebox's own IP on the
                gateway's local interface (policy-based: on that interface itself, when it is free -
                NetBox lets an interface terminate one tunnel)
  crypto        Profile-<name> (esp) -> IKEv1-/IKEv2-<name> with IKE-<name>-<enc>-<hash>-dh<g> proposals,
                IPSEC-<name> (PFS group) with the Fireware phase 2 proposals (shared, by Fireware name).
                Pre-shared keys are never read into NetBox.

Existing tunnels: the crypto (IKE version, phase 1 proposals and lifetime, phase 2 proposals, PFS group) is
kept current from the config; on a tunnel between two of our Fireboxes one end does that (the one the
profile is named after, else the hub). Replaced proposals are left in NetBox, never deleted.
Status and description are kept current, only on tunnels whose single Firebox end is
this Firebox and whose description is in the standard single-peer form (dual-WAN and hand-written
descriptions are left alone). Tunnels between two of our Fireboxes (hub / spoke) are left as they are;
a new gateway whose peer is one of our Fireboxes joins that Firebox's tunnel as a second end.
Nothing is ever deleted: a tunnel whose gateway is gone from the config is reported.
"""
import ipaddress, re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

import aruba_write as W

IKE_ENC = {'7': 'aes'}                                   # Fireware phase 1 encryp-algm (others: held, code shown)
IKE_HASH = {'1': 'md5', '2': 'sha1', '4': 'sha256', '5': 'sha384', '6': 'sha512'}
ESP_ENC = {'12': 'aes'}
ESP_HASH = {'1': 'md5', '2': 'sha1', '5': 'sha256', '6': 'sha384', '7': 'sha512'}
DESC_MAX = 200
CHECK = {'ok': 0, 'bad': [], 'none': 0}                  # crypto mapping check against the existing tunnels
DESC_RE = re.compile(r'^peer (\S+); routed BOVPN on (bvpn\d+)(?: \(([^)]*)\))?(?:; remote nets: (.*))?$')
LABEL = {('tunnel', 'create'): 'tunnels to create', ('tunnel', 'update'): 'tunnels to update',
         ('tunnel', 'assign'): 'tunnel ends to add', ('tunnel', 'report'): 'tunnels (report)'}
WLABEL = {('vpn.tunnel', 'create'): 'tunnels created', ('vpn.tunnel', 'update'): 'tunnels updated',
          ('vpn.ikepolicy', 'update'): 'tunnel phase 1 updated', ('vpn.ipsecpolicy', 'update'): 'tunnel phase 2 updated',
          ('vpn.ikeproposal', 'update'): 'IKE proposals updated',
          ('vpn.tunneltermination', 'create'): 'tunnel ends created',
          ('vpn.ipsecprofile', 'create'): 'IPsec profiles created', ('vpn.ikepolicy', 'create'): 'IKE policies created',
          ('vpn.ipsecpolicy', 'create'): 'IPsec policies created', ('vpn.ikeproposal', 'create'): 'IKE proposals created',
          ('vpn.ipsecproposal', 'create'): 'IPsec proposals created'}


def host(a):
    return (a or '').split('/')[0]


def bits(v):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n * 8 if 0 < n <= 32 else n


def is_peer(p):
    """A BOVPN peer is an IP address or a DNS name; 'Any' (Mobile VPN gateways) is not."""
    try:
        ipaddress.ip_address(p)
        return True
    except ValueError:
        return bool(re.fullmatch(r'[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+', p))


def labels(names_):
    """Algorithm part of IKE proposal names ('aes256-sha256-dh14'); None when a name has none."""
    out = set()
    for n in names_:
        m = re.search(r'(aes\d+-[a-z0-9]+-dh\d+)$', n)
        if not m:
            return None
        out.add(m.group(1))
    return out


def tagged_azure(o):
    return any((g.get('slug') if isinstance(g, dict) else g) == 'azure-sync' for g in o.get('tags') or [])


# ---------------------------------------------------------------- NetBox VPN state (loaded once per run)
def load_vpn(nb):
    v = {'tunnels': {t['name']: t for t in nb.all('/api/vpn/tunnels/')}, 'by_obj': {}, 'by_tunnel': defaultdict(list)}
    for x in nb.all('/api/vpn/tunnel-terminations/'):
        v['by_obj'][(x['termination_type'], x['termination_id'])] = x
        v['by_tunnel'][x['tunnel']['id']].append(x)
    for key, path in (('ike_props', 'ike-proposals'), ('ike_pols', 'ike-policies'), ('ips_props', 'ipsec-proposals'),
                      ('ips_pols', 'ipsec-policies'), ('profiles', 'ipsec-profiles')):
        v[key] = {o['name']: o for o in nb.all(f'/api/vpn/{path}/')}
    return v


# ---------------------------------------------------------------- config
def parse_vpn(path, fw):
    """BOVPN gateways of one config, grouped by gateway name (failover endpoints 'name*1' merged)."""
    r = ET.parse(path).getroot()
    ike_act = {e.findtext('name'): e for e in r.iter('ike-action') if e.findtext('name')}
    ips_act = {e.findtext('ike-policy-group'): e for e in r.iter('ipsec-action') if e.findtext('ike-policy-group')}
    ips_prop = {e.findtext('name'): e for e in r.iter('ipsec-proposal') if e.findtext('name')}
    routes = defaultdict(list)
    for e in r.iter('vpn-route-entry'):
        try:
            net = ipaddress.ip_network(f'{e.findtext("dest-address")}/{e.findtext("mask")}', strict=False)
            routes[e.findtext('ike-policy-group')].append(str(net))
        except ValueError:
            pass
    dev_of = {(i.get('name') or '').strip(): i['dev'] for i in fw['interfaces'] if i.get('dev')}
    out = {}
    for g in r.findall('ike-policy-list/ike-policy'):
        name = g.findtext('name') or ''
        base = re.sub(r'\*\d+$', '', name)
        v = g.find('virtual-if')
        gw = out.setdefault(base, {'name': base, 'dev': None, 'local': '', 'enabled': False, 'peers': [],
                                   'local_if': [], 'local_id': '', 'v2': False, 'unknown': [], 'ike': [],
                                   'mode': None, 'pfs': None, 'props': [], 'nets': routes.get(base, [])})
        if v is not None and v.findtext('if-dev-name') and not gw['dev']:
            gw['dev'], gw['local'] = v.findtext('if-dev-name'), (v.findtext('local-ip') or '').strip()
        gw['enabled'] = gw['enabled'] or g.findtext('enabled') == '1'
        p = (g.findtext('peer-addr') or '').strip()
        if p and not is_peer(p):
            p = ''                                           # 'Any': Mobile VPN (WG IKEv2 MVPN ...), not a BOVPN
        if p and p not in gw['peers']:
            gw['peers'].append(p)
        lif = dev_of.get((g.findtext('local-cert/local-if') or '').strip())
        if lif and lif not in gw['local_if']:
            gw['local_if'].append(lif)
        if g.findtext('local-cert/local-id-type') == '1' and not gw['local_id']:
            gw['local_id'] = (g.findtext('local-cert/local-id-data') or '').strip()
        if name != base and gw['ike']:
            continue                                         # failover endpoint: same phase 1 / 2
        gw['v2'] = (g.findtext('version') or '') == '2'
        a = ike_act.get(g.findtext('ike-action') or '')
        if a is not None:
            gw['mode'] = a.findtext('mode')
            for m in a.findall('ike-transform/member'):
                enc, kl = IKE_ENC.get(m.findtext('encryp-algm')), bits(m.findtext('encryp-key-len'))
                hsh = IKE_HASH.get(m.findtext('auth-algm'))
                if not enc or not hsh or kl not in (128, 192, 256):
                    gw['unknown'].append(f'phase 1 encryp-algm {m.findtext("encryp-algm")} / key {kl} / '
                                         f'auth-algm {m.findtext("auth-algm")}')
                    continue
                life = int(m.findtext('lifetime') or 0) * 3600 if m.findtext('time-unit') == '1' else None
                gw['ike'].append({'enc': f'aes-{kl}-cbc', 'hash': f'hmac-{hsh}', 'group': int(m.findtext('dh-group') or 0),
                                  'life': life or None, 'psk': m.findtext('auth-method') == '1',
                                  'label': f'aes{kl}-{hsh}-dh{m.findtext("dh-group")}'})
        s = ips_act.get(base)
        if s is not None:
            gw['pfs'] = int(s.findtext('dh-group') or 0) if s.findtext('pfs') == '1' else None
            for m in s.findall('ipsec-proposal/member'):
                pn, pe = (m.text or '').strip(), ips_prop.get((m.text or '').strip())
                t = pe.find('esp-transform/member') if pe is not None else None
                d = {'name': pn, 'enc': None, 'hash': None}
                if t is not None:
                    kl = bits(t.findtext('encryp-key-length'))
                    if ESP_ENC.get(t.findtext('encryp-algm')) and kl in (128, 192, 256):
                        d['enc'] = f'aes-{kl}-cbc'
                    if ESP_HASH.get(t.findtext('auth-algm')):
                        d['hash'] = 'hmac-' + ESP_HASH[t.findtext('auth-algm')]
                    if not d['enc'] or not d['hash']:
                        d['why'] = (f'phase 2 {pn}: encryp-algm {t.findtext("encryp-algm")} / key {kl} / '
                                    f'auth-algm {t.findtext("auth-algm")}')
                if pn:
                    gw['props'].append(d)
    return list(out.values())


def describe(gw):
    if not gw['dev']:
        return ('peers ' if len(gw['peers']) > 1 else 'peer ') + ', '.join(gw['peers'])
    head = (('peers ' if len(gw['peers']) > 1 else 'peer ') + ', '.join(gw['peers'])
            + f'; routed BOVPN on {gw["dev"]}' + (f' ({gw["local"]})' if gw['local'] else ''))
    if not gw['nets']:
        return head[:DESC_MAX]
    d = head + '; remote nets: ' + ', '.join(gw['nets'])
    nets = list(gw['nets'])
    while len(d) > DESC_MAX and nets:
        nets.pop()
        d = head + '; remote nets: ' + ', '.join(nets) + ' ...'
    return d[:DESC_MAX]


def names(gw):
    n = gw['name']
    return {'profile': f'Profile-{n}'[:100], 'ike': f'IKEv{2 if gw["v2"] else 1}-{n}'[:100], 'ipsec': f'IPSEC-{n}'[:100],
            'props': [f'IKE-{n}-{t["label"]}'[:100] for t in gw['ike']]}


# ---------------------------------------------------------------- plan
def plan_tunnels(fw, path, t, vpn, planned_ifs=()):
    """Changes (obj 'tunnel') for one Firebox. t = fw_sync.Target."""
    ch = []

    def add(action, target, fields=None, before=None, why='', held=None, oid=None, ref=None):
        ch.append({'obj': 'tunnel', 'action': action, 'target': target, 'fields': fields or {},
                   'before': before or {}, 'why': why, 'held': held, 'oid': oid, 'ref': ref or {}})

    def is_ours(x):
        o = x.get('termination') or {}
        par = o.get('device') or o.get('virtual_machine') or {}
        return x['termination_type'] == t.if_type and par.get('id') == t.id

    seen = set()
    for gw in sorted(parse_vpn(path, fw), key=lambda g: g['name'].lower()):
        if not gw['peers']:
            continue
        nm = names(gw)
        ni = t.ifs.get(gw['dev']) if gw['dev'] else None
        term = vpn['by_obj'].get((t.if_type, ni['id'])) if ni else None
        tun = None
        if term:
            tun = next((x for x in vpn['tunnels'].values() if x['id'] == term['tunnel']['id']), None)
        elif gw['name'] in vpn['tunnels']:
            cand = vpn['tunnels'][gw['name']]
            ends = [x for x in vpn['by_tunnel'].get(cand['id'], []) if not tagged_azure(x)]
            if not ends or any(is_ours(x) for x in ends):
                tun = cand
        outside = None
        for lif in gw['local_if']:
            ips = [ip for ip in t.ips if (ip.get('assigned_object') or {}).get('name') == lif and ':' not in ip['address']]
            pick = [ip for ip in ips if host(ip['address']) == gw['local_id']] or ips
            if pick:
                outside = pick[0]
                break
        status = 'active' if gw['enabled'] else 'disabled'
        desc = describe(gw)

        if tun:
            seen.add(tun['id'])
            # crypto mapping check: do the names this code would generate match what is there?
            prof = vpn['profiles'].get((tun.get('ipsec_profile') or {}).get('name') or '')
            ikep = vpn['ike_pols'].get(((prof or {}).get('ike_policy') or {}).get('name') or '')
            have = labels(p['name'] for p in (ikep or {}).get('proposals') or [])
            if ikep and not gw['unknown'] and have is not None:
                ver = (ikep.get('version') or {}).get('value')
                if have == labels(nm['props']) and ver == (2 if gw['v2'] else 1):
                    CHECK['ok'] += 1
                elif len(CHECK['bad']) < 12:
                    CHECK['bad'].append(f'{fw["name"]} {gw["name"]}: NetBox v{ver} {sorted(have)} / '
                                        f'config v{2 if gw["v2"] else 1} {sorted(labels(nm["props"]))}')
                else:
                    CHECK['bad'].append('')
            else:
                CHECK['none'] += 1
            ends = [x for x in vpn['by_tunnel'].get(tun['id'], []) if not tagged_azure(x)]
            two = any(not is_ours(x) for x in ends)
            f, b, sets, olds = {}, {}, {}, {}
            crypto = None if gw['unknown'] or not gw['ike'] else crypto_diff(gw, prof, vpn)
            if crypto and two and not owns_profile(gw, prof, ends, is_ours):
                crypto = None                                # the other end keeps the shared profile current
            if crypto:
                f.update(crypto['show'])
                b.update(crypto['was'])
            if two:                                          # hub / spoke between two of ours: only the crypto
                if f:
                    add('update', tun['name'], f, b, oid=tun['id'], ref={'set': {}, 'before': {}, 'crypto': crypto})
                continue
            if (tun.get('status') or {}).get('value') != status:
                f['status'], b['status'] = status, (tun.get('status') or {}).get('value')
                sets['status'], olds['status'] = f['status'], b['status']
            m = DESC_RE.match(tun.get('description') or '')
            if (m and gw['dev'] and len(gw['peers']) == 1 and not (m.group(4) or '').rstrip().endswith('...')
                    and not desc.endswith('...')):
                old = (m.group(1), m.group(2), m.group(3) or '', {x.strip() for x in (m.group(4) or '').split(',') if x.strip()})
                new = (gw['peers'][0], gw['dev'], gw['local'] if m.group(3) else '', set(gw['nets']))
                if old != new:
                    f['description'], b['description'] = desc, tun.get('description')
                    sets['description'], olds['description'] = desc, tun.get('description')
            if f:
                add('update', tun['name'], f, b, oid=tun['id'], ref={'set': sets, 'before': olds, 'crypto': crypto})
            if not term and ni and gw['dev']:
                add('assign', tun['name'], {'dev': gw['dev']}, why='tunnel exists, this end is missing',
                    oid=tun['id'], ref={'outside': (outside or {}).get('id'), 'role': 'peer'})
            continue

        # no tunnel yet
        if gw['dev'] and not ni and gw['dev'] not in planned_ifs:
            continue                                         # interface not in NetBox and not being created
        held = ('unknown Fireware algorithm: ' + '; '.join(gw['unknown'])) if gw['unknown'] else None
        bad = [p['why'] for p in gw['props'] if p.get('why') and p['name'] not in vpn['ips_props']]
        if bad and not held:
            held = 'unknown Fireware algorithm: ' + '; '.join(bad)
        if not gw['ike'] and not held:
            held = 'no phase 1 settings found in the config'
        # peer is one of our Fireboxes that already has this tunnel: join it as the second end
        mine = host((outside or {}).get('address'))
        other = None
        if gw['dev'] and mine and len(gw['peers']) == 1:
            for x in vpn['by_obj'].values():
                if host((x.get('outside_ip') or {}).get('address')) != gw['peers'][0] or is_ours(x) or tagged_azure(x):
                    continue
                tt = next((y for y in vpn['tunnels'].values() if y['id'] == x['tunnel']['id']), None)
                ends = [y for y in vpn['by_tunnel'].get(x['tunnel']['id'], []) if not tagged_azure(y)]
                if tt and len(ends) == 1 and f'peer {mine}' in (tt.get('description') or ''):
                    other = tt
                    break
        if other:
            seen.add(other['id'])
            add('assign', other['name'], {'dev': gw['dev']},
                why=f'{gw["name"]}: the peer {gw["peers"][0]} is our Firebox, joined to its tunnel',
                oid=other['id'], ref={'outside': (outside or {}).get('id'), 'role': 'peer'})
            continue
        tname = gw['name'] if gw['name'] not in vpn['tunnels'] else f'{gw["name"]} ({fw["name"]})'[:100]
        end_dev = gw['dev']
        if not end_dev and gw['local_if']:                   # policy-based: on the local interface, if free
            li = t.ifs.get(gw['local_if'][0])
            taken = {c['ref']['spec']['dev'] for c in ch if c['action'] == 'create'}
            if li and (t.if_type, li['id']) not in vpn['by_obj'] and gw['local_if'][0] not in taken:
                end_dev = gw['local_if'][0]
        add('create', tname, {'status': status, 'description': desc, 'dev': end_dev,
                              'ike': f'v{2 if gw["v2"] else 1} ' + ', '.join(x['label'] for x in gw['ike'])},
            why=f'BOVPN gateway {gw["name"]} in the config, no tunnel in NetBox', held=held,
            ref={'spec': {'gw': gw, 'names': nm, 'tunnel': tname, 'status': status, 'description': desc,
                          'dev': end_dev, 'outside': (outside or {}).get('id')}})
    # tunnels ending on this Firebox whose gateway is no longer in the config (never removed)
    for (typ, oid), x in vpn['by_obj'].items():
        if is_ours(x) and x['tunnel']['id'] not in seen and not tagged_azure(x):
            add('report', x['tunnel']['name'], why=f'ends on {(x.get("termination") or {}).get("name")}, '
                                                   f'no such BOVPN gateway in the config (never removed)')
    return ch


def val(x):
    return x.get('value') if isinstance(x, dict) else x


def crypto_diff(gw, prof, vpn):
    """What differs between the config and the tunnel's IKE / IPsec policies, or None."""
    if not prof:
        return None
    ikep = vpn['ike_pols'].get((prof.get('ike_policy') or {}).get('name') or '')
    ipsp = vpn['ips_pols'].get((prof.get('ipsec_policy') or {}).get('name') or '')
    out = {'show': {}, 'was': {}, 'ike': None, 'ipsec': None, 'life': []}
    if ikep:
        have = {}
        for p in ikep.get('proposals') or []:
            full = vpn['ike_props'].get(p['name']) or {}
            have[(val(full.get('encryption_algorithm')), val(full.get('authentication_algorithm')),
                  val(full.get('group')))] = full
        want = {(t['enc'], t['hash'], t['group']): t for t in gw['ike']}
        ver, wver = val(ikep.get('version')), 2 if gw['v2'] else 1
        if set(have) != set(want) or ver != wver:
            base = re.sub(r'^IKEv\d-', '', ikep['name'])
            out['ike'] = {'id': ikep['id'], 'base': base, 'version': wver, 'old_version': ver,
                          'old_name': ikep['name'], 'old_mode': val(ikep.get('mode')),
                          'old_props': [p['id'] for p in ikep.get('proposals') or []]}
            lab = lambda k: f'{k[0].replace("-cbc", "").replace("-", "")}-{(k[1] or "").replace("hmac-", "")}-dh{k[2]}'
            out['show']['phase 1'] = f'IKEv{wver} ' + ', '.join(sorted(t['label'] for t in gw['ike']))
            out['was']['phase 1'] = f'IKEv{ver} ' + ', '.join(sorted(lab(k) for k in have))
        else:
            for k, t in want.items():
                full = have[k]
                if (t['life'] and full.get('sa_lifetime') and full['sa_lifetime'] != t['life']
                        and full.get('name', '').startswith('IKE-' + re.sub(r'^IKEv\d-', '', ikep['name']) + '-')):
                    out['life'].append({'id': full['id'], 'name': full['name'], 'new': t['life'], 'old': full['sa_lifetime']})
            if out['life']:
                out['show']['phase 1 lifetime'] = ', '.join(f'{x["new"]} s' for x in out['life'])
                out['was']['phase 1 lifetime'] = ', '.join(f'{x["old"]} s' for x in out['life'])
    if ipsp and gw['props'] and not any(p.get('why') and p['name'] not in vpn['ips_props'] for p in gw['props']):
        havep = sorted(p['name'] for p in ipsp.get('proposals') or [])
        wantp = sorted(p['name'] for p in gw['props'])
        pfs = val(ipsp.get('pfs_group'))
        if havep != wantp or pfs != gw['pfs']:
            out['ipsec'] = {'id': ipsp['id'], 'old_pfs': pfs, 'old_props': [p['id'] for p in ipsp.get('proposals') or []]}
            out['show']['phase 2'] = ', '.join(wantp) + (f' (PFS dh{gw["pfs"]})' if gw['pfs'] else ' (no PFS)')
            out['was']['phase 2'] = ', '.join(havep) + (f' (PFS dh{pfs})' if pfs else ' (no PFS)')
    if not out['show']:
        return None
    out['gw'] = gw
    return out


def owns_profile(gw, prof, ends, is_ours):
    """Tunnel between two of our Fireboxes: only one end keeps the shared profile current.
    The end the profile is named after; else the hub; else the end with the lower id."""
    pname = (prof or {}).get('name') or ''
    if pname == f'Profile-{gw["name"]}':
        return True
    for x in ends:
        if not is_ours(x):
            m = re.match(r'BOVPN virtual interface for (.+?)(?:; peer .*)?$', (x.get('termination') or {}).get('description') or '')
            if m and pname == f'Profile-{m.group(1)}':
                return False
    mine = [x for x in ends if is_ours(x)]
    if not mine:
        return False
    hubs = [x for x in ends if val(x.get('role')) == 'hub']
    if hubs:
        return any(is_ours(x) for x in hubs)
    return min(ends, key=lambda x: x['id'])['id'] == mine[0]['id']


def line(c):
    held = f'   HELD: {c["held"]}' if c['held'] else ''
    f = c['fields']
    if c['action'] == 'create':
        return (f'{c["target"]}  {f["status"]}, end on {f.get("dev") or "(no free interface)"}, IKE{f["ike"]}; '
                f'{f["description"]!r}{held}')
    if c['action'] == 'update':
        return f'{c["target"]}  ' + '; '.join(f'{k}: {c["before"].get(k)!r} -> {v!r}' for k, v in f.items()) + held
    if c['action'] == 'assign':
        return f'{c["target"]}  + end on {f["dev"]}  ({c["why"]}){held}'
    return f'{c["target"]}  {c["why"]}'


# ---------------------------------------------------------------- write
def apply_tunnel(nbw, run, c, ifid, vpn, text):
    """Writes one tunnel change. Returns (journal entries, failure text or None, held text or None)."""
    journal = []
    base = {'area': 'firebox', 'unit': run.name}

    def post(obj, path, body, label, cache=None):
        w = dict(base, text=f'{text}: {label}', obj=obj, op='create', path=path, id=None, set=body, before={})
        e = W.apply(nbw, [w])[0]
        journal.append(e)
        if e['ok'] and cache is not None:
            vpn[cache][body['name']] = {'id': e['id'], 'name': body['name']}
        return e['id'] if e['ok'] else None

    def fail():
        e = journal[-1]
        return journal, f'{e["text"]}  -> HTTP {e["status"]} {e.get("error", "")[:160]}', None

    t = run.t
    def patch(obj, path, oid, sets, before, label):
        w = dict(base, text=f'{text}: {label}', obj=obj, op='update', path=f'{path}{oid}/', id=oid, set=sets, before=before)
        journal.append(W.apply(nbw, [w])[0])
        return journal[-1]['ok']

    if c['action'] == 'update':
        ref = c.get('ref') or {}
        if ref.get('set'):
            if not patch('vpn.tunnel', '/api/vpn/tunnels/', c['oid'], dict(ref['set']), dict(ref['before']),
                         ', '.join(ref['set'])):
                return fail()
        cr = ref.get('crypto')
        if cr and cr.get('ike'):
            k, gw = cr['ike'], cr['gw']
            pids = []
            for tr in gw['ike']:
                pn = f'IKE-{k["base"]}-{tr["label"]}'[:100]
                pid = (vpn['ike_props'].get(pn) or {}).get('id') or post(
                    'vpn.ikeproposal', '/api/vpn/ike-proposals/',
                    {'name': pn, 'authentication_method': 'preshared-keys' if tr['psk'] else 'certificates',
                     'encryption_algorithm': tr['enc'], 'authentication_algorithm': tr['hash'], 'group': tr['group'],
                     **({'sa_lifetime': tr['life']} if tr['life'] else {})}, f'IKE proposal {pn}', 'ike_props')
                if not pid:
                    return fail()
                pids.append(pid)
            sets, before = {'proposals': pids}, {'proposals': k['old_props']}
            if k['version'] != k['old_version']:
                sets.update(version=k['version'], name=f'IKEv{k["version"]}-{k["base"]}'[:100],
                            mode=None if k['version'] == 2 else ('aggressive' if gw['mode'] == '1' else 'main'))
                before.update(version=k['old_version'], name=k['old_name'], mode=k['old_mode'])
            if not patch('vpn.ikepolicy', '/api/vpn/ike-policies/', k['id'], sets, before, 'phase 1'):
                return fail()
        for x in (cr or {}).get('life') or []:
            if not patch('vpn.ikeproposal', '/api/vpn/ike-proposals/', x['id'], {'sa_lifetime': x['new']},
                         {'sa_lifetime': x['old']}, f'lifetime of {x["name"]}'):
                return fail()
        if cr and cr.get('ipsec'):
            k, gw = cr['ipsec'], cr['gw']
            pids = []
            for p in gw['props']:
                pid = (vpn['ips_props'].get(p['name']) or {}).get('id') or post(
                    'vpn.ipsecproposal', '/api/vpn/ipsec-proposals/',
                    {'name': p['name'], 'encryption_algorithm': p['enc'], 'authentication_algorithm': p['hash'],
                     'description': 'from Firebox config'}, f'IPsec proposal {p["name"]}', 'ips_props')
                if not pid:
                    return fail()
                pids.append(pid)
            if not patch('vpn.ipsecpolicy', '/api/vpn/ipsec-policies/', k['id'],
                         {'proposals': pids, 'pfs_group': gw['pfs']}, {'proposals': k['old_props'], 'pfs_group': k['old_pfs']},
                         'phase 2'):
                return fail()
        return journal, None, None
    if c['action'] == 'assign':
        dev = c['fields']['dev']
        if dev not in ifid:
            return journal, None, f'{text}  (held: interface {dev} not in NetBox)'
        body = {'tunnel': c['oid'], 'role': c['ref'].get('role') or 'peer', 'termination_type': t.if_type,
                'termination_id': ifid[dev]}
        if c['ref'].get('outside'):
            body['outside_ip'] = c['ref']['outside']
        return (journal, None, None) if post('vpn.tunneltermination', '/api/vpn/tunnel-terminations/', body,
                                             f'end on {dev}') else fail()
    s = c['ref']['spec']
    gw, nm = s['gw'], s['names']
    if s['dev'] and s['dev'] not in ifid:
        return journal, None, f'{text}  (held: interface {s["dev"]} not in NetBox)'
    prof = (vpn['profiles'].get(nm['profile']) or {}).get('id')
    if not prof:
        ike = (vpn['ike_pols'].get(nm['ike']) or {}).get('id')
        if not ike:
            pids = []
            for pn, tr in zip(nm['props'], gw['ike']):
                pid = (vpn['ike_props'].get(pn) or {}).get('id') or post(
                    'vpn.ikeproposal', '/api/vpn/ike-proposals/',
                    {'name': pn, 'authentication_method': 'preshared-keys' if tr['psk'] else 'certificates',
                     'encryption_algorithm': tr['enc'], 'authentication_algorithm': tr['hash'], 'group': tr['group'],
                     **({'sa_lifetime': tr['life']} if tr['life'] else {})}, f'IKE proposal {pn}', 'ike_props')
                if not pid:
                    return fail()
                pids.append(pid)
            body = {'name': nm['ike'], 'version': 2 if gw['v2'] else 1, 'proposals': pids,
                    'description': f'peer {", ".join(gw["peers"])}; PSK intentionally not stored'[:200]}
            if not gw['v2']:
                body['mode'] = 'aggressive' if gw['mode'] == '1' else 'main'
            ike = post('vpn.ikepolicy', '/api/vpn/ike-policies/', body, f'IKE policy {nm["ike"]}', 'ike_pols')
            if not ike:
                return fail()
        ips = (vpn['ips_pols'].get(nm['ipsec']) or {}).get('id')
        if not ips:
            pids = []
            for p in gw['props']:
                pid = (vpn['ips_props'].get(p['name']) or {}).get('id') or post(
                    'vpn.ipsecproposal', '/api/vpn/ipsec-proposals/',
                    {'name': p['name'], 'encryption_algorithm': p['enc'], 'authentication_algorithm': p['hash'],
                     'description': 'from Firebox config'}, f'IPsec proposal {p["name"]}', 'ips_props')
                if not pid:
                    return fail()
                pids.append(pid)
            body = {'name': nm['ipsec'], 'proposals': pids, 'description': 'from Firebox config'}
            if gw['pfs']:
                body['pfs_group'] = gw['pfs']
            ips = post('vpn.ipsecpolicy', '/api/vpn/ipsec-policies/', body, f'IPsec policy {nm["ipsec"]}', 'ips_pols')
            if not ips:
                return fail()
        prof = post('vpn.ipsecprofile', '/api/vpn/ipsec-profiles/',
                    {'name': nm['profile'], 'mode': 'esp', 'ike_policy': ike, 'ipsec_policy': ips,
                     'description': 'from Firebox config'}, f'profile {nm["profile"]}', 'profiles')
        if not prof:
            return fail()
    tid = post('vpn.tunnel', '/api/vpn/tunnels/',
               {'name': s['tunnel'], 'status': s['status'], 'encapsulation': 'ipsec-tunnel', 'ipsec_profile': prof,
                'description': s['description']}, f'tunnel {s["tunnel"]}')
    if not tid:
        return fail()
    if s['dev']:
        body = {'tunnel': tid, 'role': 'peer', 'termination_type': t.if_type, 'termination_id': ifid[s['dev']]}
        if s['outside']:
            body['outside_ip'] = s['outside']
        if not post('vpn.tunneltermination', '/api/vpn/tunnel-terminations/', body, f'end on {s["dev"]}'):
            return fail()
    return journal, None, None


def check_text():
    bad = len(CHECK['bad'])
    out = [f'Tunnel crypto check (phase 1 in the config vs the tunnels already in NetBox): {CHECK["ok"]} match, {bad} differ, '
           f'{CHECK["none"]} not checked']
    out += [f'   differs: {x}' for x in CHECK['bad'] if x][:12]
    return out
