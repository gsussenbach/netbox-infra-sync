#!/usr/bin/env python3
"""Aruba switches -> NetBox: shadow run (read only) and sync (write mode).

The switch data in NetBox was loaded by hand from the Aruba CX configurations
and captures, and verified twice. That makes it an answer key: before this tool
is allowed to write anything, it has to reproduce what is already there from the
live sources alone. 'shadow' reads, compares and reports and never writes.
'sync' writes NetBox only; nothing is ever written to Central or a switch.

    aruba_sync.py shadow --dry-run              compare every switch, print the report
    aruba_sync.py shadow                        same, and email it
    aruba_sync.py shadow --dry-run --only CORE  one switch (name contains CORE)
    aruba_sync.py shadow --source central       Central only, no switch logins
    aruba_sync.py probe [--with-config]         check the Central tokens and endpoints
    aruba_sync.py sync --dry-run --plan-only    plan the NetBox changes, write nothing
    aruba_sync.py sync                          write them (svc-aruba-sync token), email the report
    aruba_sync.py undo /var/log/aruba-sync/sync-<stamp>.json [--apply]   revert one sync run

Write mode (sync, see aruba_write.py): ports, transceivers, inventory/stacks and
interface IPs, from switch reads only, never deletes, held above 40 changes.

Sources, in order of preference:
  1. The switch itself, AOS-CX REST API, read-only user in the 'operators' group:
     interfaces, descriptions, admin state, VLAN modes, LAG members, MTU, IPs with
     prefix length, mgmt IP, VLANs, transceivers, VSF members and roles, LLDP.
     Credentials: /etc/netbox-sync/aruba-switch.env (0640 root:netbox-sync)
         SWITCH_USER=svc-netbox-ro
         SWITCH_PASSWORD=...
         SWITCH_VERIFY_TLS=0          switch certificates are self-signed
  2. Aruba Central (Classic), for switches the server cannot reach and for
     up/down status: one file per region, /etc/netbox-sync/aruba-<region>.env
         CENTRAL_BASE_URL, CENTRAL_CLIENT_ID, CENTRAL_CLIENT_SECRET,
         CENTRAL_REFRESH_TOKEN, CENTRAL_ACCESS_TOKEN
     Central tokens rotate on every refresh; the live pair is kept in
     /opt/netbox-sync/cache/aruba-<region>-token.json (0600).

Each NetBox switch or VSF stack is read once, at its primary IP. Stack members
are matched by VSF member number = virtual chassis position.

Exit codes: 0 ok (differences are not an error in shadow mode); 2 a Central
region could not be read; 3 NetBox could not be read; 4 a sync write failed;
5 the sync run was held by the guard.
"""
from __future__ import annotations

import argparse
import http.client
import datetime as dt
import glob
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from io import BytesIO

HERE = os.path.dirname(os.path.abspath(__file__))
ENV_GLOB = '/etc/netbox-sync/aruba-*.env'
NETBOX_ENV = '/etc/netbox-sync/token.env'
CACHE_DIR = '/opt/netbox-sync/cache'
OUTDIR = '/var/log/aruba-sync'
MAX_LINES = 25          # lines per section in the email; the JSON has them all
MAX_WRITE_LABEL = 40    # shown in the sync mail's Guard line

# Paths from Aruba's Classic Central reference. 'config' and 'ports' are
# confirmed; the others are named in the reference without a path, so probe
# tries the alternatives and says which one answers.
ENDPOINTS = {
    'switches': '/monitoring/v1/switches',
    'config': '/configuration/v1/devices/{serial}/configuration',   # template groups only
    'ports': '/monitoring/v1/cx_switches/{serial}/ports',
    'vlan': '/monitoring/v1/cx_switches/{serial}/vlan',
    'lldp': '/monitoring/v1/cx_switches/{serial}/neighbors',
    'stacks': '/monitoring/v1/switch_stacks',
    'stack_vlan': '/monitoring/v1/cx_switch_stacks/{stack_id}/vlan',
    'stack_lldp': '/monitoring/v1/cx_switch_stacks/{stack_id}/neighbors',
    'troubleshoot': '/troubleshooting/v1/devices/{serial}',
}
# Confirmed on the US West instance 2026-10-15: ports, vlan, neighbors and
# switch_stacks answer; configuration does not (UI groups, not template groups),
# so the running config comes from the troubleshooting API instead - command
# 6002, 'show running-config' - and only with --with-config.
ALTERNATIVES = {
    'lldp': ['/monitoring/v1/cx_switches/{serial}/lldp_neighbors'],
}
SHOW_RUNNING = 6002

ARUBA_MAKERS = re.compile(r'aruba|hpe|hewlett', re.I)


# =============================================================================
# small helpers
# =============================================================================
def read_env(path):
    cfg = {}
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, _, v = line.partition('=')
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def norm(name):
    """Interface / device name key: case and spacing do not matter."""
    return re.sub(r'\s+', '', str(name or '')).lower()


def short(host):
    """'sw01.example.com' -> 'sw01', for matching LLDP system names."""
    return norm(host).split('.')[0]


def pick(d, *keys, default=None):
    """First present, non-empty key: the API's field names vary by model."""
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ''):
            return d[k]
    return default


def vids(spec):
    """'1,10-12,20' -> {1, 10, 11, 12, 20}."""
    out = set()
    for part in str(spec).replace(' ', '').split(','):
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            if a.isdigit() and b.isdigit():
                out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


def ranges(numbers):
    """{1, 2, 3, 7} -> '1-3,7'."""
    n = sorted(numbers)
    out, i = [], 0
    while i < len(n):
        j = i
        while j + 1 < len(n) and n[j + 1] == n[j] + 1:
            j += 1
        out.append(str(n[i]) if i == j else f'{n[i]}-{n[j]}')
        i = j + 1
    return ','.join(out)


def group_rows(rows, at_least=3):
    """'SW 1/1/1: msg', 'SW 1/1/2: msg', ... -> 'SW 1/1/1-2 (2 ports): msg' when the text is identical."""
    pat = re.compile(r'^(\S+) (\d+/\d+/\d+): (.*)$')
    groups, order = defaultdict(list), []
    for r in rows:
        m = pat.match(r)
        key = (m.group(1), m.group(3)) if m else r
        if key not in groups:
            order.append(key)
        groups[key].append(m.group(2) if m else None)
    out = []
    for key in order:
        ports = groups[key]
        if not isinstance(key, tuple) or len(ports) < at_least:
            out += [f'{key[0]} {p}: {key[1]}' for p in ports] if isinstance(key, tuple) else [key]
            continue
        by_slot = defaultdict(set)
        for p in ports:
            a, b, c = p.split('/')
            by_slot[f'{a}/{b}/'].add(int(c))
        span = ', '.join(slot + ranges(n).replace(',', f',{slot}') for slot, n in sorted(by_slot.items()))
        out.append(f'{key[0]} {span} ({len(ports)} ports): {key[1]}')
    return out


# =============================================================================
# Aruba Central
# =============================================================================
class CentralError(Exception):
    pass


class Central:
    MIN_INTERVAL = 0.3          # Central allows ~7 calls/s per app; stay well under
    TOKEN_AGE = 100 * 60        # refresh proactively after 100 of the 120 minutes

    def __init__(self, region, envfile, cache_dir=CACHE_DIR):
        self.region = region
        self.env = read_env(envfile)
        for k in ('CENTRAL_BASE_URL', 'CENTRAL_CLIENT_ID', 'CENTRAL_CLIENT_SECRET'):
            if not self.env.get(k):
                raise CentralError(f'{envfile}: {k} is not set')
        self.base = self.env['CENTRAL_BASE_URL'].rstrip('/')
        self.cache = os.path.join(cache_dir, f'aruba-{region}-token.json')
        self.tok = self._load()
        self._last = 0.0
        self.calls = 0
        self.refreshed = False

    # -- tokens --------------------------------------------------------------
    def _load(self):
        try:
            with open(self.cache, encoding='utf-8') as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {'access_token': self.env.get('CENTRAL_ACCESS_TOKEN', ''),
                    'refresh_token': self.env.get('CENTRAL_REFRESH_TOKEN', ''),
                    'obtained_at': 0}

    def _save(self):
        tmp = self.cache + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(self.tok, fh)
        os.replace(tmp, self.cache)

    def refresh(self):
        tried = []
        for rt in (self.tok.get('refresh_token'),
                   self.env.get('CENTRAL_REFRESH_TOKEN')):
            if not rt or rt in tried:
                continue
            tried.append(rt)
            q = urllib.parse.urlencode({
                'client_id': self.env['CENTRAL_CLIENT_ID'],
                'client_secret': self.env['CENTRAL_CLIENT_SECRET'],
                'grant_type': 'refresh_token', 'refresh_token': rt})
            req = urllib.request.Request(
                f'{self.base}/oauth2/token?{q}', data=b'', method='POST',
                headers={'Content-Type': 'application/json',
                         'Accept': 'application/json'})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    body = json.load(r)
            except urllib.error.HTTPError as e:
                if e.code in (400, 401):
                    continue            # this refresh token is dead; try the next
                raise CentralError(f'token refresh: HTTP {e.code}')
            except urllib.error.URLError as e:
                raise CentralError(f'token refresh: cannot reach {self.base}: {e.reason}')
            if not body.get('access_token') or not body.get('refresh_token'):
                raise CentralError('token refresh: unexpected response')
            self.tok = {'access_token': body['access_token'],
                        'refresh_token': body['refresh_token'],
                        'obtained_at': int(time.time())}
            self._save()                # before first use: the old one is now dead
            self.refreshed = True
            return
        raise CentralError(
            'token refresh rejected. The refresh token has expired (15 days '
            'unused) or was revoked: generate a new token in Central > API '
            'Gateway, put its refresh token in the .env file, and delete '
            f'{self.cache}')

    # -- requests ------------------------------------------------------------
    def get(self, path, params=None):
        return self.request('GET', path, params)

    def request(self, method, path, params=None, body=None, _again=True):
        if not self.tok.get('access_token') or (
                self.tok.get('obtained_at') and
                time.time() - self.tok['obtained_at'] > self.TOKEN_AGE):
            self.refresh()
        wait = self.MIN_INTERVAL - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        url = self.base + path + ('?' + urllib.parse.urlencode(params) if params else '')
        req = urllib.request.Request(url, data=body, method=method, headers={
            'Authorization': f'Bearer {self.tok["access_token"]}',
            'Accept': 'application/json', 'Content-Type': 'application/json'})
        for attempt in range(5):
            self._last = time.time()
            self.calls += 1
            try:
                with urllib.request.urlopen(req, timeout=90) as r:
                    raw = r.read().decode('utf-8', 'replace')
                    ctype = r.headers.get('Content-Type', '')
                    if 'json' in ctype or raw[:1] in '{[':
                        try:
                            return 200, json.loads(raw)
                        except ValueError:
                            pass
                    return 200, raw
            except urllib.error.HTTPError as e:
                if e.code == 401 and _again:
                    self.refresh()
                    return self.request(method, path, params, body, _again=False)
                if e.code == 429 or e.code >= 500:
                    time.sleep(min(30, int(e.headers.get('Retry-After') or 2 ** attempt)))
                    continue
                raw = e.read().decode('utf-8', 'replace')[:300]
                try:
                    return e.code, json.loads(raw)
                except ValueError:
                    return e.code, raw
            except urllib.error.URLError as e:
                if attempt == 4:
                    raise CentralError(f'cannot reach {self.base}: {e.reason}')
                time.sleep(2 ** attempt)
        return 429, 'rate limited'

    def ep(self, name, **kw):
        return self.env.get(f'ARUBA_EP_{name.upper()}', ENDPOINTS[name]).format(**kw)

    def switches(self, limit=None):
        out, offset, page = [], 0, 100
        while True:
            st, body = self.get(self.ep('switches'), {'limit': page, 'offset': offset})
            if st != 200 or not isinstance(body, dict):
                raise CentralError(f'list switches: HTTP {st}: {str(body)[:200]}')
            rows = body.get('switches') or []
            out += rows
            offset += len(rows)
            if not rows or offset >= int(body.get('total') or 0) or \
                    (limit and len(out) >= limit):
                break
        return out[:limit] if limit else out


def config_text(body):
    """The configuration endpoint's answer, as plain config text."""
    if isinstance(body, str):
        return body
    if isinstance(body, dict):
        for k in ('config', 'running_config', 'configuration', 'data', 'result'):
            v = body.get(k)
            if isinstance(v, str) and v.strip():
                return v
            if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
                return '\n'.join(v)
    if isinstance(body, list) and all(isinstance(x, str) for x in body):
        return '\n'.join(body)
    return ''


def records(body):
    """The list of records inside a monitoring answer, whatever it is called."""
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        for v in body.values():
            if isinstance(v, list) and (not v or isinstance(v[0], dict)):
                return v
    return []


# =============================================================================
# AOS-CX configuration parser
# =============================================================================
def iface_key(name):
    """'vlan 10' -> 'vlan10', 'lag 1' -> 'lag1', '1/1/1' stays."""
    return norm(name)


def parse_cx(text):
    """What NetBox models, from an AOS-CX running config.

    Only what the configuration states explicitly is recorded; anything left at
    its default stays None, so a default is never reported as a difference.
    """
    cfg = {'hostname': None, 'vlans': {}, 'ifaces': {}, 'vsf': {}}
    cur = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        line = raw.rstrip()
        s = line.strip()
        if s == '!':
            cur = None
            continue
        if s.startswith('!'):
            continue
        top = not line[:1].isspace()
        if top:
            cur = None
            m = re.match(r'hostname\s+(\S+)', s)
            if m:
                cfg['hostname'] = m.group(1).strip('"')
                continue
            m = re.match(r'vlan\s+([\d,\-\s]+)$', s)
            if m:
                ids = sorted(vids(m.group(1)))
                for v in ids:
                    cfg['vlans'].setdefault(v, {'name': None})
                cur = ('vlan', ids)
                continue
            m = re.match(r'interface\s+(.+)$', s)
            if m:
                key = iface_key(m.group(1))
                cfg['ifaces'].setdefault(key, {
                    'name': m.group(1).strip(), 'description': None,
                    'enabled': None, 'mode': None, 'untagged': None,
                    'tagged': None, 'lag': None, 'ips': []})
                cur = ('if', key)
                continue
            m = re.match(r'vsf member\s+(\d+)', s)
            if m:
                cfg['vsf'].setdefault(int(m.group(1)), {'type': None})
                cur = ('vsf', int(m.group(1)))
                continue
            continue
        if not cur:
            continue
        kind, key = cur
        if kind == 'vlan':
            m = re.match(r'name\s+(.+)$', s)
            if m:
                for v in key:
                    cfg['vlans'][v]['name'] = m.group(1).strip().strip('"')
        elif kind == 'vsf':
            m = re.match(r'type\s+(\S+)', s)
            if m:
                cfg['vsf'][key]['type'] = m.group(1)
        elif kind == 'if':
            i = cfg['ifaces'][key]
            if (m := re.match(r'description\s+(.+)$', s)):
                i['description'] = m.group(1).strip().strip('"')
            elif s == 'shutdown':
                i['enabled'] = False
            elif s == 'no shutdown':
                i['enabled'] = True
            elif (m := re.match(r'vlan access\s+(\d+)$', s)):
                i['mode'], i['untagged'] = 'access', int(m.group(1))
            elif (m := re.match(r'vlan trunk native\s+(\d+)', s)):
                i['untagged'] = int(m.group(1))
                i['mode'] = i['mode'] if i['mode'] in ('tagged', 'tagged-all') else 'tagged'
            elif (m := re.match(r'vlan trunk allowed\s+(.+)$', s)):
                if m.group(1).strip() == 'all':
                    i['mode'], i['tagged'] = 'tagged-all', None
                elif i['mode'] != 'tagged-all':
                    i['mode'] = 'tagged'
                    i['tagged'] = (i['tagged'] or set()) | vids(m.group(1))
            elif (m := re.match(r'lag\s+(\d+)', s)):
                i['lag'] = f'lag{m.group(1)}'
            elif (m := re.match(r'ipv?6?\s*address\s+([0-9a-fA-F:.]+/\d+)', s)):
                i['ips'].append(str(ipaddress.ip_interface(m.group(1))))
    return cfg


# =============================================================================
# NetBox (read only)
# =============================================================================
class NetBox:
    def __init__(self, url, token):
        self.url, self.token = url.rstrip('/'), token

    def get(self, path):
        req = urllib.request.Request(self.url + path, headers={
            'Authorization': f'Token {self.token}', 'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)

    def all(self, path):
        sep = '&' if '?' in path else '?'
        url, out = f'{path}{sep}limit=1000', []
        while url:
            page = self.get(url)
            out += page['results']
            nxt = page.get('next')
            url = ('/api' + nxt.split('/api', 1)[1]) if nxt else None
        return out


def load_netbox(nb):
    """The Aruba devices and everything hanging off them, keyed for matching."""
    # Aruba/HPE switches only: ESXi hosts are HPE hardware too, so the
    # Hypervisor role (set by the vCenter sync) is excluded explicitly
    devs = [d for d in nb.all('/api/dcim/devices/')
            if ARUBA_MAKERS.search(str(((d.get('device_type') or {})
                                        .get('manufacturer') or {}).get('name', '')))
            and 'hypervisor' not in str((d.get('role') or d.get('device_role') or {}).get('name', '')).lower()]
    ids = {d['id'] for d in devs}
    ifaces = [i for i in nb.all('/api/dcim/interfaces/?'
                                + '&'.join(f'device_id={i}' for i in sorted(ids)))
              ] if ids else []
    ips = [a for a in nb.all('/api/ipam/ip-addresses/?'
                             + '&'.join(f'device_id={i}' for i in sorted(ids)))
           ] if ids else []
    groups = nb.all('/api/ipam/vlan-groups/')
    vcs = nb.all('/api/dcim/virtual-chassis/')
    vlans = nb.all('/api/ipam/vlans/')
    inv = [x for x in nb.all('/api/dcim/inventory-items/?'
                             + '&'.join(f'device_id={i}' for i in sorted(ids)))] if ids else []
    return {'devices': devs, 'interfaces': ifaces, 'ips': ips, 'inventory': inv,
            'vlan_groups': groups, 'vlans': vlans, 'virtual_chassis': vcs}


def site_vlans(nbdata, site_id):
    """VLANs of a site: in a group scoped to it, or assigned to it directly."""
    gids = {g['id'] for g in nbdata['vlan_groups']
            if g.get('scope_type') == 'dcim.site' and g.get('scope_id') == site_id}
    out = {}
    for v in nbdata['vlans']:
        if (v.get('group') or {}).get('id') in gids or \
                (v.get('site') or {}).get('id') == site_id:
            out[v['vid']] = v
    return out


# =============================================================================
# the comparison
# =============================================================================
# -- turning Central's monitoring answers into what NetBox models ------------
def port_name(p):
    """'lag/1' -> 'lag1'; '1/1/1' stays."""
    p = str(p or '').strip()
    m = re.fullmatch(r'(?i)lag\s*/?\s*(\d+)', p)
    return f'lag{m.group(1)}' if m else p


def expand_ports(items):
    """['1/1/1-1/1/3', 'lag/1', 'lag/2-lag/3'] -> ['1/1/1', '1/1/2', '1/1/3', 'lag1', 'lag2', 'lag3']."""
    out = []
    for it in items or []:
        it = str(it).strip()
        m = re.fullmatch(r'(\d+/\d+/)(\d+)-(?:\d+/\d+/)?(\d+)', it)
        lg = re.fullmatch(r'(?i)lag\s*/?\s*(\d+)\s*-\s*(?:lag\s*/?\s*)?(\d+)', it)
        if lg:
            out += [f'lag{n}' for n in range(int(lg.group(1)), int(lg.group(2)) + 1)]
        elif m:
            out += [f'{m.group(1)}{n}' for n in range(int(m.group(2)), int(m.group(3)) + 1)]
        elif it:
            out.append(port_name(it))
    return out


def as_vid(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def ports_from_monitoring(port_rows, vlan_rows):
    """Port state from the ports endpoint, LAG VLANs from the VLAN endpoint.

    The ports endpoint's 'mode' says switched vs routed, not access vs trunk:
    a port with a non-empty allowed_vlan list is a trunk whose native VLAN is
    'vlan'; otherwise it is an access port on 'vlan'.
    """
    ports = {}
    for r in port_rows:
        name = port_name(pick(r, 'port_number', 'port'))
        if not name:
            continue
        routed = 'rout' in str(r.get('mode', '')).lower()
        allowed = {v for v in (as_vid(x) for x in r.get('allowed_vlan') or []) if v}
        native = as_vid(r.get('vlan'))
        st = str(r.get('admin_state', '')).lower()
        p = {'enabled': True if st == 'up' else False if st == 'down' else None,
             'mode': None, 'untagged': None, 'tagged': None}
        if not routed:
            if allowed:
                p.update(mode='tagged', untagged=native, tagged=allowed - {native})
            elif native:
                p.update(mode='access', untagged=native)
        ports[norm(name)] = p
    # LAGs: the VLAN endpoint is the only place their membership shows
    lag = defaultdict(lambda: {'enabled': None, 'mode': None, 'untagged': None, 'tagged': set()})
    for v in vlan_rows:
        vid = as_vid(v.get('id'))
        for name in expand_ports((v.get('untagged_ports') or []) + (v.get('access_ports') or [])):
            if name.startswith('lag'):
                lag[name]['untagged'] = vid
        for name in expand_ports(v.get('tagged_ports')):
            if name.startswith('lag'):
                lag[name]['tagged'].add(vid)
    for name, p in lag.items():
        if norm(name) in ports and ports[norm(name)]['mode']:
            continue
        p['mode'] = 'tagged' if p['tagged'] else 'access'
        ports[norm(name)] = p
    return ports


def vlans_from_monitoring(vlan_rows):
    out = {}
    for v in vlan_rows:
        vid = as_vid(v.get('id'))
        if vid is None:
            continue
        ips = v.get('ipaddress')
        ips = [ips] if isinstance(ips, str) and ips else [i for i in ips or [] if i]
        out[vid] = {'name': v.get('name'), 'ips': [str(i).split('/')[0] for i in ips]}
    return out


def lldp_from_monitoring(rows):
    out = []
    for r in rows:
        dn = r.get('dn') if isinstance(r.get('dn'), dict) else r
        out.append({'local': port_name(pick(dn, 'port') or r.get('port')),
                    'name': pick(dn, 'name', 'remote_device', 'system_name'),
                    'port': pick(dn, 'remote_port_number', 'remote_port'),
                    'port_alt': pick(dn, 'remote_port')})
    return out


# =============================================================================
# the switches themselves: AOS-CX REST API, read-only user
# =============================================================================
SWITCH_ENV = '/etc/netbox-sync/aruba-switch.env'
IGNORE_FILE = '/etc/netbox-sync/aruba-shadow-ignore.txt'   # accepted differences, one substring per line


def load_ignores(path=None):
    path = path or IGNORE_FILE
    try:
        return [l.strip() for l in open(path, encoding='utf-8')
                if l.strip() and not l.lstrip().startswith('#')]
    except OSError:
        return []


class SwitchError(Exception):
    pass


RETRY_WAITS = (3, 10)       # seconds before the 2nd and 3rd try of a switch GET


class CXSwitch:
    """One REST session to one AOS-CX switch. Always log out: CX allows only a
    few concurrent sessions per user, and a leaked one blocks the next run."""

    def __init__(self, host, verify=False, timeout=60):
        import http.cookiejar
        import ssl
        ctx = ssl.create_default_context()
        if not verify:                          # switch certificates are self-signed
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.host, self.timeout, self.prefix = host, timeout, None
        self.op = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def _call(self, method, path, data=None, ctype=None):
        h = {'Accept': 'application/json'}
        if ctype:
            h['Content-Type'] = ctype
        # A reply cut off half way (IncompleteRead, reset, timeout) is retried: the CX REST
        # server drops a large reply now and then (2026-10-27: 1.9 MB, the whole run crashed).
        # GETs only; a login/logout is not repeated. Still failing -> SwitchError, so the
        # switch falls back to Central (never written) and the run carries on.
        tries = RETRY_WAITS if method == 'GET' else ()
        for wait in (*tries, None):
            req = urllib.request.Request(f'https://{self.host}{path}', data=data, method=method, headers=h)
            try:
                with self.op.open(req, timeout=self.timeout) as r:
                    raw = r.read().decode('utf-8', 'replace')
                    st = r.status
                break
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode('utf-8', 'replace')[:200]
            except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
                why = getattr(e, 'reason', None) or f'{type(e).__name__}: {str(e)[:80]}'
                if wait is None:
                    raise SwitchError(f'cannot read {self.host}{path.split("?")[0]}: {why}'
                                      + (f' (after {len(tries) + 1} tries)' if tries else ''))
                print(f'{self.host}: {why} - retrying in {wait}s', file=sys.stderr)
                time.sleep(wait)
        if raw.strip()[:1] in ('{', '['):
            try:
                return st, json.loads(raw)
            except ValueError:
                pass
        return st, raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.prefix:
            try:
                self._call('POST', f'{self.prefix}/logout')
            except SwitchError:
                pass

    def login(self, user, password):
        st, body = self._call('GET', '/rest')
        self.prefix = ((body.get('latest') or {}).get('prefix') if st == 200 and isinstance(body, dict)
                       else None) or '/rest/v10.13'
        st, body = self._call('POST', f'{self.prefix}/login',
                              urllib.parse.urlencode({'username': user, 'password': password}).encode(),
                              'application/x-www-form-urlencoded')
        if st not in (200, 201, 204):
            self.prefix = None                  # nothing to log out of
            raise SwitchError(f'login to {self.host}: HTTP {st} {str(body)[:80]}')

    def get(self, path, **params):
        q = ('?' + urllib.parse.urlencode(params)) if params else ''
        return self._call('GET', f'{self.prefix}{path}{q}')


def refs(d):
    """CX reference maps {"50": "/rest/.../vlans/50"} -> {50}; lists too."""
    keys = d.keys() if isinstance(d, dict) else (d or [])
    return {v for v in (as_vid(k) for k in keys) if v is not None}


def configured_enabled(i):
    """Is the port administratively enabled ('no shutdown')? None when the switch doesn't say.

    Not admin_state: on AOS-CX that is the effective state. It goes 'down' on an
    enabled port with no link, and on a port that STP / BPDU guard / loop-protect
    has blocked. user_config.admin is the configured value when present. Otherwise
    forwarding_state.enablement is used, but only when the switch itself is what
    blocked the port does that count as 'disabled'; anything else is operational.
    """
    uc = (i.get('user_config') or {}).get('admin') or i.get('admin')
    if str(uc).lower() in ('up', 'down'):
        return str(uc).lower() == 'up'
    fs = i.get('forwarding_state') or {}
    en = fs.get('enablement')
    if en is False and str(fs.get('blocking_trigger') or '').upper() in ('USER_INTENT', 'ADMIN'):
        return False                                # configured 'shutdown'
    if isinstance(en, bool):
        return True if en is False else en      # blocked by a protocol, not by configuration
    return None


def oper_block(i):
    """Why an enabled port is blocked by the switch itself (BPDU guard, loop-protect...), or None."""
    fs = i.get('forwarding_state') or {}
    trig = str(fs.get('blocking_trigger') or '')
    # not alerts: forwarding, configured shutdown (USER_INTENT), no link (L1_STATE),
    # an interface that is simply down (OPER_STATE, e.g. vlan1), a LAG whose members
    # have no link (NO_INTERFACE_FORWARDING). Anything else (STP / BPDU guard,
    # loop-protect, port security...) is the switch blocking an enabled port.
    if trig.upper() in ('', 'NONE', 'L1_STATE', 'USER_INTENT', 'ADMIN', 'OPER_STATE', 'NO_INTERFACE_FORWARDING'):
        return None
    why = i.get('admin_state_reason') or i.get('forwarding_state_reason') or ''
    return f'blocked by {fs.get("blocking_layer") or "?"} / {trig}' + (f' ({why})' if why else '')


def find_mgmt_ip(system):
    """The mgmt port's address lives in the system record, not the interfaces."""
    for key in ('mgmt_intf_status', 'mgmt_intf'):
        m = system.get(key)
        if not isinstance(m, dict):
            continue
        ip = pick(m, 'ip', 'ipv4_address', 'ip_address')
        mask = pick(m, 'subnet_mask', 'ipv4_mask', 'prefix_length')
        if ip and '/' in str(ip):
            return str(ipaddress.ip_interface(ip))
        if ip and mask:
            try:
                return str(ipaddress.ip_interface(f'{ip}/{mask}'))
            except ValueError:
                pass
        if ip:
            return str(ip)
    return None


def read_switch(host, user, password, verify=False):
    """Everything NetBox models about one switch (or VSF stack), in one session."""
    with CXSwitch(host, verify) as sw:
        sw.login(user, password)
        got = {}
        for key, path, params in (
                ('system', '/system', {}),
                ('subsystems', '/system/subsystems', {'depth': 2}),
                ('vsf', '/system/vsf_members', {'depth': 2}),
                ('vlans', '/system/vlans', {'depth': 2}),
                ('interfaces', '/system/interfaces', {'depth': 2}),   # no attribute list: CX
                ('lldp', '/system/interfaces/*/lldp_neighbors', {'depth': 2})):  # rejects unknown names
            st, body = sw.get(path, **params)
            got[key] = body if st == 200 and isinstance(body, (dict, list)) else None
            if key in ('system', 'interfaces') and got[key] is None:
                raise SwitchError(f'{host}: reading {path} gave HTTP {st}')
    return unit_from_switch(got)


def unit_from_switch(got):
    system = got['system'] or {}
    ifs = got['interfaces']
    ifs = [i for i in (ifs.values() if isinstance(ifs, dict) else ifs) if isinstance(i, dict)]
    u = {'source': 'switch', 'hostname': system.get('hostname'),
         'firmware': system.get('software_version'), 'platform': system.get('platform_name'),
         'mgmt_ip': find_mgmt_ip(system), 'members': {}, 'serials': set(),
         'ports': {}, 'vlans': {}, 'transceivers': {}, 'lldp': []}

    subs = got.get('subsystems') or {}
    for key, sub in (subs.items() if isinstance(subs, dict) else []):
        if not isinstance(sub, dict):
            continue
        pi = sub.get('product_info') or {}
        if str(key).startswith('chassis') and pi.get('serial_number'):
            member = as_vid(str(sub.get('name') or key.split(',')[-1]).split('/')[0]) or 1
            u['members'].setdefault(member, {})['serial'] = pi['serial_number']
            u['members'][member]['part'] = pi.get('part_number')
            u['serials'].add(pi['serial_number'])
    vsf = got.get('vsf') or {}
    for key, m in (vsf.items() if isinstance(vsf, dict) else []):
        if isinstance(m, dict) and as_vid(key) is not None:
            u['members'].setdefault(as_vid(key), {}).update(role=m.get('role'), status=m.get('status'))
    u['stacked'] = bool(vsf)

    vl = got.get('vlans') or {}
    for key, v in (vl.items() if isinstance(vl, dict) else []):
        vid = as_vid((v or {}).get('id', key)) if isinstance(v, dict) else as_vid(key)
        if vid is not None:
            u['vlans'][vid] = (v or {}).get('name') if isinstance(v, dict) else None

    lag_of = {}
    for i in ifs:
        if i.get('type') == 'lag' or str(i.get('name', '')).startswith('lag'):
            for member in (i.get('interfaces') or {}):
                lag_of[norm(member)] = norm(i['name'])
    for i in ifs:
        name = str(i.get('name') or '')
        if not name:
            continue
        mode = i.get('applied_vlan_mode') or i.get('vlan_mode')
        tag = refs(i.get('applied_vlan_tag') or i.get('vlan_tag'))
        trunks = refs(i.get('applied_vlan_trunks') or i.get('vlan_trunks'))
        native = min(tag) if tag else None
        p = {'enabled': configured_enabled(i), 'oper_block': oper_block(i),
             'description': i.get('description') or '', 'mtu': as_vid(i.get('mtu')),
             'lag': lag_of.get(norm(name)), 'mode': None, 'untagged': None, 'tagged': None,
             'ips': set(), 'hosts_only': False,
             'vrf': next(iter(i['vrf']), None) if isinstance(i.get('vrf'), dict) and i['vrf'] else None}
        if mode == 'access':
            p.update(mode='access', untagged=native)
        elif mode in ('native-untagged', 'native-tagged'):
            if trunks:
                p.update(mode='tagged', untagged=native, tagged=trunks - ({native} if native else set()))
            else:
                p.update(mode='tagged-all', untagged=native)
        if i.get('ip4_address'):
            p['ips'].add(str(ipaddress.ip_interface(i['ip4_address'])))
        sec = i.get('ip4_address_secondary') or []
        for a2 in (sec if isinstance(sec, (list, dict)) else [sec]):
            try:
                p['ips'].add(str(ipaddress.ip_interface(a2)))
            except ValueError:
                pass
        for v6 in (i.get('ip6_addresses') or {}):
            try:
                p['ips'].add(str(ipaddress.ip_interface(v6)))
            except ValueError:
                pass
        u['ports'][norm(name)] = p
        pm = i.get('pm_info') or {}
        if pm.get('vendor_serial_number') or pm.get('vendor_part_number'):
            u['transceivers'][norm(name)] = {
                'port': name, 'vendor': (pm.get('vendor_name') or '').strip(),
                'part': (pm.get('vendor_part_number') or '').strip(),
                'parts': {norm(str(v)) for v in (pm.get('product_number'), pm.get('part_number'),
                                                 pm.get('vendor_part_number')) if v},
                'hpe_part': bool(pm.get('product_number') or pm.get('part_number')),
                'product': (pm.get('product_number') or pm.get('part_number') or '').strip(),
                'serial': (pm.get('vendor_serial_number') or '').strip()}
    if u['mgmt_ip']:
        u['ports'].setdefault('mgmt', {'enabled': None, 'description': None, 'mtu': None, 'lag': None,
                                       'mode': None, 'untagged': None, 'tagged': None,
                                       'ips': set(), 'hosts_only': False})['ips'].add(u['mgmt_ip'])

    lldp = got.get('lldp') or {}
    for local, nbrs in (lldp.items() if isinstance(lldp, dict) else []):
        for n in (nbrs.values() if isinstance(nbrs, dict) else []):
            if not isinstance(n, dict):
                continue
            ni = n.get('neighbor_info') or {}
            u['lldp'].append({'local': local, 'name': pick(ni, 'chassis_name', 'system_name'),
                              'port': n.get('port_id'), 'port_alt': pick(ni, 'port_description')})
    return u


def unit_from_central(sw):
    """The same shape from Central's monitoring data (fallback when unreachable)."""
    u = {'source': 'central', 'hostname': pick(sw, 'name'), 'firmware': pick(sw, 'firmware_version'),
         'mgmt_ip': None, 'members': {}, 'serials': {pick(sw, 'serial')} - {None},
         'stacked': bool(pick(sw, 'stack_id')), 'ports': {}, 'vlans': {}, 'transceivers': None,
         'lldp': sw.get('lldp')}
    for key, p in (sw.get('ports') or {}).items():
        u['ports'][key] = dict(p, description=None, mtu=None, lag=None, ips=set(), hosts_only=True)
    for vid, v in (sw.get('vlans') or {}).items():
        u['vlans'][vid] = v['name']
        if v['ips']:
            u['ports'].setdefault(f'vlan{vid}', {
                'enabled': None, 'description': None, 'mtu': None, 'lag': None, 'mode': None,
                'untagged': None, 'tagged': None, 'ips': set(), 'hosts_only': True})['ips'].update(v['ips'])
    return u


# =============================================================================
# NetBox side, grouped the way the switches are: one unit per switch or stack
# =============================================================================
def netbox_units(nbdata):
    vcs = {v['id']: v for v in nbdata.get('virtual_chassis', [])}
    units, seen = [], set()
    for d in nbdata['devices']:
        if d['id'] in seen:
            continue
        vc = (d.get('virtual_chassis') or {}).get('id')
        members = [x for x in nbdata['devices'] if vc and (x.get('virtual_chassis') or {}).get('id') == vc] or [d]
        seen |= {m['id'] for m in members}
        members.sort(key=lambda m: m.get('vc_position') or 0)
        ip = next((((m.get('primary_ip4') or {}).get('address') or '').split('/')[0]
                   for m in members if m.get('primary_ip4')), None)
        units.append({'label': (vcs.get(vc) or {}).get('name') or members[0]['name'], 'vc': vcs.get(vc),
                      'devices': members, 'ip': ip, 'site': members[0].get('site') or {},
                      'serials': {norm(m.get('serial')) for m in members if m.get('serial')}})
    return units


CATS = [
    ('inventory', 'Inventory'),
    ('stacks', 'Stacks (VSF)'),
    ('ports', 'Ports'),
    ('vlans', 'VLANs'),
    ('ips', 'Interface IPs'),
    ('transceivers', 'Transceivers'),
    ('cables', 'Connections (LLDP)'),
    ('alerts', 'Operational alerts (enabled ports the switch has blocked)'),
    ('only_central', 'In Central, not in NetBox'),
    ('only_netbox', 'Not read from any source'),
    ('skipped', 'Not compared'),
]


def compare_unit(nu, u, nbdata, idx, f, compared):
    """Compare one NetBox switch/stack (nu) with what a source says (u)."""
    label, devs = nu['label'], nu['devices']
    src = '' if u['source'] == 'switch' else ' (Central)'
    compared['switches'] += 1
    compared[f'from {u["source"]}'] += 1

    # -- inventory and stack --------------------------------------------------
    names = {norm(d['name']) for d in devs} | {norm(label)}
    if u['hostname'] and norm(u['hostname']) not in names:
        f['inventory'].append(f'{label}: hostname on the switch is "{u["hostname"]}"{src}')
    fw = u.get('firmware')
    for d in devs:
        cf = d.get('custom_fields') or {}
        for k in ('software_version', 'firmware', 'firmware_version', 'os_version'):
            if cf.get(k) and fw and str(cf[k]) != str(fw):
                f['inventory'].append(f'{d["name"]}: firmware {cf[k]} in NetBox, {fw} on the switch')
    nb_serials = {norm(d.get('serial')) for d in devs if d.get('serial')}
    sw_serials = {norm(s) for s in u['serials'] if s}
    for s in sorted(sw_serials - nb_serials):
        f['inventory' if not u['stacked'] else 'stacks'].append(
            f'{label}: serial {s.upper()} on the switch is not in NetBox (new or replaced unit?){src}')
    if u['source'] == 'switch':
        for s in sorted(nb_serials - sw_serials):
            f['inventory' if not u['stacked'] else 'stacks'].append(
                f'{label}: serial {s.upper()} is in NetBox but not on the switch (removed or replaced?)')
    if u['stacked'] or nu['vc']:
        compared['stacks'] += 1
        if u['stacked'] and not nu['vc']:
            f['stacks'].append(f'{label}: a {len(u["members"])}-member stack on the switch, '
                               f'no virtual chassis in NetBox')
        elif nu['vc'] and u['source'] == 'switch' and not u['stacked']:
            f['stacks'].append(f'{label}: virtual chassis in NetBox, the switch reports no stack')
        elif u['members']:
            if len(u['members']) != len(devs):
                f['stacks'].append(f'{label}: {len(devs)} members in NetBox, {len(u["members"])} on the switch')
            by_pos = {d.get('vc_position'): d for d in devs}
            for n, m in sorted(u['members'].items()):
                d = by_pos.get(n)
                if m.get('serial') and d and norm(d.get('serial')) != norm(m['serial']):
                    f['stacks'].append(f'{label}: member {n} is {m["serial"]} on the switch, '
                                       f'{d.get("serial") or "no serial"} ({d["name"]}) in NetBox')
                if m.get('status') and str(m['status']).lower() not in ('ready', 'up'):
                    f['stacks'].append(f'{label}: member {n} status "{m["status"]}" on the switch')
            master = ((nu['vc'] or {}).get('master') or {}).get('id')
            cond = next((n for n, m in u['members'].items() if str(m.get('role')).lower() in ('conductor', 'commander', 'master')), None)
            if master and cond and (by_pos.get(cond) or {}).get('id') != master:
                f['stacks'].append(f'{label}: conductor is member {cond} on the switch; NetBox master is '
                                   f'{next((d["name"] for d in devs if d["id"] == master), "?")} '
                                   f'(normal after a failover)')

    # -- ports ----------------------------------------------------------------
    nb_if = {}
    for d in devs:
        nb_if.update(idx['if_by_dev'][d['id']])
    for key, cp in sorted(u['ports'].items()):
        ni = nb_if.get(key)
        if not ni:
            if '/' in key or key.startswith(('lag', 'vlan', 'loopback')):
                f['ports'].append(f'{label}: interface {key} is on the switch, not in NetBox{src}')
            continue
        compared['interfaces'] += 1
        where = f'{label} {ni["name"]}'
        if cp['description'] and (ni.get('description') or '') != cp['description']:
            # (an empty switch description never counts: NetBox's is kept as documentation)
            f['ports'].append(f'{where}: description "{ni.get("description") or ""}" in NetBox, '
                              f'"{cp["description"]}" on the switch')
        if cp.get('oper_block'):
            f['alerts'].append(f'{where}: {cp["oper_block"]}')
        if cp['enabled'] is not None and ni.get('enabled') != cp['enabled']:
            f['ports'].append(f'{where}: {"enabled" if ni.get("enabled") else "disabled"} in NetBox, '
                              f'admin {"up" if cp["enabled"] else "down"} on the switch{src}')
        if cp['mtu'] and ni.get('mtu') and ni['mtu'] != cp['mtu']:
            f['ports'].append(f'{where}: MTU {ni["mtu"]} in NetBox, {cp["mtu"]} on the switch')
        nb_mode = (ni.get('mode') or {}).get('value')
        nb_u = (ni.get('untagged_vlan') or {}).get('vid')
        nb_t = {v['vid'] for v in ni.get('tagged_vlans') or []}
        default = cp['mode'] == 'access' and cp['untagged'] == 1 and not nb_mode
        if cp['lag'] or ni.get('lag'):
            # a LAG member reports its LAG's VLANs; NetBox keeps them on the LAG.
            # Central doesn't say which LAG a port is in, so NetBox's membership counts too.
            cp = dict(cp, mode=None, untagged=None, tagged=None)
        if cp['mode'] and nb_mode != cp['mode'] and not default:
            f['ports'].append(f'{where}: mode {nb_mode or "none"} in NetBox, {cp["mode"]} on the switch{src}')
        if cp['untagged'] and nb_u != cp['untagged'] and not default and not (cp['untagged'] == 1 and not nb_u):
            f['ports'].append(f'{where}: untagged VLAN {nb_u or "none"} in NetBox, {cp["untagged"]} on the switch{src}')
        if cp['mode'] == 'tagged' and cp['tagged'] is not None and nb_mode == 'tagged':
            miss, extra = cp['tagged'] - nb_t, nb_t - cp['tagged'] - ({cp['untagged']} if cp['untagged'] else set())
            if miss or extra:
                f['ports'].append(f'{where}: tagged VLANs in NetBox ' + '; '.join(
                    ([f'missing {ranges(miss)}'] if miss else []) + ([f'extra {ranges(extra)}'] if extra else [])))
        if u['source'] == 'switch':
            nb_lag = norm((ni.get('lag') or {}).get('name'))
            if (cp['lag'] or '') != (nb_lag or ''):
                f['ports'].append(f'{where}: LAG {nb_lag or "none"} in NetBox, {cp["lag"] or "none"} on the switch')
        nb_ips = idx['ips_by_if'].get(ni['id'], set())
        if u['source'] == 'switch' and not any(':' in x for x in cp['ips']):
            nb_ips = {x for x in nb_ips if ':' not in x}        # no IPv6 read from the switch
        if nu.get('ip'):
            nb_ips_cmp = {x for x in nb_ips if x.split('/')[0] != nu['ip'].split(':')[0]} if not cp['ips'] else nb_ips
        else:
            nb_ips_cmp = nb_ips
        if cp['ips']:
            have = {x.split('/')[0] for x in nb_ips} if cp['hosts_only'] else nb_ips
            want = {x.split('/')[0] for x in cp['ips']} if cp['hosts_only'] else cp['ips']
            if (want - have) if cp['hosts_only'] else (have != want):
                f['ips'].append(f'{where}: {", ".join(sorted(nb_ips)) or "none"} in NetBox, '
                                f'{", ".join(sorted(cp["ips"]))} on the switch{src}')
        elif nb_ips_cmp and u['source'] == 'switch' and key != 'mgmt':
            # (an address learned by DHCP isn't in ip4_address; the one we logged in to is skipped)
            f['ips'].append(f'{where}: {", ".join(sorted(nb_ips_cmp))} in NetBox, none on the switch')
    if u['source'] == 'switch':
        for key, ni in sorted(nb_if.items()):
            if key not in u['ports'] and key != 'mgmt' and ('/' in key or key.startswith(('lag', 'vlan', 'loopback'))):
                f['ports'].append(f'{label}: interface {ni["name"]} is in NetBox, not on the switch')

    # -- VLANs (per site, collected here, compared at the end) ----------------
    for vid, name in u['vlans'].items():
        # every switch's name is kept: one switch out of step with the others must show up
        idx['site_vlans'][nu['site'].get('id')].setdefault(vid, defaultdict(list))[name or ''].append(label)

    # -- transceivers vs inventory items -----------------------------------
    if u['transceivers'] is not None:
        compared['transceivers'] += len(u['transceivers'])
        inv = [x for d in devs for x in idx['inv_by_dev'][d['id']]]
        by_serial = {norm(x.get('serial')): x for x in inv if x.get('serial')}
        for key, t in sorted(u['transceivers'].items()):
            x = by_serial.get(norm(t['serial']))
            if not x:
                f['transceivers'].append(f'{label} {t["port"]}: {t["vendor"]} {t["part"]} serial '
                                         f'{t["serial"]} on the switch, not in NetBox')
            elif (t['part'] and x.get('part_id') and norm(x['part_id']) not in t.get('parts', {norm(t['part'])})
                  and t.get('hpe_part', True)):
                # NetBox keeps the HPE product number (J9281D); a switch that only reports the
                # OEM part (10119467-2010LF) can't confirm or contradict it. Serial matched already.
                f['transceivers'].append(f'{label} {t["port"]}: part {x["part_id"]} in NetBox, {t["part"]} on the switch')
        live = {norm(t['serial']) for t in u['transceivers'].values()}
        for x in inv:
            if x.get('serial') and norm(x['serial']) not in live and \
                    re.search(r'sfp|qsfp|xcvr|transceiver|optic', f'{x.get("name")} {x.get("part_id")} '
                              f'{(x.get("role") or {}).get("name", "")}', re.I):
                f['transceivers'].append(f'{label}: {x.get("name")} serial {x["serial"]} is in NetBox, '
                                         f'not in any port on the switch (removed?)')

    # -- LLDP neighbours vs cables --------------------------------------------
    for n in u.get('lldp') or []:
        ni = nb_if.get(norm(n['local']))
        if not ni or not n['name']:
            continue
        compared['neighbours'] += 1
        peers = ni.get('link_peers') or []
        pdev = {short((p.get('device') or {}).get('name')) for p in peers}
        pport = {norm(p.get('name')) for p in peers}
        if not peers:
            f['cables'].append(f'{label} {ni["name"]}: no cable in NetBox, LLDP sees '
                               f'{n["name"]} {n["port_alt"] or n["port"] or ""}'.rstrip())
        elif short(n['name']) not in pdev:
            f['cables'].append(f'{label} {ni["name"]}: cabled to {", ".join(sorted(pdev))} in NetBox, '
                               f'LLDP sees {n["name"]}')
        elif not ({norm(n['port']), norm(n['port_alt'])} & pport):
            f['cables'].append(f'{label} {ni["name"]}: to {n["name"]} {", ".join(sorted(pport))} in NetBox, '
                               f'LLDP says {n["port"] or n["port_alt"]}')


def switch_list(sws, show=3):
    sws = sorted(set(sws))
    return ', '.join(sws[:show]) + (f' and {len(sws) - show} more' if len(sws) > show else '')


def finish_vlans(nbdata, idx, f, compared, complete_sites=None):
    for site_id, cv in idx['site_vlans'].items():
        nb_v = site_vlans(nbdata, site_id)
        site = next(((d.get('site') or {}).get('name') for d in nbdata['devices']
                     if (d.get('site') or {}).get('id') == site_id), str(site_id))
        compared['sites'] += 1
        for vid, by_name in sorted(cv.items()):
            if vid == 1 and vid not in nb_v:
                continue
            if vid not in nb_v:
                names = sorted(n for n in by_name if n) or ['']
                sws = sorted({sw for v in by_name.values() for sw in v})
                f['vlans'].append(f'{site}: VLAN {vid} "{" / ".join(names)}" is on {switch_list(sws)}, not in NetBox')
                continue
            if vid == 1:
                continue
            nb_name = nb_v[vid].get('name') or ''
            for vname, sws in sorted(by_name.items()):
                if vname and vname != nb_name:      # a switch with no name for it says nothing
                    f['vlans'].append(f'{site}: VLAN {vid} is "{nb_name}" in NetBox, "{vname}" on {switch_list(sws)}')
        if complete_sites is not None and site_id not in complete_sites:
            continue                    # not every switch here was read: absence proves nothing
        # only VLANs NetBox has on an Aruba switch port here: site VLANs that only
        # firewalls, Nexus or VMs use are not expected on the switches
        site_devs = {d['id'] for d in nbdata['devices'] if (d.get('site') or {}).get('id') == site_id}
        used = set()
        for i in nbdata['interfaces']:
            if (i.get('device') or {}).get('id') in site_devs:
                if (i.get('untagged_vlan') or {}).get('vid'):
                    used.add(i['untagged_vlan']['vid'])
                used |= {v.get('vid') for v in i.get('tagged_vlans') or []}
        for vid in sorted((set(nb_v) - set(cv)) & used):
            f['vlans'].append(f'{site}: VLAN {vid} "{nb_v[vid].get("name")}" is in NetBox, on no switch at this site')


def index_netbox(nbdata):
    idx = {'if_by_dev': defaultdict(dict), 'ips_by_if': defaultdict(set),
           'inv_by_dev': defaultdict(list), 'site_vlans': defaultdict(dict)}
    for i in nbdata['interfaces']:
        idx['if_by_dev'][i['device']['id']][norm(i['name'])] = i
    for a in nbdata['ips']:
        if a.get('assigned_object_type') == 'dcim.interface' and a.get('assigned_object_id'):
            idx['ips_by_if'][a['assigned_object_id']].add(str(ipaddress.ip_interface(a['address'])))
    for x in nbdata.get('inventory', []):
        idx['inv_by_dev'][(x.get('device') or {}).get('id')].append(x)
    return idx



def running_config(c, serial, timeout=90):
    """'show running-config' through the troubleshooting API, or (None, why).

    Central queues the command, the switch runs it, and the output is fetched by
    session id. It is a read-only show command, but the API user needs a role
    that allows troubleshooting (View Only may not).
    """
    path = c.ep('troubleshoot', serial=serial)
    body = json.dumps({'device_type': 'CX', 'commands': [{'command_id': SHOW_RUNNING}]}).encode()
    st, res = c.request('POST', path, {'device_type': 'CX'}, body)
    sid = pick(res, 'session_id') if isinstance(res, dict) else None
    if st not in (200, 201, 202) or not sid:
        return None, f'start HTTP {st}: {str(res)[:120]}'
    end = time.time() + timeout
    while time.time() < end:
        time.sleep(3)
        st, res = c.get(path, {'session_id': sid})
        if st != 200 or not isinstance(res, dict):
            return None, f'fetch HTTP {st}'
        if str(res.get('status', '')).upper() in ('COMPLETED', 'COMPLETE', 'DONE'):
            out = res.get('output') or ''
            if isinstance(out, list):
                out = '\n'.join(str(x) for x in out)
            return (out, None) if out.strip() else (None, 'completed with empty output')
        if str(res.get('status', '')).upper() in ('FAILED', 'ERROR'):
            return None, f'failed: {str(res.get("message") or res)[:120]}'
    return None, 'timed out'


def read_region(c, limit=None, with_config=False):
    switches = c.switches(limit)
    st, body = c.get(c.ep('stacks'), {'limit': 1000})
    stacks = records(body) if st == 200 else []
    first_of_stack = set()
    for sw in switches:
        serial, sid = pick(sw, 'serial'), pick(sw, 'stack_id')
        sw['stack_primary'] = sid not in first_of_stack if sid else None
        if sid:
            first_of_stack.add(sid)
        if sid and not sw['stack_primary']:
            continue                    # a stack's ports, VLANs and LLDP are read once
        members = [x for x in switches if sid and pick(x, 'stack_id') == sid] or [sw]
        port_rows = []
        for m in members:               # each member reports its own ports
            st, body = c.get(c.ep('ports', serial=pick(m, 'serial')))
            port_rows += records(body) if st == 200 else []
        st, body = c.get(c.ep('vlan', serial=serial))
        if st != 200 and sid:
            st, body = c.get(c.ep('stack_vlan', stack_id=sid))
        vlan_rows = records(body) if st == 200 else []
        st, body = c.get(c.ep('lldp', serial=serial))
        if st != 200 and sid:
            st, body = c.get(c.ep('stack_lldp', stack_id=sid))
        sw['lldp'] = lldp_from_monitoring(records(body)) if st == 200 else None
        sw['ports'] = ports_from_monitoring(port_rows, vlan_rows)
        sw['vlans'] = vlans_from_monitoring(vlan_rows)
        sw['cfg'] = None
        if with_config:
            text, why = running_config(c, serial)
            sw['cfg'] = parse_cx(text) if text else None
            sw['cfg_error'] = why
    return switches, stacks



def regions_from_env(only=()):
    out = {}
    for path in sorted(glob.glob(ENV_GLOB)):
        r = os.path.basename(path)[len('aruba-'):-len('.env')]
        if r in ('switch', 'netbox'):   # switch credentials and the write token, not Central regions
            continue
        if only and r not in only:
            continue
        try:
            if not read_env(path).get('CENTRAL_BASE_URL'):
                print(f'skipping {path}: CENTRAL_BASE_URL is not set', file=sys.stderr)
                continue
        except OSError:
            pass                        # unreadable: let Central() report it
        out[r] = path
    return out


# =============================================================================
# probe
# =============================================================================
def shape(body):
    if isinstance(body, dict):
        recs = records(body)
        keys = ', '.join(sorted(body)[:12])
        if recs:
            return (f'object {{{keys}}}; {len(recs)} record(s), fields: '
                    + ', '.join(sorted(recs[0])[:25]))
        return f'object {{{keys}}}'
    if isinstance(body, list):
        return f'list of {len(body)}' + (
            f', fields: {", ".join(sorted(body[0])[:25])}' if body and isinstance(body[0], dict) else '')
    text = str(body)
    return f'text, {len(text.splitlines())} lines'


def probe(regions, outdir, with_config=False):
    """Shapes only - field names and counts, never values - so it is safe to paste."""
    rc = 0
    for region, env in regions.items():
        print(f'\n== {region}')
        try:
            c = Central(region, env)
            sw = c.switches()
        except CentralError as e:
            print(f'  FAIL  {e}')
            rc = 2
            continue
        print(f'  token     ok{" (refreshed, new pair cached)" if c.refreshed else ""}')
        types = Counter(str(pick(s, 'switch_type', 'type', default='?')) for s in sw)
        stacks = {pick(s, 'stack_id') for s in sw if pick(s, 'stack_id')}
        print(f'  switches  {len(sw)}  ({", ".join(f"{n} {t}" for t, n in types.most_common())}; '
              f'{len(stacks)} stack(s))')
        if sw:
            print(f'            fields: {", ".join(sorted(sw[0])[:30])}')
        os.makedirs(os.path.join(outdir, 'probe', region), mode=0o750, exist_ok=True)
        sample = next((s for s in sw if 'cx' in str(pick(s, 'switch_type', default='')).lower()),
                      sw[0] if sw else None)
        if not sample:
            continue
        serial = pick(sample, 'serial')
        for name in ('ports', 'vlan', 'lldp', 'stacks'):
            paths = [c.ep(name, serial=serial)] + [
                p.format(serial=serial) for p in ALTERNATIVES.get(name, [])]
            for path in paths:
                st, body = c.get(path)
                generic = re.sub(re.escape(serial), '{serial}', path)
                if st == 200:
                    print(f'  {name:<9} 200  {generic}  -> {shape(body)}')
                    with open(os.path.join(outdir, 'probe', region, f'{name}.json'), 'w') as fh:
                        json.dump(body, fh, indent=1, default=str)
                    if path != c.ep(name, serial=serial):
                        print(f'            use it: add ARUBA_EP_{name.upper()}={generic} to the region file')
                    break
                print(f'  {name:<9} {st}  {generic}')
        if with_config:
            text, why = running_config(c, serial)
            if text:
                p = parse_cx(text)
                print(f'  config    ok   show running-config: {len(text.splitlines())} lines; parsed '
                      f'{len(p["ifaces"])} interfaces, {len(p["vlans"])} VLANs, '
                      f'{sum(1 for i in p["ifaces"].values() if i["description"])} descriptions')
            else:
                print(f'  config    FAIL show running-config: {why}')
        print(f'  api calls {c.calls}   samples: {os.path.join(outdir, "probe", region)}/ (keep on the server)')
    return rc


# =============================================================================
# report
# =============================================================================
def report_lib():
    sys.path.insert(0, HERE)
    import netbox_sync_report as r      # same look, same mail path, same redaction
    return r


SYNC_CATS = [('held_run', 'RUN HELD BY THE GUARD'), ('failed', 'Write failed'),
             ('written', 'Written to NetBox'), ('planned', 'Planned (plan only, not written)'),
             ('held', 'Not written (held)')]
SHADOW_NOTE = ('Every difference is either a mapping to fix before writes are '
               'enabled, or a real change since the manual import.')
SYNC_NOTE = ('Remaining differences are ones write mode does not change: removals are '
             'never written, and hostnames, stacks, VLAN names and cables are report-only.')


def build_report(findings, compared, region_info, host, mode=None, subj=None):
    total = sum(len(v) for k, v in findings.items() if k not in ('skipped',) + tuple(k for k, _ in SYNC_CATS))
    subj = subj or (f'[Aruba shadow] {total} difference{"s" if total != 1 else ""} on '
                    f'{compared.get("switches", 0)} switches' if total else
                    f'[Aruba shadow] no differences on {compared.get("switches", 0)} switches')
    sync = mode is not None
    text = [f'host            {host}',
            f'mode            {mode or "shadow - read only, nothing was written"}',
            'sources         ' + '; '.join(f'{r}: {n}' for r, n in region_info.items()),
            'compared        ' + ', '.join(f'{v} {k}' for k, v in compared.items()), '']
    for key, title in (SYNC_CATS + [(k, f'Still different: {t}') for k, t in CATS] if sync else CATS):
        rows = findings.get(key) or []
        if not rows:
            continue
        text.append(f'{title} ({len(rows)})')
        lines = group_rows(rows)
        text += [f'  {r}' for r in lines[:MAX_LINES]]
        if len(lines) > MAX_LINES:
            text.append(f'  ... {len(lines) - MAX_LINES} more lines in the attached log')
        text.append('')
    text.append(SYNC_NOTE if sync else SHADOW_NOTE)
    return subj, '\n'.join(text) + '\n', total


def build_html(r, subj, findings, compared, region_info, host, mode=None):
    sync = mode is not None
    bad = bool(findings.get('failed') or findings.get('held_run'))
    ok = not any(v for k, v in findings.items() if k not in ('skipped', 'written'))
    fg, bg, _ = r.TONES['bad' if bad else 'ok' if ok else 'warn']
    head = subj.split('] ', 1)[-1]
    out = [r._row(
        f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>'
        f'<td style="background:{bg};border-left:3px solid {fg};padding:11px 14px;font-family:{r.SANS}">'
        f'<span style="font-size:15px;font-weight:700;color:{fg}">{"SYNC" if sync else "SHADOW"}</span>'
        f'<span style="font-size:14px;color:{r.INK}">&nbsp; &nbsp;{r._esc(head)}</span>'
        f'</td></tr></table>')]
    facts = [('Host', host), ('Mode', mode or 'read only - nothing written'),
             ('Sources', '; '.join(f'{k}: {v}' for k, v in region_info.items())),
             ('Compared', ', '.join(f'{v} {k}' for k, v in compared.items()))]
    rows = ''.join(
        f'<tr><td width="120" style="{"" if i == 0 else f"border-top:1px solid {r.RULE};"}'
        f'padding:6px 14px 6px 0;font-family:{r.SANS};font-size:13px;color:{r.MUTE}">{r._esc(k)}</td>'
        f'<td style="{"" if i == 0 else f"border-top:1px solid {r.RULE};"}padding:6px 0;'
        f'font-family:{r.MONO};font-size:12px;color:{r.INK}">{r._esc(v)}</td></tr>'
        for i, (k, v) in enumerate(facts))
    out.append(r._row(f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" '
                      f'width="100%" style="margin-top:16px">{rows}</table>'))
    for key, title in (SYNC_CATS + [(k, f'Still different: {t}') for k, t in CATS] if sync else CATS):
        items = findings.get(key) or []
        if not items:
            continue
        lines = group_rows(items)
        shown = lines[:MAX_LINES] + ([f'... {len(lines) - MAX_LINES} more lines in the attached log']
                                     if len(lines) > MAX_LINES else [])
        out.append(r._section(f'{title} ({len(items)})'))
        tone = {'skipped': 'code', 'written': 'ok', 'failed': 'bad', 'held_run': 'bad'}.get(key, 'warn')
        out.append(r._row(r._block(shown, tone)))
    out.append(r._row(r._note(SYNC_NOTE if sync else SHADOW_NOTE)))
    inner = ''.join(out)
    return (f'<!doctype html><html><head><meta charset="utf-8">{r.RESET}</head>'
            f'<body style="background:{r.CANVAS}"><table role="presentation" cellpadding="0" '
            f'cellspacing="0" border="0" width="100%" style="background:{r.CANVAS}"><tr>'
            f'<td align="center" style="padding:20px 10px"><table role="presentation" class="wrap" '
            f'cellpadding="0" cellspacing="0" border="0" width="{r.WIDTH}" style="width:{r.WIDTH}px;'
            f'background:{r.CARD};border:1px solid {r.RULE}"><tr><td style="padding:18px 20px 22px">'
            f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">'
            f'{inner}</table></td></tr></table></td></tr></table></body></html>')


# -- sync report: the same layout as the vCenter sync email ------------------
OBJ_LABEL = {('dcim.interface', 'update'): 'interface updated',
             ('dcim.device', 'update'): 'device updated',
             ('ipam.ipaddress', 'create'): 'IP address created',
             ('ipam.ipaddress', 'update'): 'IP address updated',
             ('dcim.inventoryitem', 'create'): 'transceiver created',
             ('dcim.inventoryitem', 'update'): 'transceiver updated'}


def _plural(label, n):
    word, _, rest = label.partition(' ')
    if word == 'IP':
        word, _, rest = label.partition(' address')
        return f'IP address{"es" if n != 1 else ""}{rest}'
    return f'{word}{"s" if n != 1 else ""} {rest}'.strip()


SWITCHISH = re.compile(r'(SW\d|ARBSW|ARBS\d|-CORE|-EDGE|LAG|UPLINK|GigabitEthernet|\bgi\d|\d+/\d+/\d+)', re.I)
APISH = re.compile(r'(\bAP\d|_AP\d|WAP|AP\d{3})', re.I)


def diff_summary(findings, top=6):
    """A few lines per category: what kind of difference, and on which switches."""
    out = []
    for key, title in CATS:
        rows = findings.get(key) or []
        if not rows or key in ('written', 'held', 'failed'):
            continue
        per = Counter(r.split(' ', 1)[0].rstrip(':') for r in rows)
        out.append(f'{title} ({len(rows)})')
        if key == 'cables':
            kind = Counter()
            for r in rows:
                m = re.search(r'LLDP (?:sees|says) (.+)$', r)
                seen = m.group(1) if m else ''
                if 'in NetBox,' in r and 'no cable' not in r:
                    kind['cabled differently in NetBox'] += 1
                elif SWITCHISH.search(seen):
                    kind['switch-to-switch links'] += 1
                elif APISH.search(seen):
                    kind['access points'] += 1
                else:
                    kind['other devices (phones, cameras, room kits...)'] += 1
            out.append('  ' + ' · '.join(f'{n} {k}' for k, n in kind.most_common()))
        if key == 'skipped':
            why = Counter(r.split(': ', 1)[1].split(';')[0] for r in rows if ': ' in r)
            out.append('  ' + ' · '.join(f'{n} read from Central only ({k})' for k, n in why.most_common()))
            out.append('  ' + ', '.join(sorted(per)))
        else:
            shown = per.most_common(top)
            more = len(per) - len(shown)
            out.append('  ' + ', '.join(f'{k} {n}' for k, n in shown)
                       + (f', +{more} more switches' if more > 0 else ''))
    return out


def full_log_text(full, subj, kind):
    """The whole run as plain text for the mail attachment: every line, nothing cut."""
    out = [subj, '=' * len(subj), '',
           f'run             {full.get("generated")}',
           f'mode            {kind}']
    out += [f'{k.lower():<16}{v}' for k, v in (full.get('sources') or {}).items()]
    out.append('compared        ' + ', '.join(f'{v} {k}' for k, v in (full.get('compared') or {}).items()))
    out.append('')
    findings = full.get('findings') or {}
    journal = full.get('journal') or []
    if journal:
        out.append(f'CHANGES WRITTEN ({sum(1 for e in journal if e.get("ok"))} ok, '
                   f'{sum(1 for e in journal if not e.get("ok"))} failed)')
        for e in journal:
            out.append(f'  [{"ok" if e.get("ok") else "FAIL " + str(e.get("status"))}] {e["text"]}')
            for k, v in (e.get('set') or {}).items():
                before = (e.get('before') or {}).get(k, '') if e.get('before') else '(new)'
                out.append(f'        {k}: {json.dumps(before)} -> {json.dumps(v)}')
            if e.get('error'):
                out.append(f'        error: {e["error"]}')
        out.append('')
    sections = (SYNC_CATS if kind == 'sync' else []) + [(k, t) for k, t in CATS]
    for key, title in sections:
        rows = findings.get(key) or []
        if not rows:
            continue
        out.append(f'{title.upper()} ({len(rows)})')
        out += [f'  {r}' for r in rows]
        out.append('')
    if kind == 'sync':
        out += ['Revert this run:', f'  aruba_sync.py undo /var/log/aruba-sync/{kind}-{full.get("generated")}.json --apply', '']
    return '\n'.join(out) + '\n'


def sync_summary(findings, journal, compared, info, run_held, plan_only, duration, path, host):
    """Everything both the text and the HTML mail need, worked out once."""
    ok_writes = [e for e in journal if e['ok']]
    by_type = Counter(OBJ_LABEL.get((e['obj'], e['op']), f'{e["obj"]} {e["op"]}') for e in ok_writes)
    fields = Counter(k for e in ok_writes if e['op'] == 'update' for k in e['set'])
    still = Counter({title: len(findings.get(k) or []) for k, title in CATS
                     if k != 'skipped' and findings.get(k)})
    failed, held, planned = findings.get('failed') or [], findings.get('held') or [], findings.get('planned') or []
    if failed:
        word, rest = 'FAILED', f'{len(failed)} write{"s" if len(failed) != 1 else ""} rejected by NetBox'
    elif run_held:
        word, rest = 'HELD', run_held.split(';')[0]
    else:
        bits = [f'{n} {_plural(k, n)}' for k, n in by_type.most_common()]
        if plan_only:
            bits = [f'{len(planned)} planned, nothing written']
        if held:
            bits.append(f'{len(held)} held')
        word, rest = 'OK', ', '.join(bits[:4]) if bits else 'no changes'
    dur = f' in {duration}' if duration else ''
    subj = f'[Aruba sync] {word} - {rest}{dur}'
    n_api = compared.get('from switch', 0)
    n_cen = compared.get('from central', 0)
    facts = [('Host', host), ('Duration', duration or '-'),
             ('Switches', f'{compared.get("switches", 0)} compared: {n_api} from the switch API'
                          + (f', {n_cen} from Central (report only)' if n_cen else '')),
             ('Guard', run_held or ('plan only, nothing written' if plan_only else
                                    f'under the limit ({len(journal)} of {MAX_WRITE_LABEL})')),
             ('Written as', 'svc-aruba-sync' if not plan_only else '-')]
    if info.get('Ignored'):
        facts.append(('Ignored', info['Ignored']))
    detail = diff_summary({k: v for k, v in findings.items()
                           if k in {c for c, _ in CATS} and v})
    return {'word': word, 'subj': subj, 'facts': facts, 'by_type': by_type, 'fields': fields, 'detail': detail,
            'written': [e['text'] for e in ok_writes], 'failed': failed, 'held': held,
            'planned': planned, 'still': still, 'path': path, 'host': host}


def sync_text(m):
    out = [f'{k.lower():<16}{v}' for k, v in m['facts']] + ['']
    out.append('Written to NetBox')
    if m['by_type']:
        out += [f'  {n:>4}  {k}' for k, n in m['by_type'].most_common()]
        out += [f'        {l}' for l in group_rows(m['written'])[:MAX_LINES]]
        if m['fields']:
            out.append('  fields: ' + ', '.join(f'{k} ({n})' for k, n in m['fields'].most_common()))
    else:
        out.append('  Nothing written.')
    out.append('')
    for key, title in (('failed', 'Write failures'), ('planned', 'Planned (plan only)'),
                       ('held', 'Not written (held)')):
        if m[key]:
            out.append(f'{title} ({len(m[key])})')
            out += [f'  {l}' for l in group_rows(m[key])[:MAX_LINES]]
            out.append('')
    out.append('Still different (not changed by the sync)')
    out += [f'  {n:>4}  {k}' for k, n in m['still'].most_common()] or ['  Nothing.']
    if m['detail']:
        out += [''] + [f'  {l}' for l in m['detail']]
    out += ['', 'Full detail', f'  {m["path"]}', '  journalctl -u aruba-sync.service --no-pager',
            f'  undo: aruba_sync.py undo {m["path"]} [--apply]']
    return '\n'.join(out) + '\n'


def sync_html(r, m):
    fg, bg, _ = r.TONES['ok' if m['word'] == 'OK' else 'bad']
    rest = m['subj'].split(' - ', 1)[-1]
    out = [r._row(
        f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%"><tr>'
        f'<td style="background:{bg};border-left:3px solid {fg};padding:11px 14px;font-family:{r.SANS}">'
        f'<span style="font-size:15px;font-weight:700;color:{fg};letter-spacing:.02em">{r._esc(m["word"])}</span>'
        f'<span style="font-size:14px;color:{r.INK}">&nbsp; &nbsp;{r._esc(rest)}</span>'
        f'</td></tr></table>')]
    rows = ''.join(
        f'<tr><td width="120" style="{"" if i == 0 else f"border-top:1px solid {r.RULE};"}'
        f'padding:6px 14px 6px 0;font-family:{r.SANS};font-size:13px;color:{r.MUTE};'
        f'line-height:18px;vertical-align:top">{r._esc(k)}</td>'
        f'<td style="{"" if i == 0 else f"border-top:1px solid {r.RULE};"}padding:6px 0;'
        f'font-family:{r.MONO};font-size:12px;color:{r.INK};line-height:18px">{r._esc(v)}</td></tr>'
        for i, (k, v) in enumerate(m['facts']))
    out.append(r._row(f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" '
                      f'width="100%" style="margin-top:16px">{rows}</table>'))
    if m['failed']:
        out.append(r._section(f'{len(m["failed"])} write{"s" if len(m["failed"]) != 1 else ""} rejected'))
        out.append(r._row(r._block(group_rows(m['failed'])[:MAX_LINES], 'bad')))
        out.append(r._row(r._note('HTTP 403 means the svc-aruba-sync permission is missing that object or action.')))
    out.append(r._section('Written to NetBox'))
    if m['by_type']:
        out.append(r._row(r._counts(m['by_type'], sum(m['by_type'].values()), 'changes')))
        if m['fields']:
            out.append(r._row(r._note('Fields changed: ' + ', '.join(
                f'{k} ({n})' for k, n in m['fields'].most_common()))))
        lines = group_rows(m['written'])
        out.append(r._row('<div style="height:8px"></div>' + r._block(
            lines[:MAX_LINES] + ([f'... {len(lines) - MAX_LINES} more in the attached log'] if len(lines) > MAX_LINES else []),
            'code')))
    else:
        out.append(r._row(r._note('Nothing written.', size=13)))
    for key, title, tone, note in (
            ('planned', 'Planned (plan only, not written)', 'code', None),
            ('held', 'Not written (held)', 'warn',
             'Held changes need a look: a VLAN or LAG missing in NetBox, an IP used elsewhere, '
             'or too many serial changes in one run.')):
        if m[key]:
            lines = group_rows(m[key])
            out.append(r._section(f'{title} ({len(m[key])})'))
            out.append(r._row(r._block(lines[:MAX_LINES] + (
                [f'... {len(lines) - MAX_LINES} more in the attached log'] if len(lines) > MAX_LINES else []), tone)))
            if note:
                out.append(r._row(r._note(note)))
    out.append(r._section('Still different'))
    if m['still']:
        out.append(r._row(r._counts(m['still'], sum(m['still'].values()), 'differences')))
        if m['detail']:
            out.append(r._row('<div style="height:8px"></div>' + r._block(m['detail'], 'warn')))
        out.append(r._row(r._note('Not changed by the sync: cables, removals, hostnames, stacks and VLAN '
                                  'names are report-only, and Central-read switches are never written. '
                                  'Every line is in the attached log (.txt).')))
    else:
        out.append(r._row(r._note('Nothing.', size=13)))
    out.append(r._section('Full detail'))
    out.append(r._row(r._block([m['path'], 'journalctl -u aruba-sync.service --no-pager',
                                f'aruba_sync.py undo {m["path"]} [--apply]'])))
    out.append(r._row(f'<div style="font-family:{r.SANS};font-size:11px;color:{r.FAINT};'
                      f'line-height:16px;padding-top:18px">aruba_sync.py on {r._esc(m["host"])} '
                      f'</div>'))
    inner = ''.join(out)
    return (f'<!doctype html><html><head><meta charset="utf-8">{r.RESET}</head>'
            f'<body style="background:{r.CANVAS}"><table role="presentation" cellpadding="0" '
            f'cellspacing="0" border="0" width="100%" style="background:{r.CANVAS}"><tr>'
            f'<td align="center" style="padding:20px 10px"><table role="presentation" class="wrap" '
            f'cellpadding="0" cellspacing="0" border="0" width="{r.WIDTH}" style="width:{r.WIDTH}px;'
            f'background:{r.CARD};border:1px solid {r.RULE}"><tr><td style="padding:18px 20px 22px">'
            f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">'
            f'{inner}</table></td></tr></table></td></tr></table></body></html>')


# =============================================================================
# main
# =============================================================================
def write_client(w):
    """NetBox client with the svc-aruba-sync token, or None (nothing is written without it)."""
    try:
        env = read_env(w.WRITE_ENV)
        nbenv = read_env(NETBOX_ENV)
        return w.NetBoxWriter(os.environ.get('NETBOX_URL') or env.get('NETBOX_URL')
                              or nbenv.get('NETBOX_URL', 'https://netbox.example.com'), env['NETBOX_TOKEN'])
    except (OSError, KeyError):
        print(f'{w.WRITE_ENV} missing or has no NETBOX_TOKEN: nothing will be written', file=sys.stderr)
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('mode', choices=('probe', 'shadow', 'sync', 'undo'))
    ap.add_argument('journal', nargs='?', help='undo: the sync-<stamp>.json of the run to revert')
    ap.add_argument('--apply', action='store_true', help='undo: really revert (default: show what would be)')
    ap.add_argument('--max-changes', type=int, default=None,
                    help='sync: hold the run above this many changes (default 40)')
    ap.add_argument('--plan-only', action='store_true', help='sync: plan and report, write nothing')
    ap.add_argument('--region', action='append', default=[])
    ap.add_argument('--only', help='compare only switches whose name contains this (testing)')
    ap.add_argument('--source', choices=('both', 'switch', 'central'), default='both',
                    help='switch REST API, Central, or both (default: switch first, Central as fallback)')
    ap.add_argument('--limit', type=int, help='Central switches per region (testing)')
    ap.add_argument('--dry-run', action='store_true', help='print the report, do not mail it')
    ap.add_argument('--with-config', action='store_true',
                    help='Central fallback only: also read show running-config through the '
                         'troubleshooting API')
    ap.add_argument('--outdir', default=OUTDIR)
    a = ap.parse_args(argv)
    t0 = time.time()

    sys.path.insert(0, HERE)
    import aruba_write as w
    if a.mode == 'undo':
        if not a.journal:
            print('undo needs the sync-<stamp>.json of the run to revert', file=sys.stderr)
            return 1
        nbw = write_client(w)
        if not nbw:
            return 3
        journal = json.load(open(a.journal, encoding='utf-8')).get('journal', [])
        for line in w.undo(nbw, journal, a.apply):
            print(line)
        if not a.apply:
            print('\n(dry run: add --apply to revert)')
        return 0

    regions = regions_from_env(a.region) if a.source != 'switch' else {}
    os.makedirs(a.outdir, mode=0o750, exist_ok=True)
    if a.mode == 'probe':
        if not regions:
            print(f'no region files match {ENV_GLOB}', file=sys.stderr)
            return 2
        return probe(regions, a.outdir, a.with_config)

    # -- shadow -------------------------------------------------------------
    rc, secrets, info = 0, set(), {}
    try:
        nbenv = read_env(NETBOX_ENV)
        nb = NetBox(os.environ.get('NETBOX_URL') or nbenv.get('NETBOX_URL', 'https://netbox.example.com'),
                    os.environ.get('NETBOX_TOKEN') or nbenv['NETBOX_TOKEN'])
        nbdata = load_netbox(nb)
    except (OSError, KeyError, urllib.error.URLError) as e:
        print(f'cannot read NetBox: {e}', file=sys.stderr)
        return 3
    units = netbox_units(nbdata)
    site_total = Counter(nu['site'].get('id') for nu in units)   # switches per site, before --only
    site_done = Counter()
    if a.only:
        units = [u for u in units if a.only.lower() in u['label'].lower()]

    # Central: status for every switch, and the fallback for unreachable ones
    central = {}                                    # serial -> Central unit
    central_rows = []
    for region, env in regions.items():
        try:
            c = Central(region, env)
            secrets |= {c.env.get('CENTRAL_CLIENT_SECRET', '')}
            sws, _ = read_region(c, a.limit, a.with_config)
            secrets |= {c.tok.get('access_token', ''), c.tok.get('refresh_token', '')}
            for sw in sws:
                central_rows.append((region, sw))
                if sw.get('stack_primary') is not False:
                    cu = unit_from_central(sw)
                    for m in sws:                   # a stack unit carries every member's serial
                        if pick(sw, 'stack_id') and pick(m, 'stack_id') == pick(sw, 'stack_id'):
                            cu['serials'].add(pick(m, 'serial'))
                    for ser in cu['serials']:
                        central[norm(ser)] = cu
            info[f'Central {region}'] = f'{len(sws)} switches, {c.calls} calls'
        except CentralError as e:
            print(f'{region}: {e}', file=sys.stderr)
            info[f'Central {region}'] = 'FAILED'
            rc = 2

    creds = None
    if a.source != 'central':
        try:
            senv = read_env(SWITCH_ENV)
            creds = (senv['SWITCH_USER'], senv['SWITCH_PASSWORD'],
                     senv.get('SWITCH_VERIFY_TLS', '').lower() in ('1', 'true', 'yes'))
            secrets.add(senv['SWITCH_PASSWORD'])
        except (OSError, KeyError):
            print(f'{SWITCH_ENV} missing or incomplete: switches are read from Central only',
                  file=sys.stderr)

    f, compared, idx = defaultdict(list), Counter(), index_netbox(nbdata)
    direct = fell_back = 0
    pairs = []                                      # (NetBox unit, what its source says)
    for nu in units:
        u = None
        if creds and nu['ip']:
            try:
                u = read_switch(nu['ip'], creds[0], creds[1], creds[2])
                direct += 1
            except SwitchError as e:
                why = str(e)
                u = next((central[s] for s in nu['serials'] if s in central), None)
                fell_back += bool(u)
                f['skipped'].append(f'{nu["label"]}: switch API failed ({why[:90]}); '
                                    + ('compared from Central instead' if u else 'not in Central either'))
        elif creds and not nu['ip']:
            u = next((central[s] for s in nu['serials'] if s in central), None)
            f['skipped'].append(f'{nu["label"]}: no primary IP in NetBox; '
                                + ('compared from Central instead' if u else 'not compared'))
        else:
            u = next((central[s] for s in nu['serials'] if s in central), None)
        if u:
            compare_unit(nu, u, nbdata, idx, f, compared)
            pairs.append((nu, u))
            site_done[nu['site'].get('id')] += 1
        elif not (creds and nu['ip']):
            f['only_netbox'].append(f'{nu["label"]} ({nu["site"].get("name")}, '
                                    f'serial {", ".join(sorted(nu["serials"])).upper() or "none"})')
        else:
            f['only_netbox'].append(f'{nu["label"]} ({nu["site"].get("name")}): unreachable and not in Central')
    finish_vlans(nbdata, idx, f, compared,
                 {s for s, n in site_total.items() if site_done[s] == n})

    # Central's view of every switch: up/down, and anything NetBox lacks
    nb_serials = {s for nu in netbox_units(nbdata) for s in nu['serials']}
    for region, sw in central_rows:
        if a.only and a.only.lower() not in str(pick(sw, 'name', default='')).lower():
            continue
        status = str(pick(sw, 'status', default='')).lower()
        if status and status not in ('up', 'online'):
            f['inventory'].append(f'{pick(sw, "name")} ({pick(sw, "serial")}): Central reports it {status}')
        if norm(pick(sw, 'serial')) not in nb_serials:
            f['only_central'].append(f'{pick(sw, "name")} ({pick(sw, "model", default="?")}, serial '
                                     f'{pick(sw, "serial")}, {region}, site {pick(sw, "site", default="-")})')
    info['Switch API'] = f'{direct} read directly' + (f', {fell_back} from Central' if fell_back else '')
    ignores, ignored = load_ignores(), 0
    if ignores:
        for k in list(f):
            if k == 'skipped':
                continue
            keep = [r for r in f[k] if not any(i in r for i in ignores)]
            ignored += len(f[k]) - len(keep)
            f[k] = keep
        info['Ignored'] = f'{ignored} accepted differences ({IGNORE_FILE})'
    findings, compared = dict(f), dict(compared)
    host = socket.gethostname()
    stamp = dt.datetime.now().strftime('%Y%m%d-%H%M%S')
    mode_line, subj, journal = None, None, []

    # -- sync: plan, guard, write, then compare again ---------------------------
    if a.mode == 'sync':
        nbw = None if a.plan_only else write_client(w)
        ctx = w.Context(nb, nbdata)
        changes, holds = [], []
        for nu, u in pairs:
            c, h = w.plan_unit(nu, u, ctx, idx)
            changes += c
            holds += h
        kept = []
        for c in changes:                           # accepted differences are not written either
            if any(i in c['text'] for i in ignores):
                continue
            kept.append(c)
        limit = a.max_changes or int(os.environ.get('ARUBA_SYNC_MAX_CHANGES', w.MAX_CHANGES))
        globals()['MAX_WRITE_LABEL'] = limit
        todo, held, run_held = w.guard(kept, limit, w.MAX_SERIALS)
        holds += held
        if run_held:
            rc = max(rc, 5)
        if todo and nbw:
            journal = w.apply(nbw, todo)
        written = [e for e in journal if e['ok']]
        failed = [e for e in journal if not e['ok']]
        if failed:
            rc = max(rc, 4)
        if journal:                                 # what is still different after writing
            nbdata = load_netbox(nb)
            idx = index_netbox(nbdata)
            f, compared = defaultdict(list), Counter()
            for nu, u in pairs:
                nu2 = next((x for x in netbox_units(nbdata) if x['label'] == nu['label']), None)
                if nu2:
                    compare_unit(nu2, u, nbdata, idx, f, compared)
            for k in ('skipped', 'only_netbox', 'only_central', 'vlans'):
                f[k] = findings.get(k, [])          # not changed by writing
            f['inventory'] += [x for x in findings.get('inventory', []) if 'Central reports it' in x]
            for k in list(f):
                f[k] = [r for r in f[k] if not any(i in r for i in ignores)]
            findings, compared = dict(f), dict(compared)
        findings['written'] = [e['text'] for e in written]
        findings['failed'] = [f'{e["text"]}: HTTP {e["status"]} {e.get("error", "")[:160]}' for e in failed]
        findings['held'] = [h['text'] for h in holds]
        if run_held:
            findings['held_run'] = [run_held]
        if not nbw:
            findings['planned'] = [c['text'] for c in todo]
        else:
            secrets.add(getattr(nbw, 'token', ''))
        why = ('plan only, nothing written' if a.plan_only else 'NO WRITE TOKEN, nothing written' if not nbw
               else 'held by the guard, nothing written' if run_held else 'writes enabled (svc-aruba-sync)')
        mode_line = f'sync - {why}'
        n_rem = sum(len(v) for k, v in findings.items() if k in {c for c, _ in CATS} - {'skipped'})
        subj = (f'[Aruba sync] {"HELD - " if run_held else ""}'
                + (f'{len(findings["planned"])} planned' if not nbw else f'{len(written)} written')
                + (f', {len(failed)} FAILED' if failed else '')
                + (f', {len(findings["held"])} held' if findings['held'] else '')
                + f', {n_rem} still different on {compared.get("switches", 0)} switches')

    kind = 'sync' if a.mode == 'sync' else 'shadow'
    full = {'generated': stamp, 'sources': info, 'compared': compared, 'findings': findings,
            'journal': journal}
    path = os.path.join(a.outdir, f'{kind}-{stamp}.json')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(full, fh, indent=1)

    r = report_lib()
    if a.mode == 'sync':
        secs = int(time.time() - t0)
        m = sync_summary(findings, journal, compared, info, findings.get('held_run', [None])[0],
                         a.plan_only or not nbw, f'{secs // 60}m{secs % 60:02d}s', path, host)
        subj, text, html = m['subj'], sync_text(m), sync_html(r, m)
    else:
        subj, text, total = build_report(findings, compared, info, host, mode_line, subj)
        html = build_html(r, subj, findings, compared, info, host, mode_line)
    blob = r.redact(full_log_text(full, subj, kind), {s for s in secrets if s and len(s) >= 6})
    buf = BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr(f'aruba-{kind}-{stamp}.txt', blob)
    cfg = r.read_env()
    cfg.setdefault('MAIL_TO', 'netops@example.com')
    cfg.setdefault('MAIL_FROM', 'netbox-sync@example.com')
    msg = r.compose(cfg, subj, text, html, (f'aruba-{kind}-{stamp}.zip', buf.getvalue()))
    print(f'{subj}\nfull detail: {path}', file=sys.stderr)
    if a.dry_run or not cfg.get('SMTP_URL'):
        print(text)
        return rc
    st, out = r.send(cfg, msg)
    print(f'report {"sent" if not st else f"NOT sent (curl {st}): {out}"}', file=sys.stderr)
    return rc


def crash_report(tb):
    """Anything not handled above: say so by mail instead of failing silently."""
    try:
        r = report_lib()
        last = (tb.strip().splitlines() or ['?'])[-1][:120]
        subj = f'[Aruba sync] FAILED - crashed: {last}'
        host = socket.gethostname()
        secrets = set()
        for envf in (SWITCH_ENV, '/etc/netbox-sync/aruba-netbox.env', NETBOX_ENV):
            try:
                secrets |= {v for k, v in read_env(envf).items() if re.search('PASS|TOKEN|SECRET', k)}
            except OSError:
                pass
        tb = r.redact(tb, {x for x in secrets if x and len(x) >= 6})
        text = (f'aruba_sync.py crashed on {host} before it finished; no report was produced.\n'
                f'Nothing after the crash ran. A crash while reading switches wrote nothing to NetBox.\n\n'
                f'{tb}\njournalctl -u aruba-sync.service --no-pager\n')
        fg, bg, _ = r.TONES['bad']
        html = (f'<!doctype html><html><head><meta charset="utf-8">{r.RESET}</head><body style="background:{r.CANVAS}">'
                f'<table role="presentation" width="100%" style="background:{r.CANVAS}"><tr><td align="center" '
                f'style="padding:20px 10px"><table role="presentation" width="{r.WIDTH}" style="width:{r.WIDTH}px;'
                f'background:{r.CARD};border:1px solid {r.RULE}"><tr><td style="padding:18px 20px 22px">'
                f'<table role="presentation" width="100%">'
                + r._row(f'<div style="background:{bg};border-left:3px solid {fg};padding:11px 14px;'
                         f'font-family:{r.SANS}"><span style="font-size:15px;font-weight:700;color:{fg}">FAILED</span>'
                         f'<span style="font-size:14px;color:{r.INK}">&nbsp; &nbsp;crashed: {r._esc(last)}</span></div>')
                + r._row(r._note(f'aruba_sync.py crashed on {host} before it finished. A crash while reading '
                                 'switches wrote nothing to NetBox. The next nightly run starts as usual.', 13))
                + r._section('Traceback') + r._row(r._block(tb.strip().splitlines()[-25:], 'bad'))
                + r._row(r._block(['journalctl -u aruba-sync.service --no-pager']))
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
