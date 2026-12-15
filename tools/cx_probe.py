#!/usr/bin/env python3
"""Read one Aruba CX switch through its own REST API and compare it with NetBox.

READ ONLY. Logs in, reads, logs out. Nothing is written to the switch or NetBox.

    cx_probe.py 192.0.2.10                 prompts for the switch user and password
    cx_probe.py 192.0.2.10 --user svc-netbox-ro

Prints counts and a few sample values side by side with NetBox, so you can see
whether the switch API gives the same level of detail as the manual import.
The full answer is saved to /var/log/aruba-sync/cx-<host>.json (0640) for the
field mapping. No password or token is printed or saved.

Switch certificates are usually self-signed, so TLS verification is off for the
switch only (never for NetBox).
"""
import argparse
import getpass
import http.cookiejar
import ipaddress
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

OUT = '/var/log/aruba-sync'
NETBOX_ENV = '/etc/netbox-sync/token.env'


class CX:
    def __init__(self, host):
        self.host = host
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar))
        self.prefix = None

    def _call(self, method, path, data=None, headers=None):
        req = urllib.request.Request(f'https://{self.host}{path}', data=data, method=method,
                                     headers=headers or {'Accept': 'application/json'})
        try:
            with self.op.open(req, timeout=60) as r:
                raw = r.read().decode('utf-8', 'replace')
                if raw.strip()[:1] in ('{', '['):
                    try:
                        return r.status, json.loads(raw)
                    except ValueError:
                        pass
                return r.status, raw            # login answers 200 with an empty body
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode('utf-8', 'replace')[:200]

    def login(self, user, password):
        st, body = self._call('GET', '/rest')
        if st == 200 and isinstance(body, dict):
            self.prefix = (body.get('latest') or {}).get('prefix')
        self.prefix = self.prefix or '/rest/v10.13'
        form = urllib.parse.urlencode({'username': user, 'password': password}).encode()
        st, body = self._call('POST', f'{self.prefix}/login', form,
                              {'Content-Type': 'application/x-www-form-urlencoded'})
        return st, body

    def get(self, path, **params):
        q = ('?' + urllib.parse.urlencode(params)) if params else ''
        return self._call('GET', f'{self.prefix}{path}{q}')

    def logout(self):
        if self.prefix:
            self._call('POST', f'{self.prefix}/logout')


def keyset(d):
    """Keys of a CX reference map like {"50": "/rest/.../vlans/50"} or a list."""
    if isinstance(d, dict):
        return sorted(d)
    if isinstance(d, list):
        return [str(x) for x in d]
    return [str(d)] if d not in (None, '') else []


def nb_get(path):
    env = dict(l.strip().split('=', 1) for l in open(NETBOX_ENV) if '=' in l)
    url = os.environ.get('NETBOX_URL') or env.get('NETBOX_URL', 'https://netbox.example.com')
    tok = os.environ.get('NETBOX_TOKEN') or env['NETBOX_TOKEN']
    req = urllib.request.Request(url.rstrip('/') + path, headers={
        'Authorization': f'Token {tok}', 'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def nb_all(path):
    out, url = [], path + ('&' if '?' in path else '?') + 'limit=1000'
    while url:
        page = nb_get(url)
        out += page['results']
        nxt = page.get('next')
        url = ('/api' + nxt.split('/api', 1)[1]) if nxt else None
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('host')
    ap.add_argument('--user')
    ap.add_argument('--outdir', default=OUT)
    a = ap.parse_args()
    user = a.user or input('switch user: ')
    pw = getpass.getpass('switch password: ')

    cx = CX(a.host)
    st, body = cx.login(user, pw)
    del pw
    print(f'login        {st}  (API {cx.prefix})')
    if st not in (200, 201, 204):
        print(f'  {str(body)[:200]}')
        return 1
    got, notes = {}, []
    try:
        reads = {
            'system': ('/system', {'attributes': 'hostname,platform_name,software_version,'
                                                 'capabilities,mgmt_intf_status,other_config'}),
            'subsystems': ('/system/subsystems', {'depth': 2, 'attributes': 'product_info,name,type'}),
            'vsf': ('/system/vsf_members', {'depth': 2}),
            'vlans': ('/system/vlans', {'depth': 2, 'attributes': 'id,name,admin,type'}),
            # no attribute list: CX rejects the whole request if one name is
            # unknown on this firmware, so take every field and pick later
            'interfaces': ('/system/interfaces', {'depth': 2}),
            'lldp': ('/system/interfaces/*/lldp_neighbors', {'depth': 2}),
        }
        for k, (path, params) in reads.items():
            s, b = cx.get(path, **params)
            got[k] = b if s == 200 else None
            if k == 'vsf' and s in (400, 404):
                print(f'{k:<12} -    not a stack (this model or switch has no VSF)')
                continue
            print(f'{k:<12} {s}' + ('' if s == 200 else f'  {str(b)[:120]}'))
    finally:
        cx.logout()

    os.makedirs(a.outdir, exist_ok=True)
    path = os.path.join(a.outdir, f'cx-{a.host}.json')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w') as fh:
        json.dump(got, fh, indent=1, default=str)

    # -- what the switch says ------------------------------------------------
    sysd = got.get('system') or {}
    ifs = got.get('interfaces') or {}
    ifs = ifs.values() if isinstance(ifs, dict) else ifs
    ifs = [i for i in ifs if isinstance(i, dict)]
    phys = [i for i in ifs if i.get('type') in ('system', None) and '/' in str(i.get('name'))]
    lags = [i for i in ifs if str(i.get('name', '')).startswith('lag')]
    svis = [i for i in ifs if i.get('type') in ('vlan', 'loopback') or str(i.get('name', '')).startswith(('vlan', 'loopback'))]
    xcvr = [i for i in ifs if isinstance(i.get('pm_info'), dict) and
            (i['pm_info'].get('vendor_serial_number') or i['pm_info'].get('vendor_part_number'))]
    serials = []
    subs = got.get('subsystems') or {}
    for v in (subs.values() if isinstance(subs, dict) else subs):
        for sub in (v.values() if isinstance(v, dict) and 'product_info' not in v else [v]):
            if isinstance(sub, dict) and isinstance(sub.get('product_info'), dict):
                pi = sub['product_info']
                if pi.get('serial_number') and not any(pi['serial_number'] in x for x in serials):
                    serials.append(f'{sub.get("name") or "?"}: {pi.get("part_number", "")} {pi["serial_number"]}')
    lldp = got.get('lldp') or {}
    n_lldp = sum(len(v) for v in lldp.values() if isinstance(v, dict)) if isinstance(lldp, dict) else len(lldp)
    vsf = got.get('vsf') or {}
    vlans = got.get('vlans') or {}

    print(f'\n== switch {a.host}')
    print(f'  hostname     {sysd.get("hostname")}   platform {sysd.get("platform_name")}   '
          f'firmware {sysd.get("software_version")}')
    print(f'  serials      {"; ".join(serials) or "none found"}')
    print(f'  VSF members  {len(vsf) if isinstance(vsf, dict) else 0}')
    print(f'  VLANs        {len(vlans) if isinstance(vlans, (dict, list)) else 0}')
    print(f'  interfaces   {len(ifs)} total: {len(phys)} physical, {len(lags)} LAG, {len(svis)} VLAN/loopback')
    print(f'  descriptions {sum(1 for i in ifs if i.get("description"))}')
    print(f'  LAG members  ' + (', '.join(f'{l["name"]}: {len(keyset(l.get("interfaces")))}' for l in lags) or 'none'))
    ips = [(i['name'], i['ip4_address']) for i in ifs if i.get('ip4_address')]
    print(f'  IPv4 on ifs  {len(ips)}  e.g. ' + ', '.join(f'{n} {ip}' for n, ip in ips[:3]))
    print(f'  transceivers {len(xcvr)}' + (f'  e.g. {xcvr[0]["name"]}: {xcvr[0]["pm_info"].get("vendor_name", "")} '
                                          f'{xcvr[0]["pm_info"].get("vendor_part_number", "")}' if xcvr else ''))
    print(f'  LLDP         {n_lldp} neighbour(s)')
    modes = {}
    for i in phys + lags:
        m = i.get('applied_vlan_mode') or i.get('vlan_mode') or 'none'
        modes[m] = modes.get(m, 0) + 1
    print(f'  VLAN modes   ' + ', '.join(f'{n} {m}' for m, n in sorted(modes.items())))
    print(f'  admin down   {sum(1 for i in phys if i.get("admin_state") == "down")} of {len(phys)}')
    trunk = [i for i in phys + lags if i.get('applied_vlan_trunks') or i.get('vlan_trunks')]
    for i in ([i for i in phys if i.get('description')][:2] + trunk[:1]):
        print(f'  sample port  {i["name"]}: "{i.get("description") or ""}" admin={i.get("admin_state")} '
              f'mode={i.get("applied_vlan_mode") or i.get("vlan_mode")} '
              f'vlan={keyset(i.get("applied_vlan_tag") or i.get("vlan_tag"))} '
              f'trunks={",".join(keyset(i.get("applied_vlan_trunks") or i.get("vlan_trunks")))[:40]}')
    for i in xcvr[:3]:
        pm = i['pm_info']
        print(f'  transceiver  {i["name"]}: {pm.get("vendor_name", "")} {pm.get("vendor_part_number", "")} '
              f'serial {pm.get("vendor_serial_number", "")} {pm.get("formfactor", "")}')
    if not xcvr:
        sfp = [i for i in phys if (i.get('hw_intf_info') or {}).get('pluggable')]
        print(f'  SFP ports    {len(sfp)} pluggable, none with a module reporting vendor data'
              + (f'; pm_info fields there: {", ".join(sorted(sfp[0].get("pm_info") or {}))}' if sfp else ''))
    vsf_d = got.get('vsf') or {}
    for k, m in (vsf_d.items() if isinstance(vsf_d, dict) else []):
        if isinstance(m, dict):
            print(f'  VSF member   {k}: role {m.get("role")}, status {m.get("status")}, '
                  f'serial {m.get("serial_number") or (m.get("product_info") or {}).get("serial_number")}')

    # -- what NetBox has for the same switch --------------------------------
    try:
        host = sysd.get('hostname') or ''
        devs = [d for d in nb_all('/api/dcim/devices/?q=' + urllib.parse.quote(host[:20]))
                if d['name'].lower().startswith(host.lower())] if host else []
        if not devs:
            ipq = nb_all(f'/api/ipam/ip-addresses/?address={urllib.parse.quote(a.host)}')
            ids = {(x.get('assigned_object') or {}).get('device', {}).get('id') for x in ipq}
            devs = [nb_get(f'/api/dcim/devices/{i}/') for i in ids if i]
        if devs:
            vc = (devs[0].get('virtual_chassis') or {}).get('id')
            if vc:
                devs = nb_all(f'/api/dcim/devices/?virtual_chassis_id={vc}')
            q = '&'.join(f'device_id={d["id"]}' for d in devs)
            nif = nb_all(f'/api/dcim/interfaces/?{q}')
            nip = nb_all(f'/api/ipam/ip-addresses/?{q}')
            inv = nb_all(f'/api/dcim/inventory-items/?{q}')
            print(f'\n== NetBox {", ".join(d["name"] for d in devs)}')
            print(f'  serials      {"; ".join(d.get("serial") or "-" for d in devs)}')
            print(f'  interfaces   {len(nif)} total: {sum(1 for i in nif if "/" in i["name"])} physical, '
                  f'{sum(1 for i in nif if i["name"].lower().startswith("lag"))} LAG, '
                  f'{sum(1 for i in nif if i["name"].lower().startswith(("vlan", "loopback")))} VLAN/loopback')
            print(f'  descriptions {sum(1 for i in nif if i.get("description"))}')
            print(f'  LAG members  {sum(1 for i in nif if i.get("lag"))}')
            print(f'  IPv4 on ifs  {len(nip)}  e.g. ' + ', '.join(
                f'{(x.get("assigned_object") or {}).get("name")} {x["address"]}' for x in nip[:3]))
            print(f'  inventory    {len(inv)} item(s)')
            print(f'  cables       {sum(1 for i in nif if i.get("cable"))}')
        else:
            print(f'\n== NetBox: no device found for {host or a.host}')
    except (OSError, KeyError, urllib.error.URLError) as e:
        print(f'\n== NetBox: not compared ({e})')
    print(f'\nfull switch answer: {path} (keep on the server)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
