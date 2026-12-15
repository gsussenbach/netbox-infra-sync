#!/usr/bin/env python3
"""Firebox config backups -> what NetBox would get. READ ONLY.

Reads the Fireware XML backups on the config share (mounted read-only at
/mnt/fwconfig), picks the newest file per Firebox and shows what is in it next
to what NetBox has for that Firebox today. Nothing is written anywhere.

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/fw_probe.py [--years 2] [--detail] [--json out.json]

Rules
  - year folders: "2026 Configurations", "2023", ...; the newest --years of them
    (default 2: this year and last, so a Firebox not changed this year is still found)
  - skipped folders: Switches, Switch backup config, MigrationTest, Backups
  - files: *.xml only (not .xml~, not _lic.tgz); grouped by the hostname in the
    file name (the part before -pre/-post/-before/-after/-ITSM...), newest
    modified time wins
  - the Firebox name is then read from the XML (device-conf/system-name) and a
    mismatch with the file name is flagged
  - serials: FireCluster member list in the XML, else the feature key in the
    matching _lic.tgz
  - nothing secret is printed: no passwords, keys, PSKs or communities
"""
import argparse, json, os, re, sys, tarfile, time
import xml.etree.ElementTree as ET
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nb_client as A                                        # noqa: E402

ROOT = '/mnt/fwconfig'
YEAR = re.compile(r'^(20\d\d)( Configurations)?$', re.I)
SKIP_DIR = re.compile(r'switch|migrationtest|^backups?$', re.I)
KEY = re.compile(r'^(.+?)[-_ ]+(pre|post|posr|before|after|itsm|chg|change|config|backup|bkp|'
                 r'final|orig|old|new|test|\d{6,8})', re.I)
# Site settings, /etc/netbox-sync/firebox.json (optional, see config-examples/firebox.json):
#   "ignore":   Fireware system names that are never compared or written (not yours, retired, lab)
#   "vm_names": Fireware system name -> NetBox virtual machine name, for FireboxV / FireboxCloud
#               whose VM is named differently in NetBox
#   "accepted_duplicate_ips": [["<system name>", "<ip>"], ...]  same IP on two interfaces, on purpose
CONFIG_FILE = '/etc/netbox-sync/firebox.json'
CONFIG = A.read_json(CONFIG_FILE)
IGNORE = set(CONFIG.get('ignore') or [])
CLOUD_MAP = dict(CONFIG.get('vm_names') or {})
# Fireware if-property codes, inferred from real configurations (WAN = 2, trusted LAN = 1,
# unused ports = 3, VLAN members = 5, bond members = 7). Confirm 4 and 8 against Policy Manager
# before relying on the zone names.
ZONE = {'1': 'Trusted', '2': 'External', '3': 'Disabled', '4': 'Optional', '5': 'VLAN',
        '6': 'Bridge', '7': 'LinkAgg', '8': 'Custom'}
VIF = {'1': 'Trusted', '2': 'Optional', '3': 'Custom'}       # vlan-if vif-property (3 = Custom: inferred)


def hostkey(fname):
    stem = fname[:-4]
    m = KEY.match(stem)
    return (m.group(1) if m else stem).strip().upper()


def discover(root, years):
    ydirs = sorted((d for d in os.listdir(root) if YEAR.match(d) and os.path.isdir(os.path.join(root, d))),
                   key=lambda d: YEAR.match(d).group(1), reverse=True)
    ydirs = ydirs if years == 0 else ydirs[:years]
    files, skipped = defaultdict(list), defaultdict(int)
    for y in ydirs:
        for dp, dns, fns in os.walk(os.path.join(root, y)):
            dns[:] = [d for d in dns if not SKIP_DIR.search(d)]
            for f in fns:
                if f.lower().endswith('.xml'):
                    p = os.path.join(dp, f)
                    st = os.stat(p)
                    rel = os.path.relpath(dp, root).split(os.sep)
                    site = rel[1] if len(rel) > 1 else '(year folder)'
                    try:
                        h = head_info(p)
                    except OSError:
                        h = None
                    if not h:
                        skipped['xml, not a Fireware config'] += 1
                        continue
                    files[h['name'].upper()].append({'path': p, 'file': f, 'site': site, 'year': y,
                                                     'mtime': st.st_mtime, 'size': st.st_size, 'head': h})
                else:
                    skipped[os.path.splitext(f)[1].lower() or '(none)'] += 1
    return ydirs, files, skipped


HEAD = 131072      # system-name, model, version and the cluster members sit in the first ~35 KB
H_NAME = re.compile(rb'<system-name>([^<]*)</system-name>')
H_MODEL = re.compile(rb'<for-model>([^<]*)</for-model>')
H_VER = re.compile(rb'<for-version>([^<]*)</for-version>')
H_MEMBER = re.compile(rb'<member>\s*<name>([^<]*)</name>.*?<member-id>([^<]*)</member-id>', re.S)


def head_info(path):
    """Name, model, version and cluster serials from the start of the file only."""
    with open(path, 'rb') as fh:
        b = fh.read(HEAD)
    if b'<profile>' not in b[:400]:
        return None
    n, mo, v = H_NAME.search(b), H_MODEL.search(b), H_VER.search(b)
    if not n:
        return None
    cl = b.find(b'<cluster>')
    members = H_MEMBER.findall(b[cl:b.find(b'</cluster>', cl)]) if cl >= 0 else []
    return {'name': n.group(1).decode('utf-8', 'replace').strip(),
            'model': mo.group(1).decode() if mo else '', 'version': v.group(1).decode() if v else '',
            'serials': sorted(m[1].decode() for m in members)}


def lic_info(xml_path):
    """Serial and model from the _lic.tgz saved with the XML (feature key, first lines only)."""
    p = xml_path[:-4] + '_lic.tgz'
    if not os.path.exists(p):
        return []
    out = []
    try:
        with tarfile.open(p) as t:
            for m in t.getmembers():
                if not m.isfile():
                    continue
                txt = t.extractfile(m).read(400).decode('utf-8', 'replace')
                s = re.search(r'^Serial Number:\s*(\S+)', txt, re.M)
                mo = re.search(r'^Model:\s*(\S+)', txt, re.M)
                out.append({'serial': s.group(1) if s else m.name, 'model': mo.group(1) if mo else ''})
    except (tarfile.TarError, OSError) as e:
        out.append({'error': str(e)})
    return out


def ipm(e, ipk='ip', maskk='netmask'):
    ip, mask = e.findtext(ipk) or '', e.findtext(maskk) or ''
    if not ip or ip == '0.0.0.0':
        return ''
    try:
        bits = sum(bin(int(x)).count('1') for x in mask.split('.'))
    except ValueError:
        bits = '?'
    return f'{ip}/{bits}'


def parse(path):
    r = ET.parse(path).getroot()
    dc = r.find('system-parameters/device-conf')
    if r.tag != 'profile' or dc is None:
        return None
    fw = {'name': dc.findtext('system-name') or '', 'model': dc.findtext('for-model') or '',
          'location': dc.findtext('location') or '', 'version': r.findtext('for-version') or '',
          'cluster': [], 'interfaces': [], 'bovpn': [], 'ha': {}}
    cl = r.find('system-parameters/cluster')
    if cl is not None and cl.findtext('enabled') == '1':
        fw['ha'] = {'ha1': cl.findtext('ha1-dev-name'),
                    'ha2': cl.findtext('ha2-dev-name') if cl.findtext('ha2-enabled') == '1' else None,
                    'mgmt': cl.findtext('mgmt-dev-name')}
        for m in cl.findall('member-list/member'):
            fw['cluster'].append({'name': m.findtext('name'), 'serial': m.findtext('member-id'),
                                  'mgmt_ip': ipm(m, 'mgmt-ip', 'mgmt-netmask'),
                                  'ha1_ip': ipm(m, 'ha1-ip', 'ha1-netmask'),
                                  'ha2_ip': ipm(m, 'ha2-ip', 'ha2-netmask')})
    # BOVPN virtual interfaces: defined on the BOVPN gateway (ike-policy), not in interface-list
    for g in r.findall('ike-policy-list/ike-policy'):
        v = g.find('virtual-if')
        if v is None or not v.findtext('if-dev-name'):
            continue
        dev, pol = v.findtext('if-dev-name'), re.sub(r'\*\d+$', '', g.findtext('name') or '')
        if any(b['dev'] == dev for b in fw['bovpn']):      # "name*1", "*2": failover endpoints, same VIF
            continue
        rem = (v.findtext('remote-ip') or '').strip()
        mask = rem if rem.startswith('255.') else ''        # vif-proto 2 (e.g. AWS): netmask, no peer
        fw['bovpn'].append({'dev': dev, 'policy': pol, 'enabled': g.findtext('enabled') == '1',
                            'local': (v.findtext('local-ip') or '').strip(),
                            'peer': '' if mask else rem,
                            'bits': sum(bin(int(x)).count('1') for x in mask.split('.')) if mask else None})
    for i in r.findall('interface-list/interface'):
        name, desc = i.findtext('name'), i.findtext('description') or ''
        for it in i.findall('if-item-list/item'):
            ph, vl, lo = it.find('physical-if'), it.find('vlan-if'), it.find('loopback-if')
            la = it.find('la-if')
            if la is not None:
                fw['interfaces'].append({'kind': 'bond', 'dev': la.findtext('if-dev-name'), 'name': name,
                                         'desc': desc, 'enabled': la.findtext('enabled') == '1',
                                         'zone': ZONE.get(la.findtext('if-property'), f'code {la.findtext("if-property")}'),
                                         'ip': ipm(la), 'secondary': [], 'mtu': la.findtext('mtu'),
                                         'members': [(m.findtext('if-dev-name'), 'member')
                                                     for m in la.findall('member-list/member')]})
                continue
            if ph is not None:
                sec = [ipm(s) for s in ph.findall('secondary-ip-list/*') if ipm(s)]
                fw['interfaces'].append({'kind': 'physical', 'dev': ph.findtext('if-dev-name'), 'name': name,
                                         'desc': desc, 'enabled': ph.findtext('enabled') == '1',
                                         'zone': ZONE.get(ph.findtext('if-property'), f'code {ph.findtext("if-property")}'),
                                         'ip': ipm(ph), 'secondary': sec, 'mtu': ph.findtext('mtu')})
            elif vl is not None:
                mem = [(m.findtext('if-dev-name'), 'untagged' if m.findtext('pvid-enabled') == '1' else 'tagged')
                       for m in vl.findall('member-list/member')]
                sec = [ipm(s) for s in vl.findall('secondary-ip-list/*') if ipm(s)]
                fw['interfaces'].append({'kind': 'vlan', 'dev': vl.findtext('if-dev-name'), 'name': name,
                                         'desc': desc, 'vid': vl.findtext('vlan-id'), 'enabled': True,
                                         'zone': VIF.get(vl.findtext('vif-property'), f'vif {vl.findtext("vif-property")}'), 'ip': ipm(vl),
                                         'secondary': sec, 'members': mem})
            elif lo is not None:
                fw['interfaces'].append({'kind': 'loopback', 'dev': lo.findtext('if-dev-name'), 'name': name,
                                         'desc': desc, 'enabled': lo.findtext('enabled') == '1', 'zone': '',
                                         'ip': ipm(lo), 'secondary': []})
    return fw


def netbox_lookup(nb, names, serials):
    found = {}
    for s in serials:
        for d in nb.get(f'/api/dcim/devices/?serial__ie={A.urllib.parse.quote(s)}')['results']:
            found.setdefault(d['id'], (d, 'serial'))
    if not found:                       # name only as a fallback, and never trusted on its own
        for n in names:
            for d in nb.get(f'/api/dcim/devices/?name__ie={A.urllib.parse.quote(n)}')['results']:
                if not serials or not d.get('serial') or d['serial'].upper() in {x.upper() for x in serials}:
                    found[d['id']] = (d, f'name {n}' + ('' if d.get('serial') else ', no serial in NetBox'))
                else:
                    found[d['id']] = (d, f'name {n} BUT serial {d["serial"]} differs: not this Firebox')
    out = []
    for d, how in found.values():
        ifs = nb.get(f'/api/dcim/interfaces/?device_id={d["id"]}&limit=1')['count']
        ips = nb.get(f'/api/ipam/ip-addresses/?device_id={d["id"]}&limit=1')['count']
        out.append({'id': d['id'], 'name': d['name'], 'site': (d.get('site') or {}).get('name'),
                    'role': (d.get('role') or d.get('device_role') or {}).get('name'),
                    'type': (d.get('device_type') or {}).get('model'), 'serial': d.get('serial'),
                    'status': (d.get('status') or {}).get('value'),
                    'vc': (d.get('virtual_chassis') or {}).get('name'),
                    'interfaces': ifs, 'ips': ips, 'matched_by': how})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default=ROOT)
    ap.add_argument('--years', type=int, default=2, help='newest N year folders (0 = all)')
    ap.add_argument('--detail', action='store_true', help='list every interface')
    ap.add_argument('--json', help='also write the result as JSON')
    ap.add_argument('--no-netbox', action='store_true')
    args = ap.parse_args()

    t0 = time.time()
    ydirs, files, skipped = discover(args.root, args.years)
    print(f'Year folders: {", ".join(ydirs)}')
    print(f'XML files: {sum(len(v) for v in files.values())} for {len(files)} Fireboxes (by XML system-name); '
          f'other files skipped: {dict(skipped)}')
    nb = None
    if not args.no_netbox:
        env = A.read_env('/etc/netbox-sync/token.env')
        nb = A.NB(os.environ.get('NETBOX_URL') or env.get('NETBOX_URL', A.DEFAULT_URL),
                  os.environ.get('NETBOX_TOKEN') or env['NETBOX_TOKEN'])

    now, result, rows = time.time(), [], []
    for key in sorted(files):
        if key in {x.upper() for x in IGNORE}:
            print(f'ignored (not managed by us): {files[key][0]["head"]["name"]} ({len(files[key])} backups)')
            continue
        cands = sorted(files[key], key=lambda x: x['mtime'], reverse=True)
        f = cands[0]
        other = sorted({tuple(c['head']['serials']) for c in cands if c['head']['serials']} - {tuple(f['head']['serials'])})
        rec = {'key': key, 'site': f['site'], 'file': f['file'], 'year': f['year'], 'files': len(cands),
               'sites': sorted({c['site'] for c in cands}), 'other_serials': [list(x) for x in other],
               'age_days': int((now - f['mtime']) // 86400),
               'modified': time.strftime('%Y-%m-%d %H:%M', time.localtime(f['mtime']))}
        try:
            fw = parse(f['path'])
        except ET.ParseError as e:
            fw, rec['error'] = None, f'XML parse error: {e}'
        if fw is None:
            rec.setdefault('error', 'not a Fireware config (no device-conf)')
        else:
            rec.update(fw)
            serials = [m['serial'] for m in fw['cluster'] if m.get('serial')]
            if not serials:
                lic = lic_info(f['path'])
                rec['lic'] = lic
                serials = [x['serial'] for x in lic if x.get('serial')]
            rec['serials'] = serials
            rec['name_mismatch'] = False
            rec['kind'] = ('FireboxV (VM, kept by hand)' if fw['model'].startswith(('FireboxV', 'XTMv'))
                           else 'cloud' if fw['model'].startswith('FireboxCloud') else 'hardware')
            if nb:
                names = {fw['name'], key} | {m['name'] for m in fw['cluster'] if m.get('name')}
                rec['netbox'] = (netbox_lookup(nb, sorted(n for n in names if n), serials)
                                 if rec['kind'] in ('hardware', 'cloud') else None)
                if rec['kind'] == 'cloud' and not rec['netbox']:
                    rec['netbox'] = [{'id': v['id'], 'name': v['name'], 'site': (v.get('site') or {}).get('name'),
                                      'role': (v.get('role') or {}).get('name'), 'type': 'virtual machine',
                                      'serial': v.get('serial'), 'status': (v.get('status') or {}).get('value'),
                                      'vc': None, 'interfaces': None, 'ips': None, 'matched_by': f'VM name {n}'}
                                     for n in sorted(names) if n
                                     for v in nb.get(f'/api/virtualization/virtual-machines/?name__ie='
                                                     f'{A.urllib.parse.quote(n)}')['results']]
                    if not rec['netbox']:       # NetBox VM name may differ a little: partial match, flagged
                        rec['netbox'] = [{'id': v['id'], 'name': v['name'], 'site': (v.get('site') or {}).get('name'),
                                          'role': (v.get('role') or {}).get('name'), 'type': 'virtual machine',
                                          'serial': v.get('serial'), 'status': (v.get('status') or {}).get('value'),
                                          'vc': None, 'interfaces': None, 'ips': None,
                                          'matched_by': f'VM partial name "{fw["name"]}": check'}
                                         for v in nb.get(f'/api/virtualization/virtual-machines/?q='
                                                         f'{A.urllib.parse.quote(fw["name"])}')['results']]
        result.append(rec)

    # ---- summary
    def nbtxt(r):
        nbs = r.get('netbox')
        if nbs is None:
            return 'not checked' if r.get('kind') in ('hardware', 'cloud') else f'skipped ({r.get("kind")})'
        if not nbs:
            return 'NOT IN NETBOX (no device with these serials or name)'
        vcs = {d['vc'] for d in nbs if d['vc']}
        return ('; '.join(f'{d["name"]} [{d["site"]}] by {d["matched_by"]}' for d in nbs)
                + (f'  vc {", ".join(sorted(vcs))}' if vcs else ''))

    good = [r for r in result if not r.get('error')]
    print(f'\n{"Firebox (XML name)":<22} {"model":<14} {"Fireware":<9} {"newest in":<12} {"age":>5} {"bkps":>4}  NetBox')
    for r in sorted(good, key=lambda r: ({'hardware': 0, 'cloud': 1}.get(r['kind'], 2), r['name'].lower())):
        print(f'{r["name"][:21]:<22} {r["model"][:14]:<14} {r["version"]:<9} {r["site"][:12]:<12} '
              f'{str(r["age_days"]) + "d":>5} {r["files"]:>4}  {nbtxt(r)}')
    for r in result:
        if r.get('error'):
            print(f'{r["key"]:<22} ERROR {r["error"]}  ({r["site"]}/{r["file"]})')
    warn = [r for r in good if r['other_serials'] or len(r['sites']) > 1 or r['age_days'] > 180
            or any('differs' in d['matched_by'] for d in r.get('netbox') or [])]
    if warn:
        print('\nWarnings')
        for r in warn:
            if r['other_serials']:
                print(f'  {r["name"]}: older backups with the same name have other serials {r["other_serials"]} '
                      f'(replaced hardware, or a config copied to another Firebox)')
            if len(r['sites']) > 1:
                print(f'  {r["name"]}: backups in more than one site folder: {", ".join(r["sites"])}')
            if r['age_days'] > 180:
                print(f'  {r["name"]}: newest backup is {r["age_days"]} days old (decommissioned, or changes not backed up?)')
            for d in r.get('netbox') or []:
                if 'differs' in d['matched_by']:
                    print(f'  {r["name"]}: NetBox {d["name"]} matched by name only, {d["matched_by"]}')

    # ---- per Firebox
    for r in result:
        if r.get('error'):
            continue
        if not args.detail:
            continue
        print(f'\n== {r["name"]}  ({r["model"]}, Fireware {r["version"]}, location "{r["location"]}")')
        print(f'   file: {r["site"]}/{r["file"]}  modified {r["modified"]} ({r["age_days"]} days), '
              f'{r["files"]} backups of this Firebox')
        if r['cluster']:
            for m in r['cluster']:
                print(f'   FireCluster member {m["name"]}  serial {m["serial"]}  mgmt {m["mgmt_ip"] or "-"}')
        else:
            print(f'   standalone; serial from feature key: {", ".join(r["serials"]) or "not found"}')
        for d in r.get('netbox') or []:
            print(f'   NetBox: {d["name"]}  site {d["site"]}  role {d["role"]}  type {d["type"]}  '
                  f'serial {d["serial"] or "-"}  status {d["status"]}  vc {d["vc"] or "-"}  '
                  f'{d["interfaces"]} interfaces, {d["ips"]} IPs  (matched by {d["matched_by"]})')
        if r.get('netbox') == []:
            print('   NetBox: not found by name or serial')
        up = [i for i in r['interfaces'] if i['ip'] and i['enabled']]
        print(f'   interfaces: {len(r["interfaces"])} '
              f'({sum(i["kind"] == "physical" for i in r["interfaces"])} physical, '
              f'{sum(i["kind"] == "vlan" for i in r["interfaces"])} VLAN, '
              f'{sum(i["kind"] == "bond" for i in r["interfaces"])} bond), {len(up)} enabled with an IP')
        for i in (r['interfaces'] if args.detail else []):
            extra = (f' VLAN {i["vid"]} on {", ".join(f"{d} {t}" for d, t in i["members"])}'
                     if i['kind'] == 'vlan' else
                     f' bond of {", ".join(d for d, _ in i["members"])}' if i['kind'] == 'bond' else '')
            sec = f' + {", ".join(i["secondary"])}' if i['secondary'] else ''
            print(f'     {i["dev"]:<8} {"up  " if i["enabled"] else "down"} {i["name"][:22]:<22} '
                  f'{i["zone"]:<9} {i["ip"] or "-":<18}{sec}{extra}')

    print(f'\nRun time {time.time() - t0:.0f}s (reading {sum(len(v) for v in files.values())} file headers, '
          f'{len(good)} full configs)')
    if args.json:
        with open(args.json, 'w') as fh:
            json.dump(result, fh, indent=1, default=str)
        print(f'\nJSON: {args.json}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
