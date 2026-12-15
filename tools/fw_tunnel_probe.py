#!/usr/bin/env python3
"""How a BOVPN tunnel looks in the Firebox config and in NetBox. READ ONLY, prints no secrets.

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/fw_tunnel_probe.py \
        --firebox NAME [--have bvpn1] [--new bvpn2]

1. Config (newest backup of --firebox): the BOVPN gateway that owns --have and --new, and every
   element that refers to that gateway by name (tunnel, routes), as an outline. Values of key /
   secret / password / hash / certificate fields, and any long value, are replaced by ***.
2. NetBox: the tunnel on --have with its terminations, IPsec profile, policies and proposals,
   so new tunnels can be created the same way.
"""
import argparse, os, re, sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bin'))   # repo layout
import nb_client as A                                    # noqa: E402
import fw_probe as P                                    # noqa: E402

SECRET = re.compile(r'key|psk|secret|pass|hash|cert|credential|private|community|auth-data', re.I)


def outline(e, depth=0, maxdepth=7, out=None):
    out = [] if out is None else out
    txt = (e.text or '').strip()
    if txt and (SECRET.search(e.tag) or len(txt) > 60):
        txt = '***'
    out.append(f'{"  " * depth}{e.tag}' + (f' = {txt}' if txt else ''))
    if depth < maxdepth:
        for c in e:
            outline(c, depth + 1, maxdepth, out)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--firebox', required=True, help='Fireware system name')
    ap.add_argument('--have', default='bvpn1')
    ap.add_argument('--new', default='bvpn2')
    a = ap.parse_args()
    _, files, _ = P.discover(P.ROOT, 2)
    key = next((k for k in files if k.upper() == a.firebox.upper()), None)
    if not key:
        print(f'no backup for {a.firebox}; have: {", ".join(sorted(files))}')
        return 1
    f = max(files[key], key=lambda x: x['mtime'])
    print(f'config: {f["path"]}')
    r = ET.parse(f['path']).getroot()
    parent = {c: p for p in r.iter() for c in p}

    def path(e):
        bits = []
        while e is not None and e is not r:
            bits.append(e.tag)
            e = parent.get(e)
        return '/'.join(reversed(bits))

    for dev in (a.have, a.new):
        gws = [g for g in r.findall('ike-policy-list/ike-policy')
               if (g.findtext('virtual-if/if-dev-name') or '') == dev]
        print(f'\n===== {dev}: {len(gws)} gateway(s) in ike-policy-list')
        for g in gws:
            name = g.findtext('name') or ''
            print('\n'.join(outline(g)))
            base = re.sub(r'\*\d+$', '', name)
            seen = set()
            for e in r.iter():
                t = (e.text or '').strip()
                if t in (name, base) and e is not g.find('name'):
                    top = e
                    for _ in range(3):                       # climb to the list item that refers to it
                        if parent.get(top) is not None and parent[top] is not r:
                            top = parent[top]
                        if top.tag.endswith(('-list', 'list')):
                            break
                    item = e
                    while parent.get(item) is not None and parent[item] is not top and parent[item] is not r:
                        item = parent[item]
                    if id(item) in seen or item is g:
                        continue
                    seen.add(id(item))
                    print(f'\n--- referenced by {path(item)}')
                    print('\n'.join(outline(item, maxdepth=6)[:120]))

    env = A.read_env('/etc/netbox-sync/token.env')
    nb = A.NB(env.get('NETBOX_URL', A.DEFAULT_URL), env['NETBOX_TOKEN'])
    q = A.urllib.parse.quote
    vm = nb.get(f'/api/virtualization/virtual-machines/?name__ie={q(a.firebox)}')['results']
    print(f'\n===== NetBox: tunnel on {a.firebox} {a.have}')
    if not vm:
        print('VM not found (hardware Firebox? use a FireboxV name)')
        return 0
    ifs = nb.get(f'/api/virtualization/interfaces/?virtual_machine_id={vm[0]["id"]}&name={a.have}')['results']
    if not ifs:
        print('interface not found')
        return 0
    terms = nb.get('/api/vpn/tunnel-terminations/?termination_type=virtualization.vminterface'
                   f'&termination_id={ifs[0]["id"]}')['results']
    for x in terms:
        t = nb.get(f'/api/vpn/tunnels/{x["tunnel"]["id"]}/')
        print(f'tunnel      {t["name"]} | status {t["status"]["value"]} | encapsulation {t["encapsulation"]["value"]} '
              f'| group {(t.get("group") or {}).get("name")} | tenant {(t.get("tenant") or {}).get("name")} '
              f'| tunnel_id {t.get("tunnel_id")} | tags {[g["name"] for g in t.get("tags") or []]}')
        print(f'description {t.get("description")!r}')
        print(f'comments    {(t.get("comments") or "")[:400]!r}')
        print(f'custom      {t.get("custom_fields")}')
        for y in nb.get(f'/api/vpn/tunnel-terminations/?tunnel_id={t["id"]}')['results']:
            o = y.get('termination') or {}
            own = (o.get('virtual_machine') or o.get('device') or {}).get('name')
            print(f'  end       {own} {o.get("name")} | role {y["role"]["value"]} | type {y["termination_type"]} '
                  f'| outside {(y.get("outside_ip") or {}).get("address")} | tags {[g["name"] for g in y.get("tags") or []]}')
        pr = t.get('ipsec_profile')
        if pr:
            p = nb.get(f'/api/vpn/ipsec-profiles/{pr["id"]}/')
            print(f'profile     {p["name"]} | mode {p["mode"]["value"]} | desc {p.get("description")!r}')
            ike = nb.get(f'/api/vpn/ike-policies/{p["ike_policy"]["id"]}/')
            print(f'  IKE policy   {ike["name"]} | v{(ike.get("version") or {}).get("value")} '
                  f'| mode {(ike.get("mode") or {}).get("value")} | psk set: {bool(ike.get("preshared_key"))} '
                  f'| desc {ike.get("description")!r}')
            for pp in ike.get('proposals') or []:
                d = nb.get(f'/api/vpn/ike-proposals/{pp["id"]}/')
                print(f'    proposal   {d["name"]} | auth {d["authentication_method"]["value"]} '
                      f'| enc {d["encryption_algorithm"]["value"]} | hash {(d.get("authentication_algorithm") or {}).get("value")} '
                      f'| group {d["group"]["value"]} | life {d.get("sa_lifetime")}')
            ips = nb.get(f'/api/vpn/ipsec-policies/{p["ipsec_policy"]["id"]}/')
            print(f'  IPsec policy {ips["name"]} | pfs {(ips.get("pfs_group") or {}).get("value")} | desc {ips.get("description")!r}')
            for pp in ips.get('proposals') or []:
                d = nb.get(f'/api/vpn/ipsec-proposals/{pp["id"]}/')
                print(f'    proposal   {d["name"]} | enc {(d.get("encryption_algorithm") or {}).get("value")} '
                      f'| auth {(d.get("authentication_algorithm") or {}).get("value")} '
                      f'| life {d.get("sa_lifetime_seconds")} s / {d.get("sa_lifetime_data")} KB')
    if not terms:
        print('no tunnel termination on that interface')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
