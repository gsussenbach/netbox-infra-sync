#!/usr/bin/env python3
"""Which switches can the NetBox host read over the switch API? READ ONLY.

For every Aruba switch or VSF stack in NetBox (the same units aruba_sync.py
reads), at its NetBox primary IP:
    tcp 443 / tcp 22   - does the port answer (3 s)
    rest               - does /rest answer, and with which API version
    login              - does svc-netbox-ro log in (then logs out at once)

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/reach_check.py
    ... reach_check.py --no-login      ports and /rest only, no login attempt
Nothing is written to the switches or to NetBox.
"""
import argparse, os, socket, sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bin'))   # repo layout
import aruba_sync as a                                      # noqa: E402


def tcp(ip, port, timeout=3):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return 'open'
    except socket.timeout:
        return 'timeout'
    except OSError as e:
        return 'refused' if getattr(e, 'errno', None) == 111 else 'closed'


def check(unit, creds):
    ip = unit['ip']
    row = {'name': unit['label'], 'site': (unit['site'] or {}).get('name') or '-', 'ip': ip or '-',
           '443': '-', '22': '-', 'rest': '-', 'login': '-'}
    if not ip:
        row['verdict'] = 'NO PRIMARY IP IN NETBOX'
        return row
    row['443'], row['22'] = tcp(ip, 443), tcp(ip, 22)
    if row['443'] != 'open':
        row['verdict'] = 'UNREACHABLE (443)'
        return row
    sw = a.CXSwitch(ip, timeout=15)
    try:
        st, body = sw._call('GET', '/rest')
        latest = (body.get('latest') or {}) if st == 200 and isinstance(body, dict) else {}
        ver = latest.get('version') or (latest.get('prefix') or '').rstrip('/').rsplit('/', 1)[-1] or None
        row['rest'] = ver or f'HTTP {st}'
        if creds:
            try:
                sw.login(*creds)
                row['login'] = 'ok'
            except a.SwitchError as e:
                row['login'] = 'HTTP 401' if '401' in str(e) else str(e)[:40]
            finally:
                sw.__exit__(None, None, None)           # always log out
    except a.SwitchError as e:
        row['rest'] = str(e)[:40]
    row['verdict'] = ('OK' if row['login'] == 'ok' else
                      'NO USER / WRONG PASSWORD' if row['login'] == 'HTTP 401' else
                      'REACHABLE (login not tested)' if not creds else 'CHECK')
    return row


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--no-login', action='store_true', help='do not try svc-netbox-ro')
    ap.add_argument('--only', help='only units whose name contains this')
    args = ap.parse_args()

    env = a.read_env(a.NETBOX_ENV)
    nb = a.NetBox(os.environ.get('NETBOX_URL') or env.get('NETBOX_URL', 'https://netbox.example.com'),
                  os.environ.get('NETBOX_TOKEN') or env['NETBOX_TOKEN'])
    units = a.netbox_units(a.load_netbox(nb))
    if args.only:
        units = [u for u in units if args.only.lower() in u['label'].lower()]
    creds = None
    if not args.no_login:
        s = a.read_env(a.SWITCH_ENV)
        creds = (s['SWITCH_USER'], s['SWITCH_PASSWORD'])

    with ThreadPoolExecutor(8) as ex:
        rows = list(ex.map(lambda u: check(u, creds), units))
    rows.sort(key=lambda r: (r['verdict'] == 'OK', r['site'], r['name']))

    cols = ('name', 'site', 'ip', '443', '22', 'rest', 'login', 'verdict')
    w = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols} if rows else {}
    print('  '.join(c.upper().ljust(w[c]) for c in cols))
    for r in rows:
        print('  '.join(str(r[c]).ljust(w[c]) for c in cols))
    bad = [r for r in rows if r['verdict'] != 'OK']
    print(f'\n{len(rows)} switches/stacks: {len(rows) - len(bad)} OK, {len(bad)} need attention')
    return 1 if bad else 0


if __name__ == '__main__':
    raise SystemExit(main())
