#!/usr/bin/env python3
"""Which NetBox devices and VMs are kept current by a sync, and which are not. READ ONLY.

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/nb_coverage.py [--all]

Rules (same scope as the syncs):
  vCenter   VMs and devices tagged NetBox-synced (not orphaned)
  Azure     VMs / devices tagged azure-sync, or VMs in an Azure cluster
  Aruba     Aruba/HPE devices (not Hypervisor) with a primary IP = written; without = Central compare only
  Firebox   WatchGuard devices, and the VMs named in firebox.json "vm_names" (FireboxV / FireboxCloud)
Everything else is listed as NOT UPDATED (maintained by hand). --all also lists the covered ones.
"""
import collections, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bin'))   # repo layout
import nb_client as A                                    # noqa: E402

import fw_probe as P                                    # noqa: E402  (firebox.json: vm_names)
FIREBOX_MAKER = re.compile(r'watchguard', re.I)
ARUBA = re.compile(r'aruba|hpe|hewlett', re.I)
low = lambda s: (s or '').lower()


def tags(o):
    return {low(t.get('slug') or t.get('name')) for t in o.get('tags') or []}


def nm(o, k):
    return ((o.get(k) or {}).get('name')) or ''


def main():
    env = A.read_env('/etc/netbox-sync/token.env')
    nb = A.NB(env.get('NETBOX_URL', A.DEFAULT_URL), env['NETBOX_TOKEN'])
    show_all = '--all' in sys.argv
    fb_vm = {low(x) for x in list(P.CLOUD_MAP.values()) + list(P.CLOUD_MAP)}
    rows = []
    for d in nb.all('/api/dcim/devices/'):
        t, role = tags(d), low(nm(d, 'role') or nm(d, 'device_role'))
        maker = ((d.get('device_type') or {}).get('manufacturer') or {}).get('name', '')
        vc = low(nm(d, 'virtual_chassis'))
        if 'netbox-synced' in t and 'netbox-synced-orphaned' not in t:
            src = 'vCenter'
        elif 'azure-sync' in t:
            src = 'Azure'
        elif FIREBOX_MAKER.search(maker):
            src = 'Firebox'
        elif ARUBA.search(maker) and 'hypervisor' not in role:
            if d.get('primary_ip4') or d.get('virtual_chassis'):
                src = 'Aruba'
            else:
                src = 'NOT UPDATED: Aruba, no primary IP (Central compare only)'
        else:
            src = 'NOT UPDATED'
        rows.append(('device', d['name'] or f'#{d["id"]}', nm(d, 'site'), maker, nm(d, 'role') or nm(d, 'device_role'),
                     (d.get('status') or {}).get('value', ''), src))
    for v in nb.all('/api/virtualization/virtual-machines/'):
        t = tags(v)
        ctype = low(((v.get('cluster') or {}).get('type') or {}).get('name')) if isinstance(v.get('cluster'), dict) else ''
        if low(v['name']) in fb_vm:
            src = 'Firebox (+ vCenter / Azure for the VM itself)'
        elif 'netbox-synced' in t and 'netbox-synced-orphaned' not in t:
            src = 'vCenter'
        elif 'netbox-synced-orphaned' in t:
            src = 'NOT UPDATED: orphaned in vCenter (will be pruned)'
        elif 'azure-sync' in t or 'azure' in ctype:
            src = 'Azure'
        else:
            src = 'NOT UPDATED'
        rows.append(('vm', v['name'], nm(v, 'site'), nm(v, 'cluster'), nm(v, 'role'),
                     (v.get('status') or {}).get('value', ''), src))

    cnt = collections.Counter(r[6] for r in rows)
    print('Coverage: ' + ', '.join(f'{k} {n}' for k, n in sorted(cnt.items())))
    for kind in ('device', 'vm'):
        sel = [r for r in rows if r[0] == kind and (show_all or r[6].startswith('NOT'))]
        print(f'\n== {"Devices" if kind == "device" else "Virtual machines"} {"" if show_all else "not updated by any sync"} ({len(sel)})')
        for r in sorted(sel, key=lambda r: (r[6], r[2], r[1].lower())):
            print(f'  {r[1]:32} {r[2]:22} {r[3][:22]:22} {r[4][:20]:20} {r[5]:9} {r[6]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
