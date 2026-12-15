#!/usr/bin/env python3
"""Check the NetBox Azure service principal (svc-netbox-azure-ro). READ ONLY.

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/tools/azure_check.py [--negative-test]

Reads /etc/netbox-sync/azure.env (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET).
1. signs in (client credentials) - never prints the secret or the token
2. lists the subscriptions it can see
3. counts VNets, subnets, VMs, NICs and public IPs per subscription (Azure Resource Graph)
--negative-test: tries to create resource group "netbox-rbac-test" in the first subscription.
   Expected 403 (Reader cannot write). If it is created, it is deleted at once and the
   check FAILS: the principal has more than Reader.
Exit 0 = all OK, 1 = a check failed.
"""
import json, os, sys, urllib.error, urllib.parse, urllib.request

ENV = '/etc/netbox-sync/azure.env'
ARM = 'https://management.azure.com'


def load_env(path):
    out = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def call(method, url, tok=None, body=None, form=False):
    data = None
    hdr = {}
    if tok:
        hdr['Authorization'] = 'Bearer ' + tok
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body).encode()
        else:
            data = json.dumps(body).encode()
            hdr['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {'raw': raw[:300].decode(errors='replace')}


def main():
    neg = '--negative-test' in sys.argv
    try:
        env = load_env(ENV)
        t, c, s = env['AZURE_TENANT_ID'], env['AZURE_CLIENT_ID'], env['AZURE_CLIENT_SECRET']
    except (OSError, KeyError) as e:
        print(f'FAIL cannot read {ENV}: {e}')
        return 1
    if '<' in s or len(s) < 20:
        print('FAIL AZURE_CLIENT_SECRET looks like a placeholder, not the real secret value')
        return 1
    st, d = call('POST', f'https://login.microsoftonline.com/{t}/oauth2/v2.0/token',
                 body={'grant_type': 'client_credentials', 'client_id': c, 'client_secret': s,
                       'scope': ARM + '/.default'}, form=True)
    if st != 200 or 'access_token' not in d:
        print(f'FAIL login HTTP {st}: {(d.get("error_description") or d.get("error") or "")[:220]}')
        return 1
    tok = d['access_token']
    print('OK   login (token not shown)')
    st, d = call('GET', ARM + '/subscriptions?api-version=2022-12-01', tok)
    subs = d.get('value', []) if st == 200 else []
    if not subs:
        print(f'FAIL no subscriptions visible (HTTP {st}): Reader not assigned yet, or not propagated (wait ~5 min)')
        return 1
    print(f'OK   {len(subs)} subscription(s):')
    for x in subs:
        print(f'       {x["displayName"]} | {x["state"]} | {x["subscriptionId"]}')
    q = ("Resources | where type in~ ('microsoft.network/virtualnetworks','microsoft.compute/virtualmachines',"
         "'microsoft.network/networkinterfaces','microsoft.network/publicipaddresses') "
         "| summarize n=count() by subscriptionId, type")
    st, d = call('POST', ARM + '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01', tok,
                 {'subscriptions': [x['subscriptionId'] for x in subs], 'query': q})
    if st != 200:
        print(f'FAIL Resource Graph HTTP {st}: {json.dumps(d)[:220]}')
        return 1
    names = {x['subscriptionId']: x['displayName'] for x in subs}
    short = {'microsoft.network/virtualnetworks': 'VNets', 'microsoft.compute/virtualmachines': 'VMs',
             'microsoft.network/networkinterfaces': 'NICs', 'microsoft.network/publicipaddresses': 'public IPs'}
    per = {}
    for r in d.get('data', []):
        per.setdefault(r['subscriptionId'], {})[short.get(r['type'].lower(), r['type'])] = r['n']
    print('OK   Resource Graph:')
    for sid in names:
        v = per.get(sid, {})
        print(f'       {names[sid]}: ' + ', '.join(f'{v.get(k, 0)} {k}' for k in ('VNets', 'VMs', 'NICs', 'public IPs')))
    rc = 0
    if neg:
        sid = subs[0]['subscriptionId']
        url = f'{ARM}/subscriptions/{sid}/resourcegroups/netbox-rbac-test?api-version=2021-04-01'
        st, d = call('PUT', url, tok, {'location': 'westus2'})
        if st == 403:
            print(f'OK   negative test: create resource group refused (403 {d.get("error", {}).get("code", "")}) - read-only confirmed')
        elif st in (200, 201):
            call('DELETE', url, tok)
            print('FAIL negative test: resource group was CREATED (and deleted again) - the principal has more than Reader. Roll back.')
            rc = 1
        else:
            print(f'WARN negative test: unexpected HTTP {st}: {json.dumps(d)[:200]}')
    return rc


if __name__ == '__main__':
    raise SystemExit(main())
