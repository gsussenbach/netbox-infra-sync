#!/usr/bin/env python3
"""Small read-only NetBox API client shared by the syncs and tools (standard library only).

    env = read_env('/etc/netbox-sync/token.env')      # NETBOX_URL=..., NETBOX_TOKEN=...
    nb = NB(env['NETBOX_URL'], env['NETBOX_TOKEN'])
    nb.get('/api/dcim/devices/?name=sw01')            # one page (dict), None on 404
    nb.all('/api/ipam/ip-addresses/')                 # every result, all pages (list)
"""
import json, urllib.error, urllib.parse, urllib.request

DEFAULT_URL = 'https://netbox.example.com'            # set NETBOX_URL in /etc/netbox-sync/token.env


def read_env(path):
    """KEY=VALUE file -> dict ('#' comments and blank lines ignored, quotes stripped)."""
    out = {}
    for line in open(path, encoding='utf-8'):
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip().strip('"\'')
    return out


def read_json(path, default=None):
    """Optional JSON config file -> dict; a missing file gives the default."""
    try:
        with open(path, encoding='utf-8') as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {} if default is None else default


class NB:
    def __init__(self, url, token):
        self.url, self.token = url.rstrip('/'), token

    def get(self, path):
        req = urllib.request.Request(self.url + path, headers={'Authorization': f'Token {self.token}',
                                                               'Accept': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def all(self, path):
        sep = '&' if '?' in path else '?'
        url, out = f'{path}{sep}limit=1000', []
        while url:
            page = self.get(url)
            out += page['results']
            nxt = page.get('next')
            url = ('/api' + nxt.split('/api', 1)[1]) if nxt else None
        return out
