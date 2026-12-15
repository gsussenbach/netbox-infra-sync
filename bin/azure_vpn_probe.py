#!/usr/bin/env python3
"""Azure site-to-site VPNs vs NetBox. READ ONLY: writes nothing, never reads shared keys.

    sudo -u netbox-sync /usr/bin/python3 /opt/netbox-sync/bin/azure_vpn_probe.py [--json /tmp/azure_vpn.json]

Azure (Resource Graph, svc-netbox-azure-ro):
  VPN gateways         virtualNetworkGateways: SKU, VPN type, active-active, BGP ASN, public IPs, VNet
  local gateways       localNetworkGateways: the other end (peer public IP or FQDN, address spaces, BGP)
  connections          connections: gateway <-> local gateway (or VNet-to-VNet / ExpressRoute), protocol,
                       custom IPsec policy, policy-based selectors, status
NetBox: who holds each peer IP (Firebox WAN, AWS, ...), which remote prefixes exist, and the NetBox
VPN objects (tunnels, IKE/IPsec policies) that are there today.
"""
import argparse, collections, ipaddress, json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nb_client as A                                        # noqa: E402
import azure_probe as AP                                    # noqa: E402

Q_GW = """Resources | where type =~ 'microsoft.network/virtualnetworkgateways'
| project id, name, subscriptionId, resourceGroup, location, gwtype = properties.gatewayType,
  vpntype = properties.vpnType, sku = properties.sku.name, gen = properties.vpnGatewayGeneration,
  aa = properties.activeActive, bgp = properties.enableBgp, asn = properties.bgpSettings.asn,
  bgpPeer = properties.bgpSettings.bgpPeeringAddress, ipconf = properties.ipConfigurations,
  p2s = properties.vpnClientConfiguration"""
Q_LGW = """Resources | where type =~ 'microsoft.network/localnetworkgateways'
| project id, name, subscriptionId, resourceGroup, location, ip = properties.gatewayIpAddress,
  fqdn = properties.fqdn, spaces = properties.localNetworkAddressSpace.addressPrefixes,
  asn = properties.bgpSettings.asn, bgpPeer = properties.bgpSettings.bgpPeeringAddress"""
Q_CONN = """Resources | where type =~ 'microsoft.network/connections'
| project id, name, subscriptionId, resourceGroup, location, ctype = properties.connectionType,
  gw1 = properties.virtualNetworkGateway1.id, gw2 = properties.virtualNetworkGateway2.id,
  lgw = properties.localNetworkGateway2.id, peer = properties.peer.id, proto = properties.connectionProtocol,
  bgp = properties.enableBgp, pbts = properties.usePolicyBasedTrafficSelectors,
  ipsec = properties.ipsecPolicies, status = properties.connectionStatus, mode = properties.connectionMode,
  dpd = properties.dpdTimeoutSeconds"""


def lid(x):
    return (x or '').lower()


def short(x):
    return (x or '').rsplit('/', 1)[-1]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--json')
    a = ap.parse_args()
    t0 = time.time()
    azc = AP.Azure(A.read_env(AP.AZ_ENV))
    subs = [s for s in azc.subscriptions() if s.get('state') == 'Enabled']
    sn = {s['subscriptionId']: s['displayName'] for s in subs}
    ids = [s['subscriptionId'] for s in subs]
    gws, lgws, conns = azc.graph(Q_GW, ids), azc.graph(Q_LGW, ids), azc.graph(Q_CONN, ids)
    pips = {lid(p['id']): p for p in azc.graph(AP.Q_PIP, ids)}
    env = A.read_env(AP.NB_ENV)
    nb = A.NB(env.get('NETBOX_URL', A.DEFAULT_URL), env['NETBOX_TOKEN'])
    ips = collections.defaultdict(list)
    for ip in nb.all('/api/ipam/ip-addresses/'):
        ips[ip['address'].split('/')[0]].append(ip)
    pfx = {p['prefix'] for p in nb.all('/api/ipam/prefixes/?vrf_id=null')}
    nb_vpn = {k: (nb.get(f'/api/vpn/{k}/?limit=1') or {}).get('count', '?')
              for k in ('tunnels', 'tunnel-groups', 'ike-policies', 'ipsec-policies', 'ipsec-profiles')}

    def who(addr):
        hs = ips.get(addr or '', [])
        if not hs:
            return 'not in NetBox'
        out = []
        for h in hs:
            ao = h.get('assigned_object') or {}
            par = (ao.get('virtual_machine') or ao.get('device') or {}).get('name')
            out.append(f'{par} {ao.get("name")}' if par else f'unassigned ({(h.get("description") or "")[:50]})')
        return '; '.join(out)

    gw_by = {lid(g['id']): g for g in gws}
    lgw_by = {lid(x['id']): x for x in lgws}
    print(f'Azure VPN probe ({time.strftime("%Y-%m-%d %H:%M")}), read only. {len(gws)} virtual network gateways, '
          f'{len(lgws)} local network gateways, {len(conns)} connections.')
    print('NetBox VPN objects today: ' + ', '.join(f'{v} {k}' for k, v in nb_vpn.items()) + '\n')
    for g in sorted(gws, key=lambda x: (sn.get(x['subscriptionId'], ''), x['name'].lower())):
        pub = [((pips.get(lid(((c.get('properties') or {}).get('publicIPAddress') or {}).get('id'))) or {}).get('ip') or '?')
               for c in g.get('ipconf') or []]
        vnet = short(((((g.get('ipconf') or [{}])[0].get('properties') or {}).get('subnet') or {}).get('id') or '')
                     .rsplit('/subnets/', 1)[0])
        print(f'== {g["name"]}  ({sn.get(g["subscriptionId"])}, {g["location"]}, {g.get("gwtype")}, {g.get("vpntype")}, '
              f'SKU {g.get("sku")} {g.get("gen") or ""}{", active-active" if g.get("aa") else ""}'
              f'{", BGP ASN " + str(g.get("asn")) if g.get("bgp") else ""})')
        print(f'   VNet {vnet}, public IP {", ".join(pub)}' + ('   (+ point-to-site)' if g.get('p2s') else ''))
        mine = [c for c in conns if lid(c.get('gw1')) == lid(g['id'])]
        for c in sorted(mine, key=lambda x: x['name'].lower()):
            lg = lgw_by.get(lid(c.get('lgw')))
            if lg:
                peer = lg.get('ip') or lg.get('fqdn') or '?'
                far = f'local gw {lg["name"]}: peer {peer} [{who(lg.get("ip"))}]'
                spaces = lg.get('spaces') or []
            elif c.get('gw2'):
                g2 = gw_by.get(lid(c['gw2']))
                far, spaces = f'VNet-to-VNet -> {g2["name"] if g2 else short(c["gw2"])}', []
            else:
                far, spaces = f'{c.get("ctype")} -> {short(c.get("peer"))}', []
            pol = c.get('ipsec') or []
            pols = '; '.join(f'IKE {p.get("ikeEncryption")}/{p.get("ikeIntegrity")}/{p.get("dhGroup")}, '
                             f'IPsec {p.get("ipsecEncryption")}/{p.get("ipsecIntegrity")}/{p.get("pfsGroup")}, '
                             f'SA {p.get("saLifeTimeSeconds")}s' for p in pol) or 'Azure default policy'
            print(f'   - {c["name"]}  [{c.get("status") or "status n/a"}]  {c.get("ctype")} {c.get("proto") or ""}'
                  f'{", BGP" if c.get("bgp") else ""}{", policy-based selectors" if c.get("pbts") else ""}')
            print(f'       {far}')
            if spaces:
                print('       remote prefixes: ' + ', '.join(f'{s}{"" if s in pfx else " (not in NetBox)"}' for s in spaces))
            print(f'       crypto: {pols}')
        if not mine:
            print('   (no connections)')
        print()
    orphan_l = [x for x in lgws if not any(lid(c.get('lgw')) == lid(x['id']) for c in conns)]
    if orphan_l:
        print('Local network gateways with no connection: ' + ', '.join(f'{x["name"]} ({x.get("ip") or x.get("fqdn")})' for x in orphan_l))
    print(f'\nDone in {time.time() - t0:.0f} s. Nothing was written, no shared keys were read.')
    if a.json:
        with open(a.json, 'w') as fh:
            json.dump({'gateways': gws, 'local_gateways': lgws, 'connections': conns}, fh, indent=1, default=str)
        print(f'JSON: {a.json}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
