#!/usr/bin/python3
"""Run inside a fresh mount and network namespace (see README)."""
import importlib.util
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('backend', Path(__file__).resolve().parents[1] / 'helpers/nmctl-netns.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def check():
    ip, nft, run = m.IP, m.NFT, m.run
    if (os.environ.get('NMCTL_PARENT_NETNS') == os.readlink('/proc/self/ns/net') or
            os.environ.get('NMCTL_PARENT_MNTNS') == os.readlink('/proc/self/ns/mnt') or
            not all(os.environ.get(k) for k in ('NMCTL_PARENT_NETNS', 'NMCTL_PARENT_MNTNS'))):
        raise RuntimeError('requires a fresh mount and network namespace')
    run('/usr/bin/mount', '--make-rprivate', '/')
    with tempfile.TemporaryDirectory() as tmp:
        Path('/run/netns').mkdir(exist_ok=True)
        run('/usr/bin/mount', '-t', 'tmpfs', 'tmpfs', '/run/netns')
        backend = m.Backend(Path(tmp) / 'state')
        backend.is_hotspot = lambda d: d['interface'] == 'wifi0'
        run('/usr/sbin/sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.default.rp_filter=0')
        run(ip, 'link', 'set', 'lo', 'up')
        processes = []
        ports = ['wifi0', 'wired0']
        server = """import select,socket
listeners=[]
for port in (445,2022,8443):
 s=socket.socket(); s.bind(('',port)); s.listen(); listeners.append(s)
dns=socket.socket(type=socket.SOCK_DGRAM); dns.bind(('',53)); listeners.append(dns)
print('ready',flush=True)
while True:
 for s in select.select(listeners,[],[])[0]:
  if s is dns:
   data,addr=s.recvfrom(100); s.sendto(addr[0].encode()+b' '+data,addr); continue
  c,addr=s.accept()
  with c: c.sendall(addr[0].encode()+b' '+c.recv(16))
"""
        client = """import socket,sys
with socket.create_connection((sys.argv[1],int(sys.argv[2])),1) as s:
 s.settimeout(1); s.sendall(b'file'); print(s.recv(100).decode())
"""

        def probe(source, target, expected, port=445):
            p = run(sys.executable, '-c', client, target, str(port), check=False, ns=source)
            if expected:
                assert p.returncode == 0 and p.stdout.strip() == expected + ' file', (p.stdout, p.stderr)
            else:
                assert p.returncode != 0, p.stdout

        def udp(source, target, expected):
            script = """import socket,sys
s=socket.socket(type=socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(b'dns',(sys.argv[1],53)); print(s.recv(100).decode())
"""
            assert run(sys.executable, '-c', script, target, ns=source).stdout.strip() == expected + ' dns'

        try:
            for index, port in enumerate(ports + ['upstream0']):
                ns = 'client' + str(index)
                prefix = f'10.42.{index}' if index < 2 else '192.168.254'
                run(ip, 'netns', 'add', ns)
                run(ip, 'link', 'add', port, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns)
                run(ip, 'addr', 'add', prefix + '.1/24', 'dev', port)
                run(ip, 'link', 'set', port, 'up')
                run(ip, '-n', ns, 'addr', 'add', prefix + '.20/24', 'dev', 'eth0')
                run(ip, '-n', ns, 'link', 'set', 'eth0', 'up')
                run(ip, '-n', ns, 'route', 'add', 'default', 'via', prefix + '.1')
                p = subprocess.Popen([ip, 'netns', 'exec', ns, sys.executable, '-u', '-c', server],
                                     stdout=subprocess.PIPE, text=True)
                processes.append(p)
                assert p.stdout.readline().strip() == 'ready'
                if index >= 2:
                    continue
                backend.nft(f'''table ip nm-shared-{port} {{
 chain nat_postrouting {{ type nat hook postrouting priority 100; ip saddr {prefix}.0/24 ip daddr != {prefix}.0/24 masquerade; }}
 chain filter_forward {{ type filter hook forward priority 0; oifname "{port}" ct state established,related accept; iifname "{port}" ip saddr {prefix}.0/24 accept; oifname "{port}" reject; }}
}}
''')
                # Actual per-device ingress redirects other gateway traffic to a sink.
                link = m.js(ip, '-j', 'address', 'show', 'dev', port)[0]
                mac = m.js(ip, '-j', '-n', ns, 'link', 'show', 'dev', 'eth0')[0]['address']
                d = dict(interface=port, mac=mac, addresses=[prefix+'.20'], gateways=[prefix+'.1'],
                         gateway_mac=link['address'], table='device'+str(index), alias=ns, host_lan='sink'+str(index))
                run(ip, 'link', 'add', d['host_lan'], 'type', 'dummy')
                run(ip, 'link', 'set', d['host_lan'], 'up')
                backend.attach(d, link)
                if port == 'wifi0':
                    wifi = dict(d, direct='direct0', vpn='tunnel0', direct_ip='169.254.0.10', vpn_ip='169.254.0.14')
            run(ip, 'link', 'add', 'vpn0', 'type', 'dummy')
            run(ip, 'addr', 'add', '10.131.232.208/32', 'dev', 'vpn0')
            run(ip, 'link', 'set', 'vpn0', 'up')
            run(ip, 'route', 'add', 'default', 'dev', 'vpn0', 'table', '1836018789')
            run(ip, 'rule', 'add', 'pref', '1', 'not', 'fwmark', m.BYPASS_MARK, 'lookup', '1836018789')
            route = m.js(ip, '-j', 'route', 'get', '10.42.0.20')[0]
            assert (route['dev'], route['prefsrc']) == ('vpn0', '10.131.232.208'), route
            probe(None, '10.42.0.20', None, port=2022)
            backend.nft(backend.host_rules(wifi, dict(vpn='vpn0', physical='upstream0', vpn_up=True,
                                                     routes=['10.42.0.0/24 dev wifi0'])))
            probe(None, '10.42.0.20', '10.42.0.1', port=2022)
            probe(None, '192.168.254.20', None, port=2022)
            run(ip, 'route', 'add', '10.42.0.20/32', 'via', '192.168.254.20', 'dev', 'upstream0')
            probe(None, '10.42.0.20', None, port=2022)
            guard = m.js(nft, '-j', 'list', 'chain', 'inet', wifi['table'], 'hotspot_output_guard')
            assert any(e['counter']['packets'] > 0 for item in guard['nftables']
                       for e in item.get('rule', {}).get('expr', []) if 'counter' in e), guard
            run(ip, 'route', 'del', '10.42.0.20/32')
            print('PASS: host TCP 2022 reroutes from the VPN source to the hotspot source')
            probe('client0', '10.42.1.20', None)
            m.refresh_shared_lan(backend, ports)
            probe('client0', '10.42.1.20', '10.42.0.20')
            probe('client1', '10.42.0.20', '10.42.1.20')
            probe('client2', '10.42.0.20', None)
            before = run(nft, '-a', 'list', 'table', 'inet', m.SHARED_TABLE).stdout
            m.refresh_shared_lan(backend, ports)
            assert before == run(nft, '-a', 'list', 'table', 'inet', m.SHARED_TABLE).stdout
            rules = m.js(nft, '-a', '-j', 'list', 'chain', 'ip', 'nm-shared-wired0', 'filter_forward')['nftables']
            handle = next(x['rule']['handle'] for x in rules if x.get('rule', {}).get('comment') == m.SHARED_OWNER)
            run(nft, 'delete', 'rule', 'ip', 'nm-shared-wired0', 'filter_forward', 'handle', str(handle))
            m.refresh_shared_lan(backend, ports)
            probe('client0', '10.42.1.20', '10.42.0.20')
            upstream = ('upstream0', ipaddress.IPv4Network('192.168.254.0/24'))
            m.refresh_shared_lan(backend, ports, upstream)
            host = subprocess.Popen([sys.executable, '-u', '-c', server], stdout=subprocess.PIPE, text=True)
            processes.append(host)
            assert host.stdout.readline().strip() == 'ready'
            nets = ['10.42.0', '10.42.1', '192.168.254']
            for index, prefix in enumerate(nets):
                ns = f'client{index}'
                probe(None, prefix+'.20', prefix+'.1', port=2022)
                udp(None, prefix+'.20', prefix+'.1')
                probe(ns, prefix+'.1', prefix+'.20', port=8443)
                udp(ns, prefix+'.1', prefix+'.20')
                for other in nets:
                    if other != prefix:
                        probe(ns, other+'.20', prefix+'.20')
            # A public destination physically reachable via the upstream is still
            # subject to the host VPN route and the managed station's namespace.
            run(ip, '-n', 'client2', 'addr', 'add', '203.0.113.8/32', 'dev', 'eth0')
            run(ip, 'route', 'add', '203.0.113.8/32', 'via', '192.168.254.20', 'dev', 'upstream0')
            probe(None, '203.0.113.8', None)
            probe('client0', '203.0.113.8', None)
            print('PASS: all three LANs, TCP 445 in six directions, host TCP 8443/2022 and UDP 53 on each LAN')
            before = run(nft, '-a', 'list', 'table', 'inet', m.SHARED_TABLE).stdout
            m.refresh_shared_lan(backend, ports, upstream)
            assert before == run(nft, '-a', 'list', 'table', 'inet', m.SHARED_TABLE).stdout
            m.refresh_shared_lan(backend, ports, ('upstream0', ipaddress.IPv4Network('192.168.253.0/24')))
            probe('client2', '10.42.0.20', None)
            run(nft, 'delete', 'table', 'ip', 'nm-shared-wired0')
            m.refresh_shared_lan(backend, ports, upstream)
            probe('client2', '10.42.0.20', '192.168.254.20')
            m.refresh_shared_lan(backend, [])
            probe('client0', '10.42.1.20', None)
            assert m.SHARED_OWNER not in run(nft, 'list', 'ruleset').stdout
            print('PASS: two-way TCP 445, original client addresses, upstream isolation, reconciliation and cleanup')
        finally:
            for p in processes:
                p.terminate()
                p.wait(timeout=3)
            backend.lock.close()


if __name__ == '__main__':
    check()
