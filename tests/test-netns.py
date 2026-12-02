#!/usr/bin/python3
"""Real-packet test. MUST run in a fresh mount + network namespace."""
import contextlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location('backend', os.environ.get('NMCTL_TEST_HELPER', str(Path(__file__).resolve().parents[1] / 'helpers/nmctl-netns.py')))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class NamespaceTest(unittest.TestCase):
    def test_service_switches(self):
        with tempfile.TemporaryDirectory() as directory:
            preferences = Path(directory) / 'preferences.json'
            backend = m.Backend(directory)
            self.addCleanup(backend.lock.close)
            with patch.object(m, 'SERVICE_PREFERENCES', preferences), patch.object(
                    m, 'google_ipv4_ranges', return_value=['8.8.8.0/24']):
                backend.load_services()
                standard = backend.service_policies['default']
                for service in ('Google', 'OpenAI Codex'):
                    backend.load_services(dict(profile='usb', service=service, enabled=False))
                self.assertEqual(backend.service_policies['usb'], ([], []))
                self.assertEqual(standard, backend.service_policies['default'])
                saved = preferences.read_bytes()
                with self.assertRaises(ValueError):
                    backend.load_services(dict(profile='usb', service='Telegram', enabled=True))
                self.assertEqual(preferences.read_bytes(), saved)
                self.assertTrue(backend.service_selection_changed({}, 'usb'))
                self.assertFalse(backend.service_selection_changed({}, 'default'))
                backend.lock.close()
                backend = m.Backend(directory)
                self.addCleanup(backend.lock.close)
                backend.load_services()
                self.assertEqual(backend.service_policies['usb'], ([], []))

                device = dict(namespace='test', interface='usb0', gateways=['10.42.0.1'],
                              direct_ip='169.254.0.9', vpn_ip='169.254.0.13', alias='test',
                              service_profile='usb', enabled_services=['Google', 'OpenAI Codex'])
                config = dict(routes=[], exception='8.155.139.254', direct_dns='8.8.8.8', vpn_dns='10.64.0.1')
                backend.table_state = Mock(return_value=[])
                backend.nft = Mock()
                backend.stop_google_dns = Mock()
                backend.google_dns_process = Mock(return_value=1234)
                with patch.object(m, 'service_profile', return_value='usb'), patch.object(
                        m, 'js', return_value=[]), patch.object(m, 'run') as run:
                    backend.configure_services(device, config, 'direct')
                self.assertTrue(device['google_active'])
                self.assertEqual(device['enabled_services'], [])
                self.assertIn('flush set inet nmctl_google learned', backend.nft.call_args.args[0])
                self.assertNotIn('add element', backend.nft.call_args.args[0])
                args = run.call_args.args
                dns_args = args[args.index('--')+1:]
                self.assertIn('--server=8.8.8.8@169.254.0.9', dns_args)
                self.assertFalse(any(arg.startswith('--nftset=') for arg in dns_args))
                subprocess.run([m.DNSMASQ, '--test', *dns_args], check=True)
                backend.load_services(dict(profile='usb', service='OpenAI Codex', enabled=True))
                domains, ranges = backend.service_policies['usb']
                self.assertIn('chatgpt.com', domains)
                self.assertNotIn('google.com', domains)
                self.assertEqual(ranges, [])
                self.assertEqual(standard, backend.service_policies['default'])

    def test_forget_one_device(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = m.Backend(directory)
            self.addCleanup(backend.lock.close)
            target = 'lan0/02:00:00:00:00:01'
            peer = 'lan0/02:00:00:00:00:02'
            record = dict(namespace='nmctl-0001', slot=1, table='nmctl_ns_0001',
                          route_direct=50002, route_vpn=50003,
                          host_lan='nmc0001l', direct='nmc0001d', vpn='nmc0001v', alias='test')
            backend.state['devices'] = {target: record, peer: {'untouched': True}}
            backend.save()
            backend.lock.close()

            def empty_network(program, *args, **kwargs):
                return {'nftables': []} if program == m.NFT else []

            # Drive the same JSON entry point used by the daemon, twice to cover retries.
            for _ in range(2):
                request = io.StringIO(json.dumps(dict(action='forget', key=target)))
                with patch.object(m, 'js', side_effect=empty_network), patch.object(
                        m.os, 'geteuid', return_value=0), patch.object(sys, 'stdin', request), patch.object(
                        sys, 'argv', ['nmctl-netns.py', '--state-dir', directory]), contextlib.redirect_stdout(io.StringIO()):
                    m.main()
            self.assertEqual(json.loads(backend.path.read_text())['devices'], {peer: {'untouched': True}})

    def test_vpn_services(self):
        domains, prefixes = m.vpn_services(['8.8.8.0/24'], 'default')
        self.assertNotIn('chatgpt.com', domains)
        for domain in ('youtube.com', 'x.com', 'twimg.com', 't.me', 'cdninstagram.com',
                       'whatsapp.net', 'mail.proton.me', 'redd.it'):
            self.assertIn(domain, domains)
        nets = list(map(ipaddress.IPv4Network, prefixes))
        for target in ('8.8.8.8', '149.154.167.50', '91.108.56.1'):
            self.assertTrue(any(ipaddress.IPv4Address(target) in n for n in nets))
        self.assertFalse(any(ipaddress.IPv4Address('1.1.1.1') in n for n in nets))
        suffixes = '/' + '/'.join(domains) + '/'
        subprocess.run([m.DNSMASQ, '--test', '--conf-file=/dev/null',
                        '--server=' + suffixes + '10.64.0.1@10.0.0.2',
                        '--nftset=' + suffixes + '4#inet#nmctl_google#learned'], check=True)

        usb_domains, usb_prefixes = m.vpn_services(['8.8.8.0/24'], 'usb')
        self.assertEqual(usb_prefixes, ['8.8.8.0/24'])
        for domain in ('google.com', 'youtube.com', 'chatgpt.com', 'api.openai.com', 'auth.openai.com'):
            self.assertIn(domain, usb_domains)
        for domain in ('x.com', 't.me', 'instagram.com', 'whatsapp.net', 'mail.proton.me', 'reddit.com'):
            self.assertNotIn(domain, usb_domains)

    def test_usb_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dev = root / 'lan0' / 'device'
            dev.mkdir(parents=True)
            (dev / 'subsystem').symlink_to(root / 'usb')
            self.assertEqual(m.service_profile('lan0', root), 'usb')
            (root / 'lan0' / 'phy80211').mkdir()
            self.assertEqual(m.service_profile('lan0', root), 'default')
            self.assertEqual(m.service_profile('enx123', root), 'default')

    def check_mdns_packets(self, backend, open_lan=False):
        """Exercise the real ingress rules before L2 forwarding, like an AP.

        A bridge's own ingress hook only sees its local copy. Put temporary
        copies on its ports too, so peer-delivery tests cannot bypass the rules.
        No packets or listeners escape the enclosing test network namespace.
        """
        r, ip = m.run, m.IP
        tables = []
        try:
            if open_lan:
                link = m.js(ip, '-j', 'address', 'show', 'dev', 'lan0')[0]
                network = ipaddress.IPv4Network('10.42.0.0/24')
                # Model AP ingress on each bridge port, before L2 forwarding.
                for iface in ('lan0', 'port1', 'port2'):
                    table = 'open_' + iface
                    script, _ = m.shared_rules([(iface, network, link)], [iface])
                    backend.nft('\n'.join(line.replace(m.SHARED_TABLE, table)
                                          for line in script if ' netdev ' in line) + '\n')
                    tables.append(table)
            for n, d in enumerate(backend.state['devices'].values(), 1):
                table = f'mdns_check{n}'
                text = r(m.NFT, 'list', 'chain', 'netdev', d['table'], 'ingress').stdout
                text = text.replace('table netdev ' + d['table'], 'table netdev ' + table)
                text = text.replace('device "lan0"', f'device "port{n}"')
                backend.nft(text)
                tables.append(table)

            def delivery(n, family, target, port=5353, source_port=5353, peer=False, expected=True):
                v6 = family == 6
                iface = 'eth0' if peer else 'lan0'
                rx_ns = f'client{3-n}' if peer else None
                receiver = f'''import socket,struct
s=socket.socket(socket.AF_INET6 if {v6!r} else socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,{iface.encode()!r})
s.bind(('::' if {v6!r} else '0.0.0.0',{port}))
if {ipaddress.ip_address(target).is_multicast!r}:
 if {v6!r}: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_JOIN_GROUP,socket.inet_pton(socket.AF_INET6,{target!r})+struct.pack('@I',socket.if_nametoindex({iface!r})))
 else: s.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,socket.inet_aton({target!r})+socket.inet_aton({'10.42.0.' + str(4-n) if peer else '10.42.0.1'!r}))
s.settimeout({2 if expected else 0.4})
print('ready',flush=True)
try: print(s.recv(4096).hex(),flush=True)
except TimeoutError: print('timeout',flush=True)
'''
                args = (m.namespace_prefix(rx_ns) if rx_ns else []) + ['/usr/bin/python3', '-u', '-c', receiver]
                p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    self.assertEqual(p.stdout.readline().strip(), 'ready')
                    # A minimal DNS question; the firewall must preserve its bytes.
                    payload = bytes.fromhex('000000000001000000000000') + b'\x05nmctl\x05local\x00\x00\x01\x00\x01'
                    sender = f'''import socket
s=socket.socket(socket.AF_INET6 if {v6!r} else socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'eth0')
idx=socket.if_nametoindex('eth0')
if {v6!r}:
 s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_IF,idx)
 s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255)
 s.bind(('fe80::{n+10}',{source_port},0,idx))
else:
 s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
 s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,255)
 s.bind(('10.42.0.{n+1}',{source_port}))
s.sendto({payload!r},({target!r},{port},0,idx) if {v6!r} else ({target!r},{port}))
'''
                    r('/usr/bin/python3', '-c', sender, ns=f'client{n}')
                    output, error = p.communicate(timeout=4)
                    self.assertEqual(p.returncode, 0, error)
                    self.assertEqual(output.strip(), payload.hex() if expected else 'timeout',
                                     (n, family, target, port, source_port, peer))
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.communicate()
                    p.stdout.close()
                    p.stderr.close()

            for n in (1, 2):
                for family, group, host, peer_addr in ((4, '224.0.0.251', '10.42.0.1', f'10.42.0.{4-n}'),
                                                       (6, 'ff02::fb', 'fe80::1', f'fe80::{13-n}')):
                    delivery(n, family, group)
                    delivery(n, family, group, peer=True)
                    delivery(n, family, host)
                    delivery(n, family, host, port=40000)  # legacy unicast reply
                    delivery(n, family, peer_addr, peer=True)
                    delivery(n, family, peer_addr, port=40000, peer=True)
                    delivery(n, family, group, port=5354, expected=open_lan)
                    delivery(n, family, host, port=40000, source_port=5352, expected=open_lan or family == 4)
                    delivery(n, family, peer_addr, port=40000, source_port=5352, peer=True)
                delivery(n, 4, '224.0.0.252', expected=open_lan)
                for port in (1900, 3702):
                    delivery(n, 4, '239.255.255.250', port=port, source_port=42000, peer=True)
                    delivery(n, 6, 'ff02::c', port=port, source_port=42000, peer=True)
                delivery(n, 4, '239.255.255.250', port=9999, expected=open_lan)
                delivery(n, 4, '10.42.0.255', port=137, source_port=137, peer=True)
                delivery(n, 4, '255.255.255.255', port=138, source_port=138, peer=True)
        finally:
            for table in tables:
                r(m.NFT, 'delete', 'table', 'netdev', table)

    def test_invalid_input(self):
        good = dict(action='apply', key='lan0/02:00:00:00:00:01', mode='direct', addresses=['10.42.0.2'],
                    config=dict(physical='wan0', vpn='wg-test', gateway='192.0.2.2', direct_dns='8.8.8.8',
                                vpn_dns='9.9.9.9', exception='8.155.139.254', vpn_up=True,
                                routes=['10.42.0.0/24 dev lan0']))
        import copy
        self.assertEqual(m.validate(copy.deepcopy(good))['vpn'], 'wg-test')
        for field, value in [('key', 'lan0/02:00:00:00:00:01;bad'), ('mode', 'anything'),
                             ('addresses', []), ('addresses', ['8.8.8.8;bad']), ('addresses', ['::1'])]:
            req = copy.deepcopy(good)
            req[field] = value
            with self.assertRaises(ValueError):
                m.validate(req)
        for field, value in [('physical', 'eth0;bad'), ('vpn_up', 'true'), ('routes', ['0.0.0.0/0 dev bad;']),
                             ('gateway', '127.0.0.1'), ('vpn_dns', 'bad')]:
            req = copy.deepcopy(good)
            req['config'][field] = value
            with self.assertRaises(ValueError):
                m.validate(req)

    def test_hotspot_services_and_peers(self):
        device = dict(interface='wlp3s0', mac='68:3e:26:9d:c5:b5', addresses=['10.42.0.61'],
                      gateway_mac='dc:97:ba:3d:15:d0', gateways=['10.42.0.1'],
                      table='nmctl_ns_0003', alias='test device', host_lan='nmc0003l',
                      direct='nmc0003d', vpn='nmc0003v', direct_ip='169.254.0.26', vpn_ip='169.254.0.30')
        config = dict(physical='wan0', vpn='wg-test', vpn_up=True,
                      routes=['10.42.0.0/24 dev wlp3s0', '192.168.7.0/24 dev wlp3s0'])
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        backend = m.Backend(directory.name)
        self.addCleanup(backend.lock.close)
        backend.table_state = Mock(return_value=[])
        backend.nft = Mock()
        for wireless, mac, client, gateway in (
                (True, device['mac'], '10.42.0.61', '10.42.0.1'),
                (True, '02:00:00:00:00:02', '192.168.7.42', '192.168.7.1'),
                (False, device['mac'], '10.42.0.61', '10.42.0.1')):
            with self.subTest(wireless=wireless, client=client):
                backend.is_hotspot = Mock(return_value=wireless)
                d = dict(device, mac=mac, addresses=[client, '198.51.100.42'], gateways=[gateway])
                link = {'addr_info': [dict(family='inet', local=gateway, prefixlen=24)]}
                backend.attach(d, link)
                ingress = backend.nft.call_args.args[0]
                host = backend.host_rules(d, config)
                if wireless:
                    self.assertNotIn('198.51.100.42', ingress)
                    self.assertNotIn('198.51.100.42', host)
                    for proto in ('tcp dport != 53', 'udp dport != { 53, 67 }', 'icmp type echo-request'):
                        match = (f'ether saddr {mac} ether daddr {d["gateway_mac"]} '
                                 f'ip saddr {{ {client} }} ip daddr {{ {gateway} }} {proto}')
                        self.assertLess(ingress.index(match), ingress.index('fwd to'))
                        self.assertIn(match, host)
                    self.assertLess(ingress.index('nmctl hotspot peer IPv4'), ingress.index('fwd to'))
                    self.assertIn('ct direction reply ct mark 0x00000f41 '
                                  f'ip saddr {{ {gateway} }} ip daddr {{ {client} }}', host)
                else:
                    self.assertNotIn('nmctl hotspot', ingress)
                    self.assertNotIn('hotspot_reply', host)

    def test_isolated_switch(self):
        if os.environ.get('NMCTL_NETNS_TEST') != '1':
            self.skipTest('requires isolated mount/network namespaces; see tests/run-netns-test.sh')
        self.assertNotEqual(os.readlink('/proc/self/ns/net'), os.environ['NMCTL_PARENT_NETNS'])
        self.assertNotEqual(os.readlink('/proc/self/ns/mnt'), os.environ['NMCTL_PARENT_MNTNS'])
        r, ip = m.run, m.IP
        r('/usr/bin/mount', '--make-rprivate', '/')
        with tempfile.TemporaryDirectory(prefix='nmctl-netns-test-') as directory:
            registry = Path(directory) / 'netns'
            registry.mkdir()
            r('/usr/bin/mount', '--bind', str(registry), '/run/netns')
            r('/usr/sbin/sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.default.rp_filter=0')
            r(ip, 'link', 'set', 'lo', 'up')
            r(ip, 'link', 'add', 'lan0', 'type', 'bridge')
            r(ip, 'address', 'add', '10.42.0.1/24', 'dev', 'lan0')
            r(ip, 'link', 'set', 'lan0', 'up')
            r(ip, 'link', 'set', 'lan0', 'type', 'bridge', 'mcast_snooping', '0')
            r(ip, '-6', 'address', 'add', 'fe80::1/64', 'dev', 'lan0', 'nodad')
            for n in (1, 2):
                ns = f'client{n}'
                r(ip, 'netns', 'add', ns)
                r(ip, 'link', 'add', f'port{n}', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns)
                r(ip, 'link', 'set', f'port{n}', 'master', 'lan0')
                r(ip, 'link', 'set', f'port{n}', 'up')
                r(ip, '-n', ns, 'link', 'set', 'eth0', 'address', f'02:00:00:00:00:0{n}')
                r(ip, '-n', ns, 'address', 'add', f'10.42.0.{n+1}/24', 'dev', 'eth0')
                r(ip, '-n', ns, 'link', 'set', 'eth0', 'up')
                r(ip, '-n', ns, '-6', 'address', 'add', f'fe80::{n+10}/64', 'dev', 'eth0', 'nodad')
                r(ip, '-n', ns, 'route', 'add', 'default', 'via', '10.42.0.1')
            r(ip, 'netns', 'add', 'server')
            r(ip, '-n', 'server', 'link', 'set', 'lo', 'up')
            for a in ('1.1.1.1', '9.9.9.9'):
                r(ip, '-n', 'server', 'address', 'add', a + '/32', 'dev', 'lo')
            for host, addr in (('wan0', '192.0.2'), ('wg-test', '10.8.0')):
                r(ip, 'link', 'add', host, 'type', 'veth', 'peer', 'name', host, 'netns', 'server')
                r(ip, 'address', 'add', addr + '.1/24', 'dev', host)
                r(ip, '-n', 'server', 'address', 'add', addr + '.2/24', 'dev', host)
                r(ip, 'link', 'set', host, 'up')
                r(ip, '-n', 'server', 'link', 'set', host, 'up')
            r(ip, 'route', 'add', 'default', 'via', '192.0.2.2')
            peer = m.js(ip, '-n', 'server', '-j', 'link', 'show', 'dev', 'wg-test')[0]['address']
            host_mac = m.js(ip, '-j', 'link', 'show', 'dev', 'wg-test')[0]['address']
            r(ip, '-n', 'server', 'neigh', 'add', '10.8.0.1', 'lladdr', host_mac, 'nud', 'permanent', 'dev', 'wg-test')
            for a in ('1.1.1.1', '9.9.9.9'):
                r(ip, 'neigh', 'add', a, 'lladdr', peer, 'nud', 'permanent', 'dev', 'wg-test')
            # Real WireGuard MTU is smaller than the client LAN's 1500 bytes.
            r(ip, 'link', 'set', 'wg-test', 'mtu', '1325')
            # Mullvad may reinstall its catch-all rule at priority 0, even
            # before the main-table exception. It must not steal return traffic.
            r(ip, 'route', 'add', 'default', 'dev', 'wg-test', 'table', '1836018789')
            r(ip, 'rule', 'add', 'pref', '0', 'not', 'fwmark', '0x6d6f6c65', 'lookup', '1836018789')
            r(m.NFT, '-f', '-', data='table inet vpn_policy { chain nat { type nat hook postrouting priority 100; policy accept; oifname "wg-test" ct mark 0xf41 drop; }\n}\n')
            server = '''import socket,select
socks=[]
for ip,port in [('1.1.1.1',19000),('1.1.1.1',53),('9.9.9.9',53)]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((ip,port)); socks.append(s)
while True:
 for s in select.select(socks,[],[])[0]:
  data,peer=s.recvfrom(4096); s.sendto((peer[0]+'|'+s.getsockname()[0]).encode(),peer)
'''
            process = subprocess.Popen([ip, 'netns', 'exec', 'server', '/usr/bin/python3', '-u', '-c', server])
            tcp_server = '''import socket,threading,hashlib
def serve(c):
 try:
  c.settimeout(4); payload=bytearray()
  while len(payload)<262144:
   part=c.recv(65536)
   if not part: return
   payload.extend(part)
  mss=c.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG)
  c.sendall(str(mss).encode().ljust(8,b' ')+hashlib.sha256(payload).digest()+bytes(payload))
 except OSError: pass
 finally: c.close()
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('1.1.1.1',19443)); s.listen()
while True:
 c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
'''
            tcp_process = subprocess.Popen([ip, 'netns', 'exec', 'server', '/usr/bin/python3', '-u', '-c', tcp_server])
            echo_server = '''import socket,threading
def serve(c,peer):
 try:
  while c.recv(1024): c.sendall((peer[0]+'\\n').encode())
 except OSError: pass
 finally: c.close()
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('1.1.1.1',19444)); s.listen()
print('ready',flush=True)
while True:
 c,peer=s.accept(); threading.Thread(target=serve,args=(c,peer),daemon=True).start()
'''
            echo_process = subprocess.Popen([ip, 'netns', 'exec', 'server', '/usr/bin/python3', '-u', '-c', echo_server], stdout=subprocess.PIPE, text=True)
            clients = []
            backend = m.Backend(Path(directory) / 'state')
            # The bridge models the AP in this isolated test.
            backend.is_hotspot = lambda d: d['interface'] == 'lan0'
            observer = None
            config = dict(physical='wan0', vpn='wg-test', gateway='192.0.2.2', direct_dns='1.1.1.1',
                          vpn_dns='9.9.9.9', exception='8.155.139.254', vpn_up=True,
                          routes=['10.42.0.0/24 dev lan0', '192.0.2.0/24 dev wan0'])
            def request(n, mode):
                return dict(action='apply', key=f'lan0/02:00:00:00:00:0{n}', mode=mode,
                            addresses=[f'10.42.0.{n+1}'], config=config)
            def probe(n, dns=False, port=23000):
                code = f'''import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.bind(('0.0.0.0',{port}))
s.sendto(b'test', {('10.42.0.1',53) if dns else ('1.1.1.1',19000)!r}); print(s.recv(4096).decode())
'''
                return r(ip, 'netns', 'exec', f'client{n}', '/usr/bin/python3', '-c', code).stdout.strip()
            def tcp_transfer(n):
                code = '''import socket,hashlib
payload=b'nmctl-large-transfer'*13108
payload=payload[:262144]
s=socket.socket(); s.settimeout(4); s.connect(('1.1.1.1',19443)); s.sendall(payload)
reply=bytearray()
while len(reply)<len(payload)+40:
 part=s.recv(65536)
 if not part: raise RuntimeError('short transfer')
 reply.extend(part)
assert reply[8:40]==hashlib.sha256(payload).digest() and reply[40:]==payload
print(int(reply[:8]),s.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG))
'''
                return [int(v) for v in r(ip, 'netns', 'exec', f'client{n}', '/usr/bin/python3', '-c', code).stdout.split()]
            try:
                self.assertEqual(echo_process.stdout.readline().strip(), 'ready')
                for n in (1, 2):
                    req = request(n, 'direct')
                    backend.apply(req, m.validate(req))
                self.check_mdns_packets(backend)
                binary = Path(__file__).resolve().parents[1] / os.environ.get('NMCTL_TEST_BUILD', 'build') / 'netns-observer'
                observer = subprocess.Popen([str(binary), str(Path(directory) / 'observe-owned')],
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                self.assertEqual(observer.stdout.readline().strip(), 'ready')
                def snapshot():
                    observer.stdin.write('snapshot\n')
                    observer.stdin.flush()
                    return observer.stdout.readline().strip().split()
                def observed(a, b):
                    for _ in range(20):
                        value = snapshot()
                        if value[0] == a and value[2] == b:
                            return value
                        time.sleep(0.05)
                    self.fail(f'expected {a}/{b}, observed {value}')
                self.assertEqual(probe(1), '192.0.2.1|1.1.1.1')
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                proof = observed('direct', 'direct')
                self.assertEqual(probe(1, dns=True, port=23001), '192.0.2.1|1.1.1.1')
                second = backend.state['devices'][request(2, 'direct')['key']]
                before = r(m.CT, '-L', '-o', 'id', ns=second['namespace']).stdout
                host_rules_before = r(m.NFT, 'list', 'table', 'inet', second['table']).stdout
                req = request(1, 'vpn')
                observer.stdin.write('forget\n')
                observer.stdin.flush()
                self.assertEqual(backend.apply(req, m.validate(req)), [req['key']])
                after = r(m.CT, '-L', '-o', 'id', ns=second['namespace']).stdout
                # Connection IDs and tuples for item2 survive item1's switch.
                import re
                self.assertEqual(re.findall(r'id=\d+', before), re.findall(r'id=\d+', after))
                self.assertEqual(host_rules_before, r(m.NFT, 'list', 'table', 'inet', second['table']).stdout)
                self.assertEqual(probe(1), '10.8.0.1|1.1.1.1')
                switched = observed('vpn', 'direct')
                self.assertEqual(switched[3], proof[3], 'item2 evidence must survive without generating new traffic')
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                self.assertEqual(probe(1, dns=True, port=23001), '10.8.0.1|9.9.9.9')
                self.check_mdns_packets(backend, open_lan=True)
                self.assertEqual(probe(1, port=5353), '10.8.0.1|1.1.1.1', 'mDNS source port cannot bypass VPN for remote destinations')
                # Simulate a path that loses ICMP fragmentation-needed errors.
                # Upload AND download must work without depending on PMTU feedback.
                backend.nft('create table inet test_pmtu\nadd chain inet test_pmtu output { type filter hook output priority 0; policy accept; }\nadd rule inet test_pmtu output icmp type destination-unreachable icmp code frag-needed drop\n')
                negotiated = tcp_transfer(1)
                self.assertTrue(all(0 < mss <= 1285 for mss in negotiated), negotiated)
                self.assertTrue(all(mss > 1285 for mss in tcp_transfer(2)), 'direct device keeps physical MTU')
                backend.nft('delete table inet test_pmtu\n')
                # A remote firewall can silently discard an old TCP session
                # arriving from a different public address. Recovery must not
                # depend on that remote endpoint sending a reset to the client.
                backend.nft('create table inet stale_test\nadd chain inet stale_test input { type filter hook input priority 0; policy accept; }\nadd rule inet stale_test input tcp dport 19444 ct state new,invalid tcp flags & (syn | rst) == 0 drop\n', ns='server')
                echo_client = '''import socket,sys,json
s=None
for cmd in sys.stdin:
 try:
  if cmd.strip()=='connect':
   if s: s.close()
   s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1',19444))
  s.sendall(b'ping'); data=s.recv(1024)
  print(json.dumps({'peer':data.decode().strip()}),flush=True)
 except OSError as e: print(json.dumps({'error':type(e).__name__}),flush=True)
'''
                for n in (1, 2):
                    clients.append(subprocess.Popen([ip, 'netns', 'exec', f'client{n}', '/usr/bin/python3', '-u', '-c', echo_client], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
                def echo(n, command='send'):
                    p = clients[n-1]
                    p.stdin.write(command+'\n'); p.stdin.flush()
                    return json.loads(p.stdout.readline())
                self.assertEqual(echo(1, 'connect'), {'peer': '10.8.0.1'})
                self.assertEqual(echo(2, 'connect'), {'peer': '192.0.2.1'})
                for mode, peer in (('direct', '192.0.2.1'), ('vpn', '10.8.0.1')):
                    backend.apply(request(1, mode), config)
                    self.assertEqual(echo(1), {'error': 'ConnectionResetError'}, 'old TCP must fail promptly instead of hanging')
                    self.assertEqual(echo(1, 'connect'), {'peer': peer}, 'the same application reconnects without cycling its adapter')
                    self.assertEqual(echo(2), {'peer': '192.0.2.1'}, 'other device keeps its existing socket')
                print('TCP recovery: both switch directions reset stale sockets; reconnect succeeds; other device socket survives', flush=True)
                # Upgrade existing namespaces without clearing live sessions,
                # resetting their evidence, or requiring a daemon restart.
                saved = {}
                for d in backend.state['devices'].values():
                    saved[d['key']] = (d['evidence_after_us'], re.findall(r'id=\d+', r(m.CT, '-L', '-o', 'id', ns=d['namespace']).stdout))
                    rules = m.js(m.NFT, '-a', '-j', 'list', 'chain', 'inet', 'client', 'forward', ns=d['namespace'])['nftables']
                    rule = next(x['rule'] for x in rules if x.get('rule', {}).get('comment') == 'nmctl stale TCP')
                    r(m.NFT, 'delete', 'rule', 'inet', 'client', 'forward', 'handle', str(rule['handle']), ns=d['namespace'])
                    d.pop('rules_revision', None)
                    d.pop('ns_rules_signature', None)
                    r(m.NFT, 'flush', 'chain', 'netdev', d['table'], 'ingress')
                    d.pop('ingress_rules_revision', None)
                    d.pop('ingress_rules_signature', None)
                backend.save()
                self.assertEqual(backend.apply(request(1, 'vpn'), config), [])
                self.assertEqual(backend.reconcile(config), [])
                for d in backend.state['devices'].values():
                    self.assertEqual(d['rules_revision'], m.RULES_REVISION)
                    self.assertEqual(d['ingress_rules_revision'], m.INGRESS_RULES_REVISION)
                    self.assertIn('nmctl mDNS multicast', r(m.NFT, 'list', 'chain', 'netdev', d['table'], 'ingress').stdout)
                    rules = r(m.NFT, 'list', 'chain', 'inet', 'client', 'forward', ns=d['namespace']).stdout
                    self.assertIn('nmctl stale TCP', rules)
                    self.assertEqual(saved[d['key']], (d['evidence_after_us'], re.findall(r'id=\d+', r(m.CT, '-L', '-o', 'id', ns=d['namespace']).stdout)))
                self.assertEqual(echo(1), {'peer': '10.8.0.1'})
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                print('Rules upgrade: both live sockets, connection IDs, and evidence cutoffs preserved', flush=True)
                # Local discovery scope follows address/prefix changes without
                # resetting either device. Overlapping local prefixes are safe.
                for prefix in ('fd42::1/64', 'fd42::2/80'):
                    r(ip, '-6', 'address', 'add', prefix, 'dev', 'lan0', 'nodad')
                self.assertEqual(backend.reconcile(config), [])
                for d in backend.state['devices'].values():
                    self.assertIn('fd42::/64', d['discovery_config']['inet6_prefixes'])
                    self.assertNotIn('fd42::/80', d['discovery_config']['inet6_prefixes'])
                    self.assertIn('fd42::/64', r(m.NFT, 'list', 'chain', 'netdev', d['table'], 'ingress').stdout)
                for prefix in ('fd42::1/64', 'fd42::2/80'):
                    r(ip, '-6', 'address', 'del', prefix, 'dev', 'lan0')
                self.assertEqual(backend.reconcile(config), [])
                for d in backend.state['devices'].values():
                    self.assertNotIn('fd42::', r(m.NFT, 'list', 'chain', 'netdev', d['table'], 'ingress').stdout)
                    self.assertEqual(saved[d['key']][0], d['evidence_after_us'])
                self.assertEqual(echo(1), {'peer': '10.8.0.1'})
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                print('mDNS scope: prefix additions/removals hot-update without interrupting TCP or resetting evidence', flush=True)
                direct_connections = r(m.CT, '-L', '-o', 'id', ns=second['namespace']).stdout
                direct_cutoff = second.get('evidence_after_us')
                r(ip, 'link', 'set', 'wg-test', 'mtu', '1280')
                self.assertEqual(backend.reconcile(config), [req['key']])
                self.assertEqual(second.get('evidence_after_us'), direct_cutoff)
                self.assertEqual(re.findall(r'id=\d+', direct_connections), re.findall(r'id=\d+', r(m.CT, '-L', '-o', 'id', ns=second['namespace']).stdout))
                self.assertTrue(all(0 < mss <= 1240 for mss in tcp_transfer(1)))
                r(ip, 'link', 'set', 'wg-test', 'mtu', '1325')
                self.assertEqual(backend.reconcile(config), [req['key']])
                first = backend.state['devices'][req['key']]
                # Even a wrong route in the selected VPN table is fail-closed.
                r(ip, 'route', 'add', '1.1.1.1/32', 'via', '192.0.2.2', 'dev', 'wan0', 'table', str(first['route_vpn']))
                with self.assertRaises(RuntimeError):
                    probe(1, port=23003)
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                r(ip, 'route', 'del', '1.1.1.1/32', 'table', str(first['route_vpn']))
                self.assertEqual(probe(1, port=23003), '10.8.0.1|1.1.1.1')
                # Repeated apply is a true no-op.
                self.assertEqual(backend.apply(req, m.validate(req)), [])
                # VPN loss must not fall through to the host's physical default.
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                direct_cutoff = second.get('evidence_after_us')
                config['vpn_up'] = False
                backend.reconcile(config)
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                self.assertEqual(second.get('evidence_after_us'), direct_cutoff)
                with self.assertRaises(RuntimeError):
                    probe(1, port=23002)
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                config['vpn_up'] = True
                backend.reconcile(config)
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                config['direct_dns'] = '9.9.9.9'
                self.assertEqual(backend.reconcile(config), [])
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                self.assertEqual(probe(2, dns=True, port=23001), '192.0.2.1|9.9.9.9')
                config['routes'].append('192.0.3.0/24 dev wan0')
                self.assertEqual(backend.reconcile(config), [])
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                self.assertEqual(second.get('evidence_after_us'), direct_cutoff)
                print('Isolation: direct TCP survives VPN down/up, DNS and connected-route updates', flush=True)
                self.assertEqual(probe(1, port=23002), '10.8.0.1|1.1.1.1')
                # A completed configuration is not proof of live kernel state.
                # Repair missing routes/rules and a changed return-path rule
                # without resetting the other client's established TCP socket.
                cutoff = first['evidence_after_us']
                for use_apply in (False, True):
                    r(ip, 'route', 'del', 'default', 'dev', 'wg-test', 'metric', '10', 'table', str(first['route_vpn']))
                    with self.assertRaises(RuntimeError):
                        probe(1, port=23008)
                    result = backend.apply(request(1, 'vpn'), config) if use_apply else backend.reconcile(config)
                    self.assertEqual(result, [])
                    self.assertEqual(probe(1, port=23008), '10.8.0.1|1.1.1.1')
                    self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                r(ip, 'rule', 'del', 'pref', '1', 'iif', first['vpn'], 'lookup', str(first['route_vpn']))
                self.assertEqual(backend.reconcile(config), [])
                self.assertEqual(probe(1, port=23009), '10.8.0.1|1.1.1.1')
                r(m.NFT, 'flush', 'chain', 'inet', first['table'], 'reply_route')
                with self.assertRaises(RuntimeError):
                    probe(1, port=23010)
                self.assertEqual(backend.reconcile(config), [])
                self.assertEqual(probe(1, port=23010), '10.8.0.1|1.1.1.1')
                self.assertEqual(first['evidence_after_us'], cutoff)
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                print('Routing repair: priority-zero VPN rules, missing defaults/policy rules, and return-rule drift repaired', flush=True)
                # Recreate the tunnel entirely between two reconciliation runs:
                # name/MTU/config stay identical, but the kernel routes vanish.
                old_index = first['host_config']['vpn_ifindex']
                r(ip, 'link', 'del', 'wg-test')
                r(ip, 'link', 'add', 'wg-test', 'type', 'veth', 'peer', 'name', 'wg-test', 'netns', 'server')
                r(ip, 'address', 'add', '10.8.0.1/24', 'dev', 'wg-test')
                r(ip, '-n', 'server', 'address', 'add', '10.8.0.2/24', 'dev', 'wg-test')
                r(ip, 'link', 'set', 'wg-test', 'mtu', '1325')
                r(ip, 'link', 'set', 'wg-test', 'up')
                r(ip, '-n', 'server', 'link', 'set', 'wg-test', 'up')
                peer = m.js(ip, '-n', 'server', '-j', 'link', 'show', 'dev', 'wg-test')[0]['address']
                host_mac = m.js(ip, '-j', 'link', 'show', 'dev', 'wg-test')[0]['address']
                r(ip, '-n', 'server', 'neigh', 'replace', '10.8.0.1', 'lladdr', host_mac, 'nud', 'permanent', 'dev', 'wg-test')
                for addr in ('1.1.1.1', '9.9.9.9'):
                    r(ip, 'neigh', 'replace', addr, 'lladdr', peer, 'nud', 'permanent', 'dev', 'wg-test')
                r(ip, 'route', 'add', 'default', 'dev', 'wg-test', 'table', '1836018789')
                self.assertEqual(backend.reconcile(config), [first['key']])
                self.assertNotEqual(first['host_config']['vpn_ifindex'], old_index)
                self.assertEqual(probe(1, port=23011), '10.8.0.1|1.1.1.1')
                self.assertEqual(probe(1, dns=True, port=23012), '10.8.0.1|9.9.9.9')
                self.assertTrue(all(0 < mss <= 1285 for mss in tcp_transfer(1)))
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                self.assertEqual(second.get('evidence_after_us'), direct_cutoff)
                print('Tunnel recreation: same-name new interface repaired; VPN DNS/TCP recover; direct TCP survives', flush=True)
                req = request(1, 'direct')
                backend.apply(req, m.validate(req))
                self.assertEqual(probe(1), '192.0.2.1|1.1.1.1')
                # Inject failure after the target guard: item2 continues working.
                original = backend.nft
                def fail_final(text, ns=None):
                    if ns == first['namespace'] and 'dnat ip to' in text:
                        raise RuntimeError('injected final rule failure')
                    return original(text, ns)
                backend.nft = fail_final
                req = request(1, 'vpn')
                with self.assertRaisesRegex(RuntimeError, 'injected'):
                    backend.apply(req, m.validate(req))
                self.assertFalse(first['ready'])
                with self.assertRaises(RuntimeError):
                    probe(1, port=23004)
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                backend.nft = original
                backend.apply(req, m.validate(req))
                self.assertEqual(probe(1, port=23004), '10.8.0.1|1.1.1.1')
                # Neighbor-address renewal changes only item1's private routes.
                r(ip, '-n', 'client1', 'address', 'del', '10.42.0.2/24', 'dev', 'eth0')
                r(ip, '-n', 'client1', 'address', 'add', '10.42.0.4/24', 'dev', 'eth0')
                r(ip, '-n', 'client1', 'route', 'replace', 'default', 'via', '10.42.0.1')
                r(ip, 'neigh', 'del', '10.42.0.2', 'dev', 'lan0', check=False)
                r(ip, 'neigh', 'replace', '10.42.0.4', 'lladdr', first['mac'], 'nud', 'permanent', 'dev', 'lan0')
                self.assertEqual(backend.reconcile(config), [req['key']])
                self.assertEqual(probe(1, port=23005), '10.8.0.1|1.1.1.1')
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                # Tampering is detected without version/config changes. Repair
                # only the affected device; preserve the other TCP connection.
                second_pid = second['pid']
                second_evidence = second['evidence_after_us']
                for family, table, chain, ns in (
                        ('netdev', first['table'], 'ingress', None),
                        ('netdev', first['table'], 'reply', None),
                        ('inet', 'client', 'dns', first['namespace']),
                        ('inet', 'client', 'pre', first['namespace']),
                        ('inet', 'client', 'nat', first['namespace']),
                        ('inet', 'client', 'forward', first['namespace'])):
                    r(m.NFT, 'flush', 'chain', family, table, chain, ns=ns)
                    self.assertIn(first['key'], backend.reconcile(config))
                    self.assertEqual(probe(1, port=23007), '10.8.0.1|1.1.1.1')
                    self.assertEqual(probe(1, dns=True, port=23003), '10.8.0.1|9.9.9.9')
                    self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                for family, table, ns in (('netdev', first['table'], None), ('inet', 'client', first['namespace'])):
                    r(m.NFT, 'delete', 'table', family, table, ns=ns)
                    self.assertIn(first['key'], backend.reconcile(config))
                    self.assertEqual(probe(1, dns=True, port=23003), '10.8.0.1|9.9.9.9')
                backend.nft('flush chain inet client dns\nadd rule inet client dns iifname "lan" udp dport 53 dnat ip to 1.1.1.1\n', ns=first['namespace'])
                self.assertEqual(probe(1, dns=True, port=23011), '10.8.0.1|1.1.1.1')
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertEqual(probe(1, dns=True, port=23011), '10.8.0.1|9.9.9.9', 'repair must clear stale DNS NAT mappings')
                r(m.NFT, 'flush', 'chain', 'inet', 'client', 'dns', ns=first['namespace'])
                backend.nft = fail_final
                backend.reconcile(config)
                self.assertIn(first['key'], backend.errors)
                with self.assertRaises(RuntimeError):
                    probe(1, port=23007)
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                backend.nft = original
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertEqual(probe(1, dns=True, port=23003), '10.8.0.1|9.9.9.9')
                # Namespace policy route loss gets the same single-device repair.
                r(ip, '-n', first['namespace'], '-4', 'rule', 'del', 'pref', '102')
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertEqual(probe(1, port=23007), '10.8.0.1|1.1.1.1')
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                print('Integrity: missing/modified ingress, return, DNS, mark, NAT, filter and namespace routing repaired; failed repair remains blocked', flush=True)
                # Simulate systemd/OOM killing a keeper: automatically rebuild
                # that device rather than restarting the whole daemon.
                old_pid = first['pid']
                backend.keepers[first['pid']].terminate()
                backend.keepers[first['pid']].wait(timeout=3)
                with self.assertRaises(RuntimeError):
                    probe(1, port=23006)
                self.assertEqual(probe(2), '192.0.2.1|1.1.1.1')
                config['direct_dns'] = '1.1.1.1'
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertNotIn(first['key'], backend.errors)
                self.assertTrue(first['ready'])
                self.assertNotEqual(first['pid'], old_pid)
                self.assertEqual(probe(1, port=23006), '10.8.0.1|1.1.1.1')
                self.assertEqual(second['host_config']['direct_dns'], '1.1.1.1')
                self.assertEqual(probe(2, dns=True, port=23001), '192.0.2.1|1.1.1.1')
                self.assertEqual(second['pid'], second_pid)
                self.assertEqual(second['evidence_after_us'], second_evidence)
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                # Fail midway through reconstruction, retain protection, then
                # retry after backoff. No valid neighbor means no rebuild.
                r(ip, 'link', 'del', first['vpn'])
                original_create = backend.create
                def fail_create(d):
                    original_create(d)
                    raise RuntimeError('injected partial creation')
                backend.create = fail_create
                backend.reconcile(config)
                self.assertFalse(first['ready'])
                self.assertIn('injected', backend.errors[first['key']])
                attempts = first['recovery_attempts']
                backend.reconcile(config)
                self.assertEqual(first['recovery_attempts'], attempts)
                self.assertIn('等待重试', backend.errors[first['key']])
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                backend.create = original_create
                first['retry_after'] = 0
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertTrue(first['ready'])
                self.assertEqual(probe(1, port=23007), '10.8.0.1|1.1.1.1')
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                print('Recovery: keeper death, lost veth and partial creation recover automatically with backoff; other device TCP/PID/evidence preserved', flush=True)
                # Crash between veth creation and alias tagging. The peer in
                # our recorded namespace proves ownership during recovery.
                r(ip, 'link', 'del', first['vpn'])
                real_run = m.run
                def fail_alias(*args, **kwargs):
                    if args[:5] == (ip, 'link', 'set', first['host_lan'], 'alias'):
                        raise RuntimeError('injected before alias')
                    return real_run(*args, **kwargs)
                m.run = fail_alias
                try:
                    backend.reconcile(config)
                    self.assertIn('injected before alias', backend.errors[first['key']])
                finally:
                    m.run = real_run
                first['retry_after'] = 0
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertEqual(probe(1, port=23007), '10.8.0.1|1.1.1.1')
                # A changed ownership tag is never overwritten or deleted.
                r(ip, 'link', 'set', first['vpn'], 'alias', 'foreign-owner')
                backend.reconcile(config)
                self.assertIn('所有权', backend.errors[first['key']])
                self.assertEqual(m.js(ip, '-j', 'link', 'show', 'dev', first['vpn'])[0]['ifalias'], 'foreign-owner')
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                r(ip, 'link', 'set', first['vpn'], 'alias', first['alias'])
                self.assertIn(first['key'], backend.reconcile(config))
                self.assertEqual(probe(1, port=23007), '10.8.0.1|1.1.1.1')
                print('Ownership: interrupted untagged veth recovered; foreign ownership rejected without affecting peer', flush=True)
                # Exercise the production C process-group runner with a real
                # helper subprocess, including keeper survival after it exits.
                r(ip, 'link', 'del', first['vpn'])
                state_dir = backend.directory
                keepers = backend.keepers
                backend.lock.close()
                runner = binary.parent / 'test-runner'
                try:
                    result = r(str(runner), '--run', '/usr/bin/python3', m.__file__, '--state-dir', str(state_dir),
                               data=json.dumps(dict(action='reconcile', config=config)))
                    self.assertIn(first['key'], json.loads(result.stdout)['changed'])
                finally:
                    backend = m.Backend(state_dir)
                    backend.keepers.update({pid: p for pid, p in keepers.items() if p.poll() is None})
                first = backend.state['devices'][first['key']]
                self.assertTrue(first['ready'])
                self.assertEqual(probe(1, port=23007), '10.8.0.1|1.1.1.1')
                self.assertEqual(echo(2), {'peer': '192.0.2.1'})
                print('Runner integration: actual helper repairs one device; registered keeper and peer TCP survive command-group cleanup', flush=True)
            except Exception:
                for ns in (None, 'nmctl-0001', 'server'):
                    print('DIAGNOSTICS', ns, flush=True)
                    for args in ((ip, '-4', 'rule'), (ip, '-4', 'route', 'show', 'table', 'all'), (m.CT, '-L'), (m.NFT, 'list', 'ruleset'), (ip, 'neigh')):
                        print(r(*args, ns=ns, check=False).stdout, flush=True)
                raise
            finally:
                for p in clients:
                    p.terminate()
                    p.wait(timeout=3)
                    p.stdin.close()
                    p.stdout.close()
                echo_process.terminate()
                echo_process.wait(timeout=3)
                echo_process.stdout.close()
                if observer is not None:
                    observer.stdin.close()
                    observer.wait(timeout=3)
                    observer.stdout.close()
                process.terminate()
                process.wait(timeout=3)
                tcp_process.terminate()
                tcp_process.wait(timeout=3)
                backend.cleanup()
                self.assertFalse(backend.state['devices'])
                backend.cleanup()  # Recovery is idempotent.
                # A foreign link is never adopted or removed on a name collision.
                r(ip, 'link', 'add', 'nmc0001d', 'type', 'dummy')
                with self.assertRaisesRegex(RuntimeError, '占用'):
                    backend.apply(request(1, 'direct'), config)
                self.assertTrue(m.js(ip, '-j', 'link', 'show', 'dev', 'nmc0001d'))
                backend.lock.close()
                for n in ('client1', 'client2', 'server'):
                    r(ip, 'netns', 'del', n)


if __name__ == '__main__':
    unittest.main()
