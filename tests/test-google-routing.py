#!/usr/bin/python3
"""Exercise service DNS and both real IPv4 exits in a disposable network."""
import os
import ipaddress
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

m = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'helpers/nmctl-netns.py'))
ip, run = m['IP'], m['run']


def dns_question(name):
    labels = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.'))
    return struct.pack('!HHHHHH', 123, 256, 1, 0, 0, 0) + labels + b'\0\0\1\0\1'


def test():
    for key, ns in [('NETNS', 'net'), ('MNTNS', 'mnt')]:
        assert os.environ['NMCTL_PARENT_' + key] != os.readlink('/proc/self/ns/' + ns)
    run('/usr/bin/mount', '--make-rprivate', '/')
    Path('/run/netns').mkdir(exist_ok=True)
    run('/usr/bin/mount', '-t', 'tmpfs', 'tmpfs', '/run/netns')
    run('/usr/sbin/sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv4.conf.all.rp_filter=0',
        'net.ipv4.conf.default.rp_filter=0')
    run(ip, 'link', 'set', 'lo', 'up')
    run(ip, 'netns', 'add', 'station')
    run(ip, 'netns', 'add', 'servers')
    mac = '02:00:00:00:00:61'
    for ns, dev, net in [('station', 'lan0', '10.42.0'), ('servers', 'wan0', '192.0.2'), ('servers', 'wg0', '10.8.0')]:
        run(ip, 'link', 'add', dev, 'type', 'veth', 'peer', 'name', dev, 'netns', ns)
        if ns == 'station':
            run(ip, '-n', ns, 'link', 'set', dev, 'address', mac)
        for prefix, suffix in [([], '.1/24'), (['-n', ns], '.2/24')]:
            run(ip, *prefix, 'addr', 'add', net + suffix, 'dev', dev)
            run(ip, *prefix, 'link', 'set', dev, 'up')
    run(ip, '-n', 'station', 'route', 'add', 'default', 'via', '10.42.0.1')
    run(ip, 'route', 'add', 'default', 'via', '192.0.2.2')
    run(ip, '-n', 'servers', 'link', 'set', 'lo', 'up')
    peer = m['js'](ip, '-j', '-n', 'servers', 'link', 'show', 'wg0')[0]['address']
    for addr in ('149.154.167.50', '203.0.113.53', '8.8.8.8', '1.1.1.1', '1.0.0.1', '4.3.2.1'):
        run(ip, '-n', 'servers', 'addr', 'add', addr+'/32', 'dev', 'lo')
        run(ip, 'neigh', 'add', addr, 'dev', 'wg0', 'lladdr', peer)
    # On 443 reply with the observed source. DNS replies distinguish both the
    # resolver and its actual egress. A wrong DNS route produces no answer.
    server = """import socket,select,struct
socks=[]
for addr,port in [('149.154.167.50',443),('192.0.2.2',443),('4.3.2.1',443),('8.8.8.8',443),('1.1.1.1',443),('1.0.0.1',443),('203.0.113.53',53),('8.8.8.8',53)]:
 s=socket.socket(type=socket.SOCK_DGRAM); s.bind((addr,port)); socks.append(s)
streams=[]
for addr,port in [('1.1.1.1',443),('8.8.8.8',53)]:
 s=socket.socket(); s.bind((addr,port)); s.listen(); streams.append(s)
print('ready',flush=True)
while True:
 for s in select.select(socks+streams,[],[])[0]:
  if s in streams:
   c,peer=s.accept()
   if s.getsockname()[1]==443:
    c.sendall(peer[0].encode()); c.close(); continue
   size=struct.unpack('!H', c.recv(2,socket.MSG_WAITALL))[0]
   q=c.recv(size,socket.MSG_WAITALL)
  else:
   q,peer=s.recvfrom(4096)
   if s.getsockname()[1]==443: s.sendto(peer[0].encode(),peer); continue
  service=any(name in q.lower() for name in (b'google', b'twitter', b'telegram', b'instagram', b'whatsapp', b'proton', b'reddit', b'openai', b'chatgpt'))
  via_vpn=service or b'vpnonly' in q
  if via_vpn != (s.getsockname()[0]=='8.8.8.8') or peer[0]!=('10.8.0.1' if via_vpn else '192.0.2.1'): continue
  address='1.1.1.1' if service else '4.3.2.1'
  answer=socket.inet_aton('1.0.0.1' if service and b'cached' in q else address)
  reply=q[:2]+bytes.fromhex('81800001000100000000')+q[12:q.index(bytes([0]),12)+5]+bytes.fromhex('c00c000100010000003c0004')+answer
  if s in streams:
   c.sendall(struct.pack('!H',len(reply))+reply); c.close()
  else: s.sendto(reply,peer)
"""
    proc = subprocess.Popen([ip, 'netns', 'exec', 'servers', sys.executable, '-c', server], stdout=subprocess.PIPE)
    assert proc.stdout.readline().strip() == b'ready'
    with tempfile.TemporaryDirectory() as tmp:
        b = m['Backend'](tmp)
        snapshot = Path(__file__).resolve().parents[1] / 'helpers/google-ipv4.txt'
        google_ranges = snapshot.read_text().splitlines()
        b.service_policies = {profile: m['vpn_services'](google_ranges, profile) for profile in ('default', 'usb')}
        config = dict(physical='wan0', vpn='wg0', gateway='192.0.2.2', direct_dns='203.0.113.53', vpn_dns='8.8.8.8',
                      vpn_up=True, exception='8.155.139.254', routes=['10.42.0.0/24 dev lan0','192.0.2.0/24 dev wan0'])
        req = dict(action='apply', key='lan0/'+mac, addresses=['10.42.0.2'], mode='direct', config=config)
        def exchange(target, port=443, data=b'test', expect=True):
            code = ('import socket; s=socket.socket(type=socket.SOCK_DGRAM); s.settimeout(1.5); '
                    f's.sendto({data!r},({target!r},{port})); print(s.recv(4096).hex())')
            p = run(sys.executable, '-c', code, ns='station', check=False)
            assert (p.returncode == 0) == expect, (target, port, p.stdout, p.stderr)
            return bytes.fromhex(p.stdout.strip()) if expect else None
        try:
            b.apply(req, config)
            d = b.state['devices'][req['key']]
            status = Path(f'/proc/{b.google_dns_process(d)}/status').read_text()
            capabilities = next(line.split()[1] for line in status.splitlines() if line.startswith('CapEff:'))
            assert int(capabilities, 16) == 1 << 12  # CAP_NET_ADMIN
            link = m['js'](ip, '-j', 'address', 'show', 'dev', 'lan0')[0]
            shared, _ = m['shared_rules']([('lan0', ipaddress.IPv4Network('10.42.0.0/24'), link)], ['lan0'])
            b.nft('\n'.join(shared) + '\n')
            assert exchange('4.3.2.1') == b'192.0.2.1'
            assert exchange('8.8.8.8') == b'10.8.0.1'
            assert exchange('1.1.1.1') == b'192.0.2.1'
            assert exchange('149.154.167.50') == b'10.8.0.1'  # Native Telegram, without DNS.
            for name in ('api.twitter.com', 'web.telegram.org', 'www.instagram.com', 'web.whatsapp.com',
                         'mail.proton.me', 'www.reddit.com'):
                assert exchange('10.42.0.1', 53, dns_question(name))[-4:] == socket.inet_aton('1.1.1.1'), name
                assert exchange('1.1.1.1') == b'10.8.0.1', name
            reply = exchange('10.42.0.1',53,dns_question('mail.google.com'))
            assert reply[-4:] == socket.inet_aton('1.1.1.1'), reply.hex()
            assert exchange('10.42.0.1',53,dns_question('other.example'))[-4:] == socket.inet_aton('4.3.2.1')
            assert exchange('1.1.1.1') == b'10.8.0.1'
            tcp = """import socket,sys
with socket.create_connection((sys.argv[1],int(sys.argv[2])),2) as s:
 if sys.argv[3]:
  s.sendall(bytes.fromhex(sys.argv[3]))
  size=int.from_bytes(s.recv(2,socket.MSG_WAITALL),'big')
  print(s.recv(size,socket.MSG_WAITALL).hex())
 else: print(s.recv(4096).hex())
"""
            query = dns_question('video.google.com')
            wire = (struct.pack('!H',len(query)) + query).hex()
            result = run(sys.executable, '-c', tcp, '10.42.0.1', '53', wire, ns='station')
            assert bytes.fromhex(result.stdout)[-4:] == socket.inet_aton('1.1.1.1')
            result = run(sys.executable, '-c', tcp, '1.1.1.1', '443', '', ns='station')
            assert bytes.fromhex(result.stdout) == b'10.8.0.1'
            assert b.apply(req, config) == []
            learned_handle = next(item['set']['handle'] for item in b.table_state(d, 'inet', 'nmctl_google', ns=d['namespace'])
                                  if item.get('set', {}).get('name') == 'learned')
            b.nft('flush chain inet nmctl_google classify\nadd chain inet nmctl_google unexpected', ns=d['namespace'])
            b.reconcile(config)
            assert not b.errors, b.errors
            objects = b.table_state(d, 'inet', 'nmctl_google', ns=d['namespace'])
            assert all(item.get('chain', {}).get('name') != 'unexpected' for item in objects)
            assert any(item.get('set', {}).get('handle') == learned_handle and item['set']['name'] == 'learned'
                       for item in objects)
            assert exchange('1.1.1.1') == b'10.8.0.1'  # Cached address, no new DNS query.
            assert exchange('1.0.0.1') == b'192.0.2.1'
            req['mode'] = 'vpn'
            b.apply(req, config)
            assert exchange('10.42.0.1',53,dns_question('cached.google.com'))[-4:] == socket.inet_aton('1.0.0.1')
            assert exchange('203.0.113.53',53,dns_question('vpnonly.example'))[-4:] == socket.inet_aton('4.3.2.1')
            req['mode'] = 'direct'
            b.apply(req, config)
            assert exchange('1.0.0.1') == b'10.8.0.1'  # Learned for the first time in VPN mode.
            assert exchange('1.1.1.1') == b'10.8.0.1'
            b.service_policies['default'][1].append('192.0.2.0/24')
            assert b.apply(req, config) == []
            assert exchange('192.0.2.2') == b'192.0.2.1'
            config['vpn_up'] = False
            b.apply(req, config)
            exchange('149.154.167.50', expect=False)
            exchange('8.8.8.8', expect=False)
            exchange('1.1.1.1', expect=False)
            assert exchange('4.3.2.1') == b'192.0.2.1'
            assert exchange('10.42.0.1',53,dns_question('other.example'))[-4:] == socket.inet_aton('4.3.2.1')
            print('PASS service prefixes, DNS split, learned UDP/443, reconciliation and VPN failure', flush=True)

            # Lose only the host gateway while the station still has its address.
            keeper = d['pid']
            run(ip, 'addr', 'del', '10.42.0.1/24', 'dev', 'lan0')
            b.reconcile(config)
            assert 'IPv4 网关地址' in b.errors[req['key']], b.errors
            assert not d['ready'] and d['gateways'] == ['10.42.0.1'] and d['pid'] == keeper
            guard = run(m['NFT'], 'list', 'table', 'netdev', b.guard_table(d)).stdout
            assert '255.255.255.255' in guard and '10.42.0.1' not in guard and 'drop' in guard
            try:
                b.apply(req, config)
            except RuntimeError as error:
                assert 'IPv4 网关地址' in str(error), error
            else:
                raise AssertionError('switch succeeded without a gateway')

            run(ip, 'addr', 'add', '10.42.0.1/24', 'dev', 'lan0')
            run(ip, 'neigh', 'replace', '10.42.0.2', 'lladdr', mac, 'nud', 'permanent', 'dev', 'lan0')
            b.reconcile(config)
            assert not b.errors and d['ready'] and d['pid'] == keeper, b.errors
            assert exchange('4.3.2.1') == b'192.0.2.1'

            # Upgrade an empty gateway record on a manual switch, then exercise
            # the same legacy record when a missing veth needs automatic recovery.
            d['gateways'] = []
            b.save()
            b.apply(dict(req, mode='vpn'), dict(config, vpn_up=True))
            assert d['gateways'] == ['10.42.0.1'] and d['mode'] == 'vpn'
            assert exchange('4.3.2.1') == b'10.8.0.1'
            d['gateways'] = []
            b.save()
            run(ip, 'link', 'del', d['direct'])
            b.reconcile(dict(config, vpn_up=True))
            assert not b.errors and d['ready'] and d['mode'] == 'vpn', b.errors
            assert d['gateways'] == ['10.42.0.1'] and d['pid'] != keeper
            assert exchange('4.3.2.1') == b'10.8.0.1'
            print('PASS absent and legacy empty gateways: guard, manual switch and automatic recovery', flush=True)

            config['vpn_up'] = True
            b.apply(req, config)
            exchange('10.42.0.1', 53, dns_question('www.reddit.com'))
            assert exchange('1.1.1.1') == b'10.8.0.1'
            d.pop('service_profile', None)  # Legacy device managed under the shared catalog.
            with patch.dict(b.configure_services.__globals__, service_profile=lambda iface: 'usb'):
                b.reconcile(config)
                assert not b.errors and d['service_profile'] == 'usb'
                assert exchange('1.1.1.1') == b'192.0.2.1'  # Previously learned Reddit address.
                assert exchange('149.154.167.50') == b'192.0.2.1'  # Telegram data center.
                assert exchange('8.8.8.8') == b'10.8.0.1'
                for host in ('chatgpt.com', 'api.openai.com', 'auth.openai.com'):
                    assert exchange('10.42.0.1', 53, dns_question(host))[-4:] == socket.inet_aton('1.1.1.1')
                assert exchange('1.1.1.1') == b'10.8.0.1'
                config['vpn_up'] = False
                b.apply(req, config)
                exchange('1.1.1.1', expect=False)
                assert exchange('149.154.167.50') == b'192.0.2.1'
                # The direct-mode profile can turn every service off and keep ordinary DNS.
                config['vpn_up'] = True
                with patch.dict(b.load_services.__globals__, SERVICE_PREFERENCES=Path(tmp)/'settings.json',
                                google_ipv4_ranges=lambda: google_ranges):
                    for name in ('Google', 'OpenAI Codex'):
                        b.load_services(dict(profile='usb', service=name, enabled=False))
                    b.reconcile(config)
                    assert not b.errors and d['enabled_services'] == []
                    assert exchange('10.42.0.1', 53, dns_question('other.example'))[-4:] == socket.inet_aton('4.3.2.1')
                    assert exchange('8.8.8.8') == b'192.0.2.1'
                    assert exchange('1.1.1.1') == b'192.0.2.1'
                    b.load_services(dict(profile='usb', service='OpenAI Codex', enabled=True))
                    b.reconcile(config)
                    assert not b.errors and d['enabled_services'] == ['OpenAI Codex']
                    exchange('10.42.0.1', 53, dns_question('api.openai.com'))
                    assert exchange('1.1.1.1') == b'10.8.0.1'
                    assert exchange('8.8.8.8') == b'192.0.2.1'
            print('PASS USB policy migration, Codex DNS and VPN failure', flush=True)
        finally:
            proc.terminate()
            proc.wait()
            b.cleanup()
            b.lock.close()


if __name__ == '__main__':
    test()
