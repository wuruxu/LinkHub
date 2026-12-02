#!/usr/bin/python3
"""Privileged per-client forwarding backend. JSON on stdin; no shell execution.

Physical interfaces stay with NetworkManager. nftables netdev redirects gateway-bound client
frames into a private network namespace; two permanently assigned veth uplinks
return translated traffic to the host's direct and VPN routing domains.
"""
import argparse
import configparser
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import signal
import select

IP = '/usr/sbin/ip'
NFT = '/usr/sbin/nft'
CT = '/usr/sbin/conntrack'
VERSION = 1
RULES_REVISION = 4
HOST_RULES_REVISION = 4
INGRESS_RULES_REVISION = 6
BYPASS_MARK = '0x6d6f6c65'
SHARED_MARK = '0x4e4d4c41'
SHARED_TABLE = 'nmctl_shared_lan'
SHARED_OWNER = 'nmctl shared LAN v1'
SERVICE_PREFERENCES = Path('/var/lib/nmctl/vpn-services.json')
PROFILES = ('usb', 'default')
SHARED_CONFIG = Path('/var/lib/nmctl/shared-lan')
NAMESPACES = {}
DNSMASQ = '/usr/sbin/dnsmasq'


def google_ipv4_ranges():
    cache = Path('/var/lib/nmctl/google-ipv4.txt')
    for path in (cache, Path(__file__).with_name('google-ipv4.txt')):
        try:
            ranges = [ipaddress.IPv4Network(line) for line in path.read_text().splitlines()]
            if ranges and all(n.is_global and n.prefixlen >= 8 for n in ranges):
                return [str(n) for n in ranges]
        except (FileNotFoundError, ValueError):
            pass
    raise RuntimeError('缺少有效 Google IPv4 网段，请安装 google-ipv4.txt')


def service_catalog():
    catalog = configparser.ConfigParser(interpolation=None)
    with Path(__file__).with_name('vpn-services.ini').open() as entries:
        catalog.read_file(entries)
    return catalog


def service_settings(catalog, disabled):
    return {profile: {name: name not in disabled.get(profile, []) for name in catalog.sections()
                      if profile in catalog[name].get('profiles', 'default').split(';')}
            for profile in PROFILES}


def vpn_services(google_ranges, profile, catalog=None, settings=None):
    if catalog is None:
        catalog = service_catalog()
    if settings is None:
        settings = service_settings(catalog, {})[profile]
    domains = set()
    ranges = []
    for section in catalog.sections():
        service = catalog[section]
        if not settings.get(section):
            continue
        if section == 'Google':
            ranges.extend(ipaddress.IPv4Network(net) for net in google_ranges)
        names = service.get('domains', '').split()
        if 'domains-file' in service:
            names.extend(Path(__file__).with_name(service['domains-file']).read_text().split())
        if not names or any(not re.fullmatch(r'[a-z0-9-]+(?:[.][a-z0-9-]+)*', name) for name in names):
            raise ValueError(f'{service.name} 域名列表无效')
        domains.update(names)
        for cidr in service.get('ipv4', '').split():
            net = ipaddress.IPv4Network(cidr)
            if not net.is_global or net.prefixlen < 8:
                raise ValueError(f'{service.name} IPv4 网段无效')
            ranges.append(net)
    return sorted(domains), [str(n) for n in ipaddress.collapse_addresses(ranges)]


def service_profile(interface, sys_net=Path('/sys/class/net')):
    link = sys_net / interface
    if (link / 'phy80211').exists() or (link / 'wireless').is_dir():
        return 'default'
    if (link / 'device' / 'subsystem').resolve().name == 'usb':
        return 'usb'
    return 'default'


def namespace_prefix(name):
    if name not in NAMESPACES:
        return [IP, 'netns', 'exec', name]
    pid, inode = NAMESPACES[name]
    if os.readlink(f'/proc/{pid}/ns/net') != inode:
        raise RuntimeError('namespace 保活进程身份已变化，拒绝进入')
    return ['/usr/bin/nsenter', f'--net=/proc/{pid}/ns/net', '--']


def run(*args, data=None, check=True, ns=None):
    args = list(args)
    if args[:2] == [IP, '-n'] and args[2] in NAMESPACES:
        ns, args = args[2], [IP] + args[3:]
    if len(args) >= 2 and args[-2] == 'netns' and args[-1] in NAMESPACES:
        name = args[-1]
        namespace_prefix(name)  # Verify PID reuse before moving a link.
        args[-1] = str(NAMESPACES[name][0])
    argv = (namespace_prefix(ns) if ns else []) + args
    # Temporary commands inherit the helper's process group. The C caller
    # terminates that whole group on timeout AND when the helper completes.
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    try:
        out, err = p.communicate(data, timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        # Do not communicate() without a deadline: grandchildren may still
        # hold these pipes. Abort the operation so the caller reaps the group.
        p.stdin.close(); p.stdout.close(); p.stderr.close()
        raise
    p = subprocess.CompletedProcess(argv, p.returncode, out, err)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {p.stderr.strip()}")
    return p


def js(*args, ns=None):
    return json.loads(run(*args, ns=ns).stdout)


def interface(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-zA-Z0-9_.:-]{1,15}', value):
        raise ValueError('无效接口名称')
    return value


def address(value):
    a = ipaddress.IPv4Address(value)
    if a.is_multicast or a.is_unspecified or a.is_loopback:
        raise ValueError('无效 IPv4 地址')
    return str(a)


def link_gateways(link):
    return [address(a['local']) for a in link['addr_info'] if a['family'] == 'inet']


def validate_device_key(key):
    iface, mac = key.split('/')
    interface(iface)
    if not re.fullmatch(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}', mac):
        raise ValueError('无效 MAC 地址')


def validate(req):
    config = dict(req['config'])
    for k in ('physical', 'vpn'):
        config[k] = interface(config[k])
    if config['physical'] == config['vpn']:
        raise ValueError('物理接口不能与 VPN 相同')
    for k in ('gateway', 'direct_dns', 'vpn_dns', 'exception'):
        config[k] = address(config[k])
    if type(config['vpn_up']) is not bool:
        raise ValueError('无效 VPN 状态')
    routes = []
    for item in config['routes']:
        prefix, dev = item.split(' dev ')
        routes.append(f'{ipaddress.IPv4Network(prefix)} dev {interface(dev)}')
    config['routes'] = sorted(set(routes))
    if req['action'] == 'apply':
        validate_device_key(req['key'])
        if req['mode'] not in ('direct', 'vpn'):
            raise ValueError('无效设备模式')
        req['addresses'] = sorted({address(a) for a in req['addresses']})
        if not req['addresses']:
            raise ValueError('设备尚无有效 IPv4 邻居地址，无法建立独立网络')
    return config


def path_config(config):
    """Use actual interface MTUs, not the virtual links' default of 1500."""
    config = copy.deepcopy(config)
    links = {link['ifname']: link for link in js(IP, '-j', 'link', 'show')}
    for role, iface in (('direct', config['physical']), ('vpn', config['vpn'])):
        mtu = links.get(iface, {}).get('mtu', 1280)
        if not isinstance(mtu, int) or mtu < 576:
            raise RuntimeError('出口 MTU 不支持 IPv4 转发')
        config[role + '_mtu'] = min(1500, mtu)
        config[role + '_ifindex'] = links.get(iface, {}).get('ifindex', 0)
    if not config['direct_ifindex']:
        raise RuntimeError('物理出口接口不存在')
    if not config['vpn_ifindex'] or 'UP' not in links.get(config['vpn'], {}).get('flags', []):
        config['vpn_up'] = False
    return config


def rules_signature(items):
    """Ignore handles and live counters, but detect changes to rule semantics."""
    def stable(value):
        if isinstance(value, list):
            return [stable(x) for x in value]
        if isinstance(value, dict):
            return {k: ({} if k == 'counter' else stable(v)) for k, v in value.items() if k != 'handle'}
        return value
    content = [stable(x) for x in items if 'metainfo' not in x]
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


class Backend:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = (self.directory / 'namespaces.lock').open('a')
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        self.path = self.directory / 'namespaces.json'
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {'version': VERSION, 'devices': {}}
        self.keepers = {}
        self.service_policies = {}
        if self.state.get('version') != VERSION:
            raise RuntimeError('namespace 恢复文件版本不兼容')
        for d in self.state['devices'].values():
            if 'pid' in d:
                NAMESPACES[d['namespace']] = (d['pid'], d['netns_inode'])

    def save(self):
        temp = self.path.with_suffix('.tmp')
        with temp.open('w') as f:
            json.dump(self.state, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, self.path)

    def load_services(self, change=None):
        catalog = service_catalog()
        try:
            disabled = json.loads(SERVICE_PREFERENCES.read_text())
        except FileNotFoundError:
            disabled = {}
        if not isinstance(disabled, dict) or any(
                not isinstance(names, list) or not all(isinstance(name, str) for name in names)
                for names in disabled.values()):
            raise ValueError('分流服务配置格式无效')
        settings = service_settings(catalog, disabled)
        if change is not None:
            profile, service, enabled = change['profile'], change['service'], change['enabled']
            if service not in settings.get(profile, {}) or type(enabled) is not bool:
                raise ValueError('共享类型或分流服务无效')
            names = set(disabled.get(profile, []))
            if enabled:
                names.discard(service)
            else:
                names.add(service)
            disabled[profile] = sorted(names)
            settings[profile][service] = enabled

        google = google_ipv4_ranges() if any(row.get('Google') for row in settings.values()) else []
        self.service_policies = {profile: vpn_services(google, profile, catalog, options)
                                 for profile, options in settings.items()}
        if change is not None:
            # All writers hold namespaces.lock. Commit preferences before publishing the new target.
            SERVICE_PREFERENCES.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode='w', dir=SERVICE_PREFERENCES.parent, delete=False) as f:
                temp = Path(f.name)
                try:
                    json.dump(disabled, f, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                    os.replace(temp, SERVICE_PREFERENCES)
                finally:
                    temp.unlink(missing_ok=True)
            fd = os.open(SERVICE_PREFERENCES.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        if self.state.get('service_settings') != settings:
            self.state['service_settings'] = settings
            self.save()

    def service_selection_changed(self, d, profile):
        settings = self.state.get('service_settings', {}).get(profile)
        if settings is None:
            return False
        # Older namespaces used every eligible service.
        previous = d.get('enabled_services', sorted(settings))
        return previous != sorted(name for name, enabled in settings.items() if enabled)

    def allocate(self, key, addresses):
        slots = {d['slot'] for d in self.state['devices'].values()}
        slot = next((i for i in range(1, 4096) if i not in slots), None)
        if slot is None:
            raise RuntimeError('设备 namespace 数量已达上限')
        iface, mac = key.split('/')
        link = js(IP, '-j', 'address', 'show', 'dev', iface)[0]
        gateways = link_gateways(link)
        if not gateways:
            raise RuntimeError('共享接口没有 IPv4 网关地址')
        d = {'key': key, 'slot': slot, 'namespace': f'nmctl-{slot:04x}',
             'interface': iface, 'mac': mac, 'gateway_mac': link['address'],
             'gateways': gateways, 'interface_index': link['ifindex'], 'addresses': addresses, 'mode': 'unknown', 'ready': False,
             'host_lan': f'nmc{slot:04x}l', 'direct': f'nmc{slot:04x}d', 'vpn': f'nmc{slot:04x}v',
             'table': f'nmctl_ns_{slot:04x}', 'alias': f'nmctl namespace v1 {key}',
             'pref': 20000 + slot * 4, 'route_direct': 50000 + slot * 2,
             'route_vpn': 50001 + slot * 2, 'host_config': None}
        for i, role in enumerate(('direct', 'vpn')):
            base = int(ipaddress.IPv4Address('169.254.0.0')) + slot * 8 + i * 4
            d[role + '_host'] = str(ipaddress.IPv4Address(base + 1))
            d[role + '_ip'] = str(ipaddress.IPv4Address(base + 2))
            d[role + '_mac'] = f'02:4e:4d:{slot >> 8:02x}:{slot & 255:02x}:{i + 1:02x}'
        # Reserve only unused resources; never adopt foreign interfaces/rules.
        namespaces = {x['name'] for x in js(IP, '-j', 'netns', 'list')}
        names = {x['ifname'] for x in js(IP, '-j', 'link', 'show')}
        tables = {x['table']['name'] for x in js(NFT, '-j', 'list', 'tables')['nftables'] if 'table' in x}
        if 'usb_vpn' in tables:
            raise RuntimeError('仍存在 usb_vpn 规则，需先由其管理工具清理，不能同时接管设备')
        if d['namespace'] in namespaces or names.intersection((d['host_lan'], d['direct'], d['vpn'])) or d['table'] in tables:
            raise RuntimeError('namespace 资源已被占用，保留现有资源')
        rules = js(IP, '-j', '-4', 'rule', 'show')
        host_routes = js(IP, '-j', '-4', 'route', 'show', 'table', 'all')
        for role in ('direct', 'vpn'):
            transit = ipaddress.IPv4Network(d[role + '_host'] + '/30', strict=False)
            for route in host_routes:
                prefix = route.get('dst', 'default')
                if prefix != 'default' and transit.overlaps(ipaddress.IPv4Network(prefix, strict=False)):
                    raise RuntimeError(f'设备传输网段 {transit} 与已有路由冲突')
        for table in (d['route_direct'], d['route_vpn']):
            if any(str(r.get('table')) == str(table) for r in rules) or any(str(r.get('table')) == str(table) for r in js(IP, '-j', '-4', 'route', 'show', 'table', 'all')):
                raise RuntimeError(f'路由表 {table} 已被占用')
        self.state['devices'][key] = d
        self.save()  # Write-ahead ownership record, before any network mutation.
        return d

    def nft(self, text, ns=None):
        run(NFT, '-f', '-', data=text, ns=ns)

    def table_state(self, d, family, name, ns=None):
        tables = js(NFT, '-j', 'list', 'tables', ns=ns)['nftables']
        if not any(x.get('table', {}).get('family') == family and
                   x['table']['name'] == name for x in tables if 'table' in x):
            return None
        items = js(NFT, '-j', 'list', 'table', family, name, ns=ns)['nftables']
        table = next(x['table'] for x in items if 'table' in x)
        if table.get('comment') != d['alias']:
            # Upgrade tables created before namespace ownership comments.
            legacy = ns and name == 'client' and not table.get('comment')
            if not legacy or js(IP, '-j', 'link', 'show', 'dev', 'lo', ns=ns)[0].get('ifalias') != d['alias']:
                raise RuntimeError('nft 表所有权已改变，拒绝覆盖')
        return items

    @staticmethod
    def guard_table(d):
        return f'nmctl_guard_{d["slot"]:04x}'

    def ingress_guard(self, d, link):
        name = self.guard_table(d)
        exists = self.table_state(d, 'netdev', name) is not None
        local = self.discovery_config(link)
        gateways = local['inet']
        dhcp_targets = ', '.join(['255.255.255.255', *gateways])
        peers = ''
        if 'address' in link and self.is_hotspot(d):
            station = dict(d, gateway_mac=link['address'])
            peers = self.discovery_rules(station, local) + '\n' + self.peer_rules(station, local)
        dns_guard = ''
        if self.service_policies and gateways:
            dns_guard = (f'ether saddr {d["mac"]} ip daddr {{ {", ".join(gateways)} }} '
                         'meta l4proto { tcp, udp } th dport 53 drop')
        self.nft((f'delete table netdev {name}\n' if exists else '') + f'''table netdev {name} {{
comment "{d['alias']}";
chain ingress {{ type filter hook ingress device "{d['interface']}" priority -501; policy accept;
ether saddr {d['mac']} ip daddr {{ {dhcp_targets} }} udp sport 68 udp dport 67 return
{dns_guard}
{peers}
{self.shared_ingress(d, local)}
ether saddr {d['mac']} ether type {{ ip, ip6 }} counter drop
}}
}}
''')

    def release_guard(self, d):
        name = self.guard_table(d)
        if self.table_state(d, 'netdev', name) is not None:
            run(NFT, 'delete', 'table', 'netdev', name)

    def healthy(self, d):
        if not d.get('created') or 'pid' not in d:
            return False
        try:
            if os.readlink(f'/proc/{d["pid"]}/ns/net') != d['netns_inode']:
                return False
        except FileNotFoundError:
            return False
        links = {x['ifname']: x for x in js(IP, '-j', 'link', 'show')}
        if any(n not in links for n in (d['host_lan'], d['direct'], d['vpn'])):
            return False
        peers = {x['ifname']: x for x in js(IP, '-j', 'link', 'show', ns=d['namespace'])}
        if peers.get('lo', {}).get('ifalias') != d['alias']:
            raise RuntimeError('namespace 所有权已改变，拒绝恢复')
        return all(n in peers for n in ('lan', 'direct', 'vpn'))

    def namespace_routes_ok(self, d):
        ns = d['namespace']
        rules = js(IP, '-N', '-j', '-4', 'rule', 'show', ns=ns)
        expected = [{'priority': p, 'src': 'all', 'table': str(t)} for p, t in ((0, 255), (32766, 254), (32767, 253))]
        expected += [{'priority': 100+i, 'src': 'all', 'fwmark': hex(i), 'table': str(100+i)} for i in (1, 2)]
        for i, role in enumerate(('direct', 'vpn'), 1):
            source_rule = {'priority': 102+i, 'src': d[role+'_ip'], 'table': str(100+i)}
            if source_rule in rules:
                rules.remove(source_rule)
        if sorted(rules, key=lambda r: r.get('priority', 0)) != sorted(expected, key=lambda r: r['priority']):
            return False
        routes = js(IP, '-N', '-j', '-4', 'route', 'show', 'table', 'all', ns=ns)
        def key(r):
            dst, kind, dev, gateway, metric = self.route_key(r)
            if dst != 'default':
                dst = str(ipaddress.ip_network(dst, strict=False))
            return (str(r.get('table', 254)), dst, kind, dev, gateway, metric)
        wanted = {('254', 'default', 'unreachable', '', '', 0)}
        for addr in d['addresses']:
            wanted.add(('254', addr + '/32', 'unicast', 'lan', '', 0))
        for i, role in enumerate(('direct', 'vpn'), 1):
            wanted.add((str(100+i), 'default', 'unicast', role, d[role+'_host'], 0))
            wanted.add(('254', str(ipaddress.ip_network(d[role+'_ip']+'/30', strict=False)), 'unicast', role, '', 0))
        actual = {key(r) for r in routes if str(r.get('table', 254)) != '255'}
        return actual == wanted

    def recover_device(self, d, config, mode, addresses, link, automatic=False):
        self.check_owner(d)
        self.guard(d, link)
        now = time.monotonic()
        if automatic and now < d.get('retry_after', 0):
            raise RuntimeError('设备独立网络正在等待重试；其他设备不受影响')
        if not addresses:
            raise RuntimeError('恢复设备独立网络需等待有效 IPv4 邻居地址')
        attempts = min(d.get('recovery_attempts', 0) + 1, 7)
        d['recovery_attempts'], d['retry_after'] = attempts, now + min(5 * 2 ** (attempts-1), 300)
        d['recovery_mode'] = mode
        d['created'] = False
        self.save()
        self.cleanup(keys=[d['key']], keep_record=True)
        d['interface_index'], d['gateway_mac'] = link['ifindex'], link['address']
        d['gateways'] = link_gateways(link)
        d['addresses'] = addresses
        self.save()
        self.create(d)
        self.configure_host(d, config)
        if not self.namespace_routes_ok(d):
            raise RuntimeError('设备独立路由核验失败，保留设备保护规则')
        self.clear_connections(d)
        self.install_ns_rules(d, config, mode)
        self.attach(d, link)
        self.release_guard(d)
        d['mode'], d['ready'] = mode, True
        for field in ('error', 'retry_after', 'recovery_attempts', 'recovery_mode'):
            d.pop(field, None)
        self.save()

    def google_dns_process(self, d):
        pidfile = self.directory / (d['namespace'] + '.dns.pid')
        try:
            pid = int(pidfile.read_text().strip())
            cmd = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
            if (os.readlink(f'/proc/{pid}/ns/net') == d.get('netns_inode')
                    and os.readlink(f'/proc/{pid}/exe').removesuffix(' (deleted)') == os.path.realpath(DNSMASQ)
                    and os.fsencode('--pid-file=' + str(pidfile)) in cmd):
                return pid
        except (FileNotFoundError, ProcessLookupError, ValueError):
            pass
        return None

    def stop_google_dns(self, d):
        pid = self.google_dns_process(d)
        if pid:
            # Recheck identity after acquiring the pidfd, to avoid PID reuse.
            try:
                pidfd = os.pidfd_open(pid)
            except ProcessLookupError:
                pidfd = None
            if pidfd is not None:
                with os.fdopen(pidfd, 'rb', buffering=0) as fd:
                    if self.google_dns_process(d) == pid:
                        signal.pidfd_send_signal(fd.fileno(), signal.SIGTERM)
                        poll = select.poll()
                        poll.register(fd, select.POLLIN)
                        if not poll.poll(2000):
                            raise RuntimeError('服务 DNS 转发器未退出')
        (self.directory / (d['namespace'] + '.dns.pid')).unlink(missing_ok=True)
        d.pop('google_dns_digest', None)

    @staticmethod
    def google_table_setup(d, current):
        table = 'inet nmctl_google'
        learned = next((item['set'] for item in current or ()
                        if item.get('set', {}).get('name') == 'learned'), {})
        preserve = (learned.get('type') == 'ipv4_addr' and learned.get('flags') == ['timeout']
                    and learned.get('timeout') == 86400 and learned.get('size') == 65536)
        commands = []
        if preserve:
            # Keep the kernel set itself: its expiry timers and any concurrent
            # dnsmasq insertions survive the atomic replacement of the rules.
            commands.extend([f'add table {table} {{ comment "{d["alias"]}"; }}', f'flush table {table}'])
            objects = [(kind, obj) for item in current for kind, obj in item.items()
                       if kind not in ('table', 'rule', 'metainfo') and obj is not learned]
            # Verdict maps can reference chains, and maps can reference stateful objects.
            for kind, obj in sorted(objects, key=lambda entry: entry[0] != 'map'):
                commands.append(f'delete {kind} {table} handle {int(obj["handle"])}')
        else:
            if current is not None:
                commands.append(f'delete table {table}')
            commands.extend([f'create table {table} {{ comment "{d["alias"]}"; }}',
                             f'add set {table} learned {{ type ipv4_addr; flags timeout; timeout 1d; size 65536; }}'])
        commands.extend([f'add set {table} prefixes {{ type ipv4_addr; flags interval; }}',
                         f'add chain {table} classify {{ type filter hook prerouting priority -145; policy accept; }}'])
        return '\n'.join(commands) + '\n'

    def configure_services(self, d, c, mode):
        # Keep the original table and state keys so upgrades retain learned IPs.
        if not self.service_policies:
            if d.get('google_active') or self.google_dns_process(d):
                self.stop_google_dns(d)
                if self.table_state(d, 'inet', 'nmctl_google', ns=d['namespace']) is not None:
                    run(NFT, 'delete', 'table', 'inet', 'nmctl_google', ns=d['namespace'])
            d['google_active'] = False
            return
        profile = service_profile(d['interface'])
        domains, ranges = self.service_policies[profile]
        profile_changed = profile != d.get('service_profile', 'default')
        selection_changed = profile_changed or self.service_selection_changed(d, profile)
        ns = d['namespace']
        local = sorted({r.split()[0] for r in c['routes'] if ipaddress.IPv4Network(r.split()[0]).prefixlen})
        lan = 'iifname "lan"'
        rules = [
            f'{lan} meta l4proto {{ tcp, udp }} th dport 53 return',
            f'{lan} ip daddr {c["exception"]} return',
        ]
        if local:
            rules.append(f'{lan} ip daddr {{ {", ".join(local)} }} return')
        for name in ('prefixes', 'learned'):
            rules.append(f'{lan} ip daddr @{name} meta mark set 2 ct mark set 2')
        rules.append(f'{lan} ct mark 2 meta mark set 2')
        table = 'inet nmctl_google'
        script = ((f'add element {table} prefixes {{ {", ".join(ranges)} }}\n' if ranges else '') +
                  ''.join(f'add rule {table} classify {rule}\n' for rule in rules))
        digest = hashlib.sha256(script.encode()).hexdigest()
        current = self.table_state(d, 'inet', 'nmctl_google', ns=ns)

        def signature(items):
            # dnsmasq populates learned at runtime. Other objects, including
            # the official prefix contents, must still be checked for drift.
            return rules_signature([{'set': {k: v for k, v in item['set'].items() if k not in ('elem', 'count')}}
                                    if item.get('set', {}).get('name') == 'learned' else item for item in items])

        intact = current is not None and signature(current) == d.get('google_signature')
        table_changed = selection_changed or not intact or digest != d.get('google_digest')
        if selection_changed:
            # Stop the old DNS writer before discarding answers learned for its service list.
            self.stop_google_dns(d)
        if table_changed:
            if intact:
                setup = f'flush chain {table} classify\nflush set {table} prefixes\n'
            else:
                setup = self.google_table_setup(d, current)
            if selection_changed:
                setup += f'flush set {table} learned\n'
            self.nft(setup + script, ns=ns)
            d['google_signature'] = signature(self.table_state(d, 'inet', 'nmctl_google', ns=ns))
            d['google_digest'] = digest
        # Explicit source bindings select an uplink even when both DNS servers
        # have the same address. The namespace's main default is unreachable.
        sources = js(IP, '-N', '-j', '-4', 'rule', 'show', ns=ns)
        for i, role in enumerate(('direct', 'vpn'), 1):
            rule = {'priority': 102+i, 'src': d[role+'_ip'], 'table': str(100+i)}
            if rule not in sources:
                run(IP, '-4', 'rule', 'add', 'pref', str(102+i), 'from', d[role+'_ip'], 'lookup', str(100+i), ns=ns)
        pidfile = self.directory / (ns + '.dns.pid')
        # Resolver sockets need an explicit source to select the matching exit.
        dns = c[mode + '_dns']
        resolver_role = mode
        dns_ip = ipaddress.IPv4Address(dns)
        if mode == 'direct' and any(dns_ip in ipaddress.IPv4Network(net) for net in ranges):
            resolver_role = 'vpn'
        # The systemd unit already supplies the service identity. An empty
        # group keeps it without asking dnsmasq to call setgroups().
        args = [DNSMASQ, '--conf-file=/dev/null', '--no-resolv', '--no-hosts', '--bind-interfaces',
                '--user=root', '--group=', '--port=1053', '--cache-size=0', '--max-ttl=3600',
                '--pid-file=' + str(pidfile), '--listen-address=' + d['gateways'][0],
                '--server=' + dns + '@' + d[resolver_role + '_ip']]
        if domains:
            suffixes = '/' + '/'.join(domains) + '/'
            args.extend(['--server=' + suffixes + c['vpn_dns'] + '@' + d['vpn_ip'],
                         '--nftset=' + suffixes + '4#inet#nmctl_google#learned'])
        dns_digest = hashlib.sha256('\0'.join(args).encode()).hexdigest()
        restart_dns = dns_digest != d.get('google_dns_digest') or not self.google_dns_process(d)
        if restart_dns:
            if not selection_changed:
                self.stop_google_dns(d)
            # Enter the network namespace first, then retain only the capability
            # required to learn DNS answers in nftables. No shell interprets args.
            run('/usr/sbin/capsh', '--caps=cap_net_admin+ep', '--no-new-privs',
                '--shell=' + DNSMASQ, '--', *args[1:], ns=ns)
            if not self.google_dns_process(d):
                raise RuntimeError('设备 DNS 转发器未启动')
            d['google_dns_digest'] = dns_digest
        settings = self.state.get('service_settings', {}).get(profile)
        names = sorted(name for name, enabled in settings.items() if enabled) if settings is not None else None
        if table_changed or restart_dns or not d.get('google_active') or names != d.get('enabled_services'):
            if names is not None:
                d['enabled_services'] = names
            d['google_active'] = True
            d['service_profile'] = profile
            self.save()

    def ns_rules(self, d, config, mode, guard=False):
        ips = ', '.join(d['addresses'])
        mark = 1 if mode == 'direct' else 2
        dns = config['direct_dns'] if mode == 'direct' else config['vpn_dns']
        target = d['gateways'][0] + ':1053' if self.service_policies else dns
        resolver_input = ''
        if self.service_policies and not guard:
            resolver_input = (f'add rule inet client input iifname "lan" ether saddr {d["mac"]} '
                              f'ip saddr {{ {ips} }} meta l4proto {{ tcp, udp }} th dport 1053 ct status dnat accept\n'
                              'add rule inet client input iifname { "direct", "vpn" } ct state established,related accept')
        mss_rules = ''
        for role in ('direct', 'vpn'):
            mss = config[role + '_mtu'] - 40
            for direction in (f'iifname "lan" oifname "{role}"', f'iifname "{role}" oifname "lan"'):
                mss_rules += f'add rule inet client mss {direction} meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > {mss} counter tcp option maxseg size set {mss}\n'
        return f'''add table inet client {{ comment "{d['alias']}"; }}
add chain inet client mss {{ type filter hook forward priority -150; policy accept; }}
{mss_rules}
add chain inet client pre {{ type filter hook prerouting priority -150; policy accept; }}
add rule inet client pre meta mark set 0
add rule inet client pre iifname "lan" meta mark set {mark}
add rule inet client pre iifname "lan" meta l4proto {{ tcp, udp }} th dport 53 return
add rule inet client pre iifname "lan" ip daddr {config['exception']} meta mark set 1
add chain inet client dns {{ type nat hook prerouting priority -101; policy accept; }}
add rule inet client dns iifname "lan" meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {target}
add chain inet client input {{ type filter hook input priority 0; policy drop; }}
add rule inet client input iifname "lo" accept
{resolver_input}
add chain inet client forward {{ type filter hook forward priority 0; policy drop; }}
{'' if guard else f'add rule inet client forward iifname "lan" ether saddr {d["mac"]} ip saddr {{ {ips} }} ct state new tcp flags & (syn | rst) == 0 counter reject with tcp reset comment "nmctl stale TCP"'}
{'' if guard else f'add rule inet client forward iifname "lan" ether saddr {d["mac"]} ip saddr {{ {ips} }} oifname {{ "direct", "vpn" }} accept'}
{'' if guard else 'add rule inet client forward iifname { "direct", "vpn" } oifname "lan" ct state established,related accept'}
add chain inet client nat {{ type nat hook postrouting priority 99; policy accept; }}
add rule inet client nat iifname "lan" oifname {{ "direct", "vpn" }} masquerade
'''

    def install_ns_rules(self, d, config, mode):
        # A rules-only upgrade is atomic and must preserve conntrack/evidence.
        # After an actual switch flushes conntrack, loose TCP pickup otherwise
        # treats old ACK/data as a new NAT flow. A remote firewall may silently
        # discard it. Reject those packets locally so the application can retry;
        # never reset established flows, fresh SYNs, or invalid packets.
        self.configure_services(d, config, mode)
        current = self.table_state(d, 'inet', 'client', ns=d['namespace'])
        self.nft(('delete table inet client\n' if current is not None else '') +
                 self.ns_rules(d, config, mode), ns=d['namespace'])
        d['rules_revision'] = RULES_REVISION
        d['ns_rules_signature'] = rules_signature(self.table_state(d, 'inet', 'client', ns=d['namespace']))

    def guard(self, d, link=None):
        # Independent of possibly missing/modified namespace filter rules.
        if link is None:
            try:
                link = js(IP, '-j', 'address', 'show', 'dev', d['interface'])[0]
            except (RuntimeError, OSError, ValueError, IndexError, subprocess.TimeoutExpired):
                # On a failed lookup, only allow DHCP broadcasts before dropping IP.
                link = {'addr_info': []}
        self.ingress_guard(d, link)
        if d.get('ready') or 'evidence_after_us' not in d:
            d['evidence_after_us'] = time.monotonic_ns() // 1000
        d['ready'] = False
        self.save()
        if not link_gateways(link):
            raise RuntimeError(f"等待共享接口 {d['interface']} 获得 IPv4 网关地址")

    def create(self, d):
        ns = d['namespace']
        # Keep the namespace by process lifetime instead of /run/netns mounts.
        # systemd's filesystem sandbox uses a private mount namespace: named
        # netns mounts there would disappear between ExecStart/ExecStopPost.
        parent = os.readlink('/proc/self/ns/net')
        # Until ownership is journalled, EOF on the handshake pipe makes the
        # keeper exit if this helper dies. Only committed keepers survive it.
        keeper_code = "import os,sys; token=sys.stdin.buffer.read(1); sys.exit(1) if token!=b'1' else os.execl('/usr/bin/sleep','sleep','infinity')"
        keeper = subprocess.Popen(['/usr/bin/unshare', '--net', '/usr/bin/python3', '-c', keeper_code],
                                  stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, start_new_session=True)
        for _ in range(100):
            if keeper.poll() is not None:
                raise RuntimeError('无法创建独立 network namespace')
            inode = os.readlink(f'/proc/{keeper.pid}/ns/net')
            if inode != parent:
                break
            time.sleep(0.01)
        else:
            keeper.terminate()
            keeper.wait()
            raise RuntimeError('等待 namespace 创建超时')
        d['pid'], d['netns_inode'] = keeper.pid, inode
        NAMESPACES[ns] = (keeper.pid, inode)
        self.keepers[keeper.pid] = keeper
        self.save()
        keeper.stdin.write(b'1'); keeper.stdin.close()
        run(IP, '-n', ns, 'link', 'set', 'lo', 'alias', d['alias'])
        run(IP, '-n', ns, 'link', 'set', 'lo', 'up')
        self.nft(f'create table inet client {{ comment "{d["alias"]}"; }}\nadd chain inet client forward {{ type filter hook forward priority 0; policy drop; }}\n', ns=ns)
        for host, peer, mac in ((d['host_lan'], 'lan', d['gateway_mac']),
                                (d['direct'], 'direct', d['direct_mac']), (d['vpn'], 'vpn', d['vpn_mac'])):
            run(IP, 'link', 'add', host, 'type', 'veth', 'peer', 'name', 'peer0', 'netns', ns)
            run(IP, 'link', 'set', host, 'alias', d['alias'])
            run(IP, '-n', ns, 'link', 'set', 'peer0', 'name', peer)
            run(IP, '-n', ns, 'link', 'set', peer, 'address', mac)
            run(IP, 'link', 'set', host, 'up')
            run(IP, '-n', ns, 'link', 'set', peer, 'up')
        for gateway in d['gateways']:
            run(IP, '-n', ns, 'address', 'add', gateway + '/32', 'dev', 'lan')
        for i, role in enumerate(('direct', 'vpn'), 1):
            run(IP, 'address', 'add', d[role + '_host'] + '/30', 'dev', d[role])
            run(IP, '-n', ns, 'address', 'add', d[role + '_ip'] + '/30', 'dev', role)
            run(IP, '-n', ns, 'route', 'add', 'default', 'via', d[role + '_host'], 'dev', role, 'onlink', 'table', str(100 + i))
            run(IP, '-n', ns, 'rule', 'add', 'pref', str(100 + i), 'fwmark', str(i), 'lookup', str(100 + i))
        run(IP, '-n', ns, 'route', 'add', 'unreachable', 'default')
        run('/usr/sbin/sysctl', '-q', '-w', 'net.ipv4.ip_forward=1', 'net.ipv4.conf.all.rp_filter=0',
            'net.ipv4.conf.default.rp_filter=0', 'net.ipv4.conf.lan.rp_filter=0',
            'net.ipv4.conf.direct.rp_filter=0', 'net.ipv4.conf.vpn.rp_filter=0', ns=ns)
        # Disable host reverse-path filtering only on our veth interfaces.
        for role in ('direct', 'vpn'):
            run('/usr/sbin/sysctl', '-q', '-w', f'net.ipv4.conf.{d[role]}.rp_filter=0')
        self.update_addresses(d)
        d['created'] = True
        self.save()

    def update_addresses(self, d):
        ns = d['namespace']
        run(IP, '-n', ns, 'route', 'flush', 'dev', 'lan')
        for ip in d['addresses']:
            run(IP, '-n', ns, 'route', 'replace', ip + '/32', 'dev', 'lan')
            run(IP, '-n', ns, 'neigh', 'replace', ip, 'lladdr', d['mac'], 'nud', 'permanent', 'dev', 'lan')

    @staticmethod
    def is_hotspot(d):
        # The daemon only manages NM shared interfaces. Distinguish Wi-Fi from
        # wired sharing without depending on an interface naming convention.
        return (Path('/sys/class/net') / d['interface'] / 'phy80211').exists()

    @staticmethod
    def local_clients(d, prefixes):
        networks = [ipaddress.IPv4Network(p) for p in prefixes]
        addresses = map(ipaddress.IPv4Address, d['addresses'])
        return [str(addr) for addr in addresses if any(addr in network for network in networks)]

    def shared_ingress(self, d, local):
        clients = ', '.join(self.local_clients(d, local.get('inet_prefixes', [])))
        rules = []
        if clients:
            rules.append(f'ether saddr {d["mac"]} ip saddr {{ {clients} }} meta mark {SHARED_MARK} return')
        prefixes = ', '.join(local.get('inet6_prefixes', []))
        if prefixes:
            rules.append(f'ether saddr {d["mac"]} ip6 saddr {{ ::, {prefixes} }} meta mark {SHARED_MARK} return')
        return '\n'.join(rules)

    @staticmethod
    def service_matches(d, clients, gateways):
        if not clients or not gateways:
            return []
        clients = ', '.join(clients)
        hosts = ', '.join(gateways)
        frame = (f"ether saddr {d['mac']} ether daddr {d['gateway_mac']} "
                 f"ip saddr {{ {clients} }} ip daddr {{ {hosts} }}")
        return [f'{frame} tcp dport != 53', f'{frame} udp dport != {{ 53, 67 }}',
                f'{frame} icmp type echo-request']

    def host_rules(self, d, c, guard=False, blocked_roles=()):
        table, direct, vpn = d['table'], d['direct'], d['vpn']
        service_request = service_output = client_reply = client_snat = ''
        if self.is_hotspot(d):
            prefixes = [route.split()[0] for route in c['routes'] if route.endswith(' dev ' + d['interface'])]
            clients = self.local_clients(d, prefixes)
            hosts = ', '.join(d['gateways'])
            matches = self.service_matches(d, clients, d['gateways'])
            service_request = '\n'.join(
                f'iifname "{d["interface"]}" {match} ct direction original ct status != dnat ct mark set 0x00000f41 meta mark set {BYPASS_MARK}'
                for match in matches)
            if matches:
                peers = ', '.join(clients)
                # The socket can already have the VPN source address when OUTPUT
                # reroutes it. Translate only host-originated hotspot connections.
                client_snat = (f'meta iif 0 oifname "{d["interface"]}" ct direction original ct mark 0xf41 '
                               f'ip daddr {{ {peers} }} ip saddr != {{ {hosts} }} meta l4proto tcp counter masquerade')
                client_reply = (f'iifname "{d["interface"]}" ether saddr {d["mac"]} ip saddr {{ {peers} }} '
                                f'ip daddr {{ {hosts} }} meta l4proto tcp ct direction reply ct mark 0xf41 '
                                f'meta mark set {BYPASS_MARK}')
                service_output = f'''chain hotspot_reply {{ type route hook output priority -151; policy accept;
oifname {{ "{c['vpn']}", "{d['interface']}" }} ip daddr {{ {peers} }} tcp sport != 53 ct direction original ct mark set 0xf41 counter meta mark set {BYPASS_MARK} comment "nmctl host to hotspot TCP"
ct direction reply ct mark 0x00000f41 ip saddr {{ {hosts} }} ip daddr {{ {', '.join(clients)} }} meta l4proto {{ tcp, udp, icmp }} counter meta mark set {BYPASS_MARK} comment "nmctl hotspot service reply"
}}
chain hotspot_output_guard {{ type filter hook postrouting priority -150; policy accept;
meta iif 0 ct direction original ct mark 0xf41 meta mark {BYPASS_MARK} ip daddr {{ {peers} }} meta l4proto tcp oifname != "{d['interface']}" counter drop comment "nmctl hotspot wrong egress"
}}'''
        text = f'''table inet {table} {{
comment "{d['alias']}";
chain pre {{ type filter hook prerouting priority -150; policy accept;
{client_reply}
iifname "{direct}" ct mark set 0x00000f41 meta mark set 0x6d6f6c65
iifname "{vpn}" ct mark set 0 meta mark set 0x6d6f6c65
}}
{service_output}
chain reply_route {{ type filter hook prerouting priority -90; policy accept;
{service_request}
ct direction reply ip daddr {{ {d['direct_ip']}, {d['vpn_ip']} }} meta mark set 0x6d6f6c65
}}
chain forward {{ type filter hook forward priority -5; policy accept;
'''
        for role in blocked_roles:
            text += f'iifname \"{d[role]}\" counter drop\n'
        if self.service_policies and c.get('vpn_dns'):
            # A configured DNS address can also be on a physically connected
            # subnet. Never send a VPN resolver socket over that LAN route.
            text += (f'iifname "{vpn}" ip daddr {c["vpn_dns"]} meta l4proto {{ udp, tcp }} '
                     f'th dport 53 oifname != "{c["vpn"]}" counter drop\n')
        if not guard:
            for route in c['routes']:
                prefix, dev = route.split(' dev ')
                text += f'iifname {{ "{direct}", "{vpn}" }} ip daddr {prefix} oifname "{dev}" return\n'
            text += f'iifname "{direct}" oifname "{c["physical"]}" return\n'
            if c['vpn_up']:
                text += f'iifname "{vpn}" oifname "{c["vpn"]}" return\n'
        text += f'''iifname {{ "{direct}", "{vpn}" }} counter reject
}}
chain nat {{ type nat hook postrouting priority 99; policy accept;
{client_snat}
iifname {{ "{direct}", "{vpn}" }} oifname {{ "{c['physical']}", "{c['vpn']}" }} masquerade
}}
}}
'''
        return text

    @staticmethod
    def route_key(route):
        kind = {'1': 'unicast', '7': 'unreachable'}.get(str(route.get('type')), route.get('type', 'unicast'))
        return (route.get('dst', 'default'), kind,
                route.get('dev', ''), route.get('gateway', ''), route.get('metric', 0))

    def host_drift(self, d, config):
        routes = js(IP, '-N', '-j', '-4', 'route', 'show', 'table', 'all')
        rules = js(IP, '-N', '-j', '-4', 'rule', 'show')
        dirty, owned = [], {}
        for role in ('direct', 'vpn'):
            table = str(d['route_' + role])
            expected = {('default', 'unreachable', '', '', 42760)}
            for route in config['routes']:
                prefix, dev = route.split(' dev ')
                expected.add((prefix, 'unicast', dev, '', 0))
            if role == 'direct':
                expected.add(('default', 'unicast', config['physical'], config['gateway'], 10))
            elif config['vpn_up']:
                expected.add(('default', 'unicast', config['vpn'], '', 10))
            actual = {self.route_key(r) for r in routes if str(r.get('table')) == table}
            owned[role] = [r for r in rules if str(r.get('table')) == table and
                           r.get('iif') == d[role] and r.get('priority') == 1]
            expected_rule = {'priority': 1, 'src': 'all', 'fwmark': BYPASS_MARK, 'iif': d[role], 'table': table}
            matching = len(owned[role]) == 1 and owned[role][0] == expected_rule
            if actual != expected or not matching:
                dirty.append(role)
        return dirty, owned

    def configure_host(self, d, config):
        old = d['host_config'] or {}
        roles, owned = self.host_drift(d, config)
        for role in ('direct', 'vpn'):
            if old.get(role + '_ifindex', config[role + '_ifindex']) != config[role + '_ifindex'] and role not in roles:
                roles.append(role)
        tables = js(NFT, '-j', 'list', 'tables')['nftables']
        existing = any(t.get('table', {}).get('family') == 'inet' and t['table']['name'] == d['table'] for t in tables)
        current = rules_signature(js(NFT, '-j', 'list', 'table', 'inet', d['table'])['nftables']) if existing else None
        host_script = self.host_rules(d, config)
        desired = hashlib.sha256(host_script.encode()).hexdigest()
        firewall = (not existing or d.get('host_rules_revision') != HOST_RULES_REVISION or
                    desired != d.get('host_rules_digest') or
                    current != d.get('host_rules_signature'))
        if not roles and not firewall and old == config:
            return False
        if roles:
            prefix = f'delete table inet {d["table"]}\n' if existing else ''
            # Block only the paths being rebuilt; an unused VPN change must
            # not interrupt a direct client's existing TCP sessions.
            self.nft(prefix + self.host_rules(d, config, blocked_roles=roles))
            existing = True
        self.configure_mtu(d, config)
        for role in roles:
            table = str(d['route_' + role])
            lines = [f'route flush table {table}', f'route add unreachable default metric 42760 table {table}']
            for route in config['routes']:
                lines.append(f'route replace {route} table {table}')
            if role == 'direct':
                lines.append(f'route add default via {config["gateway"]} dev {config["physical"]} onlink metric 10 table {table}')
            elif config['vpn_up']:
                lines.append(f'route add default dev {config["vpn"]} metric 10 table {table}')
            run(IP, '-4', '-batch', '-', data='\n'.join(lines) + '\n')
            for _ in owned[role]:
                run(IP, '-4', 'rule', 'del', 'pref', '1', 'iif', d[role], 'lookup', table)
            run(IP, '-4', 'rule', 'add', 'pref', '1', 'iif', d[role], 'fwmark', BYPASS_MARK, 'lookup', table)
        if roles and self.host_drift(d, config)[0]:
            raise RuntimeError('设备出口路由核验失败，保留更新保护规则')
        if roles or firewall:
            prefix = f'delete table inet {d["table"]}\n' if existing else ''
            self.nft(prefix + host_script)
            d['host_rules_signature'] = rules_signature(js(NFT, '-j', 'list', 'table', 'inet', d['table'])['nftables'])
            d['host_rules_revision'] = HOST_RULES_REVISION
            d['host_rules_digest'] = desired
            d.pop('host_crshare_enabled', None)
        d['host_config'] = copy.deepcopy(config)
        self.save()
        return True

    def configure_mtu(self, d, config):
        for role in ('direct', 'vpn'):
            if (d['host_config'] or {}).get(role + '_mtu') == config[role + '_mtu']:
                continue
            mtu = str(config[role + '_mtu'])
            run(IP, 'link', 'set', d[role], 'mtu', mtu)
            run(IP, '-n', d['namespace'], 'link', 'set', role, 'mtu', mtu)

    @staticmethod
    def discovery_config(link):
        # Only addresses/prefixes actually assigned to this shared link. Never
        # use the upstream LAN, default route, or another shared interface.
        result = {}
        for family in ('inet', 'inet6'):
            entries = [a for a in link['addr_info'] if a['family'] == family]
            result[family] = sorted({str(ipaddress.ip_address(a['local'])) for a in entries})
            networks = [ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
                        for a in entries if a['prefixlen'] > 0]
            result[family + '_prefixes'] = [str(n) for n in ipaddress.collapse_addresses(networks)]
        return result

    @staticmethod
    def discovery_rules(d, local):
        mac = f"ether saddr {d['mac']}"
        rules = [
            f'{mac} ether daddr 01:00:5e:00:00:fb ip daddr 224.0.0.251 udp dport 5353 counter return comment "nmctl mDNS multicast IPv4"',
            f'{mac} ether daddr 33:33:00:00:00:fb ip6 daddr ff02::fb udp dport 5353 counter return comment "nmctl mDNS multicast IPv6"',
        ]
        for family, proto in (('inet', 'ip'), ('inet6', 'ip6')):
            if not local[family] or not local[family + '_prefixes']:
                continue
            prefixes = ', '.join(local[family + '_prefixes'])
            hosts = ', '.join(local[family])
            # Replies can target an ephemeral port (legacy mDNS queries).
            # Gateway-bound packets for other destinations must still enter
            # the private namespace, even if they use UDP port 5353.
            gateway_target = f'{proto} daddr {{ {hosts} }}'
            for target in (gateway_target,
                           f'ether daddr != {d["gateway_mac"]} {proto} daddr {{ {prefixes} }}'):
                for port in ('sport', 'dport'):
                    # Preserve the gateway's DNS policy even for a query sent
                    # from the mDNS port to port 53.
                    match = f'udp {port} 5353'
                    if family == 'inet' and target == gateway_target and port == 'sport':
                        match += ' udp dport != 53'
                    rules.append(f'{mac} {proto} saddr {{ {prefixes} }} {target} {match} counter return comment "nmctl mDNS unicast"')
            if family == 'inet6':
                # IPv6 unicast mDNS needs neighbor discovery. Permit NS/NA
                # only on this link; do not allow router advertisements or
                # general IPv6 forwarding through the host.
                rules.append(f'{mac} ip6 saddr {{ ::, {prefixes} }} ip6 daddr {{ ff02::/16, {prefixes} }} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter return comment "nmctl mDNS neighbor discovery"')
        return '\n'.join(rules)

    @staticmethod
    def peer_rules(d, local):
        # Match direct station-to-station unicast only. A packet addressed to
        # the router's MAC must still traverse the configured routing policy.
        ethernet = (f"ether saddr {d['mac']} ether daddr != {d['gateway_mac']} "
                    "ether daddr & 01:00:00:00:00:00 == 00:00:00:00:00:00")
        rules = []
        clients = ', '.join(Backend.local_clients(d, local.get('inet_prefixes', [])))
        if clients:
            source = f"ether saddr {d['mac']} ip saddr {{ {clients} }}"
            rules.append(f'{source} ether daddr 01:00:5e:7f:ff:fa ip daddr 239.255.255.250 '
                         'udp dport { 1900, 3702 } counter return comment "nmctl SSDP WSD"')
            broadcasts = {str(ipaddress.IPv4Network(p).broadcast_address)
                          for p in local['inet_prefixes'] if ipaddress.IPv4Network(p).prefixlen < 31}
            broadcasts.add('255.255.255.255')
            rules.append(f'{source} ether daddr ff:ff:ff:ff:ff:ff ip daddr {{ {", ".join(sorted(broadcasts))} }} '
                         'udp dport { 137, 138 } counter return comment "nmctl NetBIOS"')
        for family, proto in (('inet', 'ip'), ('inet6', 'ip6')):
            prefixes = ', '.join(local.get(family + '_prefixes', []))
            if not prefixes:
                continue
            sources = ', '.join(Backend.local_clients(d, local['inet_prefixes'])) if family == 'inet' else prefixes
            if not sources:
                continue
            frame = f'{ethernet} {proto} saddr {{ {sources} }} {proto} daddr {{ {prefixes} }}'
            if family == 'inet6':
                rules.append(f"ether saddr {d['mac']} ip6 saddr {{ {sources} }} ether daddr 33:33:00:00:00:0c "
                             "ip6 daddr ff02::c udp dport { 1900, 3702 } counter return")
                rules.append(f"{frame} meta l4proto != 58 counter return")
                rules.append(f"{frame} icmpv6 type {{ echo-request, echo-reply }} counter return")
            else:
                rules.append(f'{frame} counter return comment "nmctl hotspot peer IPv4"')
        return '\n'.join(rules)

    def attach(self, d, link=None):
        # Deliver local exceptions before redirecting into the device namespace.
        # Replacement is atomic and does not flush any device's conntrack.
        if link is None:
            link = js(IP, '-j', 'address', 'show', 'dev', d['interface'])[0]
        local = self.discovery_config(link)
        hotspot_rules = ''
        if self.is_hotspot(d):
            clients = self.local_clients(d, local['inet_prefixes'])
            hotspot_rules = '\n'.join([f'{match} counter return comment "nmctl hotspot service"'
                                       for match in self.service_matches(d, clients, local['inet'])]
                                      + [self.peer_rules(d, local)])
        google_dns = ''
        if d.get('google_active'):
            google_dns = (f'ether saddr {d["mac"]} ether daddr {d["gateway_mac"]} '
                          f'ip daddr {{ {", ".join(d["gateways"])} }} meta l4proto {{ tcp, udp }} '
                          f'th dport 53 fwd to "{d["host_lan"]}"')
        prefix = f'delete table netdev {d["table"]}\n' if self.table_state(d, 'netdev', d['table']) is not None else ''
        self.nft(prefix + f'''create table netdev {d['table']} {{
comment "{d['alias']}";
chain ingress {{ type filter hook ingress device "{d['interface']}" priority -500; policy accept;
ether saddr {d['mac']} ip daddr {{ 255.255.255.255, {', '.join(d['gateways'])} }} udp sport 68 udp dport 67 return
{google_dns}
{self.discovery_rules(d, local)}
{hotspot_rules}
{self.shared_ingress(d, local)}
ether saddr {d['mac']} ether daddr {d['gateway_mac']} ether type ip fwd to "{d['host_lan']}"
ether saddr {d['mac']} ether type {{ ip, ip6 }} drop
}}
chain reply {{ type filter hook ingress device "{d['host_lan']}" priority -500; policy drop;
ether daddr {d['mac']} fwd to "{d['interface']}"
}}
}}
''')
        d['attached'] = True
        d['ingress_rules_revision'] = INGRESS_RULES_REVISION
        d['google_dns_attached'] = bool(d.get('google_active'))
        d['discovery_config'] = local
        d['ingress_rules_signature'] = rules_signature(self.table_state(d, 'netdev', d['table']))
        self.save()

    def clear_connections(self, d):
        run(CT, '-F', ns=d['namespace'])
        for role in ('direct', 'vpn'):
            p = run(CT, '-D', '-f', 'ipv4', '-s', d[role + '_ip'], check=False)
            if p.returncode and '0 flow entries' not in p.stderr:
                raise RuntimeError(p.stderr)

    def owns_link(self, d, link):
        if link.get('ifalias') == d['alias']:
            return True
        if link.get('ifalias') or d.get('created') or 'pid' not in d:
            return False
        # A crash can fall between veth creation and tagging. Only accept an
        # untagged link whose peer is provably inside our recorded namespace.
        try:
            if os.readlink(f'/proc/{d["pid"]}/ns/net') != d['netns_inode']:
                return False
        except FileNotFoundError:
            return False
        peers = js(IP, '-j', 'link', 'show', ns=d['namespace'])
        if not any(p['ifname'] == 'lo' and p.get('ifalias') == d['alias'] for p in peers):
            return False
        return any(p.get('ifindex') == link.get('link_index') and
                   p.get('link_index') == link['ifindex'] for p in peers)

    def check_owner(self, d):
        links = {x['ifname']: x for x in js(IP, '-j', 'link', 'show')}
        for name in (d['host_lan'], d['direct'], d['vpn']):
            if name in links and not self.owns_link(d, links[name]):
                raise RuntimeError('veth 所有权已改变，保留现有资源')
        for t in js(NFT, '-j', 'list', 'tables')['nftables']:
            table = t.get('table', {})
            if table.get('name') in (d['table'], self.guard_table(d)) and table.get('family') in ('inet', 'netdev') and table.get('comment') != d['alias']:
                raise RuntimeError('nft 表所有权已改变，保留现有资源')
    def apply(self, req, config):
        config = path_config(config)
        key = req['key']
        d = self.state['devices'].get(key)
        if d is None:
            d = self.allocate(key, req['addresses'])
        self.check_owner(d)
        link = js(IP, '-j', 'address', 'show', 'dev', d['interface'])[0]
        if not self.healthy(d) or d.get('recovery_mode') or not self.namespace_routes_ok(d):
            self.recover_device(d, config, req['mode'], req['addresses'], link)
            return [key]
        if d['ready'] and d['mode'] == req['mode'] and d['addresses'] == req['addresses']:
            reset = self.reconcile_device(d, config,
                js(IP, '-j', '-4', 'neigh', 'show', 'dev', d['interface']), link)
            return [key] if reset else []
        self.guard(d, link)
        self.sync_lan_link(d, link)
        d['addresses'] = req['addresses']
        self.update_addresses(d)
        self.configure_host(d, config)
        self.clear_connections(d)
        self.install_ns_rules(d, config, req['mode'])
        self.attach(d, link)
        self.release_guard(d)
        d['mode'], d['ready'] = req['mode'], True
        d.pop('error', None)
        self.save()
        return [key]

    @staticmethod
    def lan_link_changed(d, link):
        return (link['ifindex'] != d['interface_index'] or link['address'] != d['gateway_mac']
                or link_gateways(link) != d['gateways'])

    def sync_lan_link(self, d, link):
        if not self.lan_link_changed(d, link):
            return
        gateways = link_gateways(link)
        run(IP, '-n', d['namespace'], 'link', 'set', 'lan', 'address', link['address'])
        run(IP, '-n', d['namespace'], '-4', 'address', 'flush', 'dev', 'lan')
        for ip in gateways:
            run(IP, '-n', d['namespace'], 'address', 'add', ip + '/32', 'dev', 'lan')
        d['interface_index'], d['gateway_mac'], d['gateways'] = link['ifindex'], link['address'], gateways

    def reconcile_device(self, d, config, neighbors, link):
        self.check_owner(d)
        ips = sorted({address(n['dst']) for n in neighbors if n.get('lladdr') == d['mac'] and
                      set(n.get('state', [])) & {'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT'}})
        if not self.healthy(d) or d.get('recovery_mode'):
            self.recover_device(d, config, d.get('recovery_mode', d['mode']), ips, link, automatic=True)
            return True
        if not self.namespace_routes_ok(d):
            self.recover_device(d, config, d['mode'], ips, link, automatic=True)
            return True
        ingress = self.table_state(d, 'netdev', d['table'])
        internal = self.table_state(d, 'inet', 'client', ns=d['namespace'])
        ingress_drift = (ingress is None or bool(d.get('ingress_rules_signature') and
                         rules_signature(ingress) != d['ingress_rules_signature']))
        internal_drift = (internal is None or bool(d.get('ns_rules_signature') and
                          rules_signature(internal) != d['ns_rules_signature']))
        # Legacy signature migration reinstalls known rules without resetting
        # connections. Once recorded, any actual drift is a protected repair.
        drift = ingress_drift or internal_drift
        link_changed = self.lan_link_changed(d, link)
        old = d['host_config'] or {}
        diff = {k for k in config if old.get(k) != config[k]}
        # Physical egress is also used for VPN mode's explicit direct exception.
        disruptive = {'physical', 'gateway', 'direct_mtu'}
        if d['mode'] == 'vpn':
            disruptive |= {'vpn', 'vpn_up', 'vpn_mtu', 'exception'}
        for role in ('direct', 'vpn') if d['mode'] == 'vpn' else ('direct',):
            if role + '_ifindex' in old:
                disruptive.add(role + '_ifindex')
        addresses_changed = bool(ips and ips != d['addresses'])
        profile = service_profile(d['interface'])
        profile_changed = self.service_policies and profile != d.get('service_profile', 'default')
        split_changed = d['mode'] == 'direct' and self.service_selection_changed(d, profile)
        reset = (profile_changed or split_changed or not link_gateways(link) or drift or not d['ready']
                 or link_changed or addresses_changed or bool(diff & disruptive))
        if reset:
            self.guard(d, link)
            if ips:
                d['addresses'] = ips
            self.sync_lan_link(d, link)
            self.update_addresses(d)
        if (link_changed or addresses_changed or ingress_drift or not d.get('ingress_rules_signature') or
                not d.get('attached') or d.get('ingress_rules_revision') != INGRESS_RULES_REVISION or
                bool(d.get('google_dns_attached')) != bool(d.get('google_active')) or
                d.get('discovery_config') != self.discovery_config(link)):
            self.attach(d, link)
        self.configure_host(d, config)
        activate_google = bool(self.service_policies) != bool(d.get('google_active'))
        if activate_google or diff or reset or not d.get('ns_rules_signature') or d.get('rules_revision') != RULES_REVISION:
            if reset:
                self.clear_connections(d)
            elif activate_google or d['mode'] + '_dns' in diff or (
                    self.service_policies and d['mode'] == 'vpn' and d.get('rules_revision') != RULES_REVISION):
                # Only DNS mappings need renewal; keep application sessions.
                for protocol in ('tcp', 'udp'):
                    p = run(CT, '-D', '-f', 'ipv4', '-p', protocol, '--dport', '53', ns=d['namespace'], check=False)
                    if p.returncode and '0 flow entries' not in p.stderr:
                        raise RuntimeError(p.stderr)
            self.install_ns_rules(d, config, d['mode'])
            if activate_google:
                self.attach(d, link)
            self.release_guard(d)
            d['ready'] = True
            self.save()
        elif d.get('google_active'):
            self.configure_services(d, config, d['mode'])
        if d.pop('error', None):
            self.save()
        return reset

    def reconcile(self, config):
        config = path_config(config)
        changed, self.errors = [], {}
        # Read shared-interface data once per sweep, not once per client.
        interfaces = {}
        for d in self.state['devices'].values():
            if d.get('recovery_mode', d['mode']) not in ('direct', 'vpn'):
                continue
            try:
                iface = d['interface']
                if iface not in interfaces:
                    interfaces[iface] = (js(IP, '-j', '-4', 'neigh', 'show', 'dev', iface),
                                         js(IP, '-j', 'address', 'show', 'dev', iface)[0])
                if self.reconcile_device(d, config, *interfaces[iface]):
                    changed.append(d['key'])
            except subprocess.TimeoutExpired:
                # Abort this invocation; the C runner kills lingering children.
                raise
            except (OSError, ValueError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError) as error:
                # A failing device never prevents reconciliation of its peers.
                # Do not touch resources whose ownership check failed.
                message = str(error)
                try:
                    self.check_owner(d)
                    self.guard(d)
                except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
                    pass  # Never replace a foreign resource to install a guard.
                if d.get('error') != message or d['ready']:
                    d['error'], d['ready'] = message, False
                    d['evidence_after_us'] = time.monotonic_ns() // 1000
                    self.save()
                self.errors[d['key']] = message
        return changed

    def cleanup(self, keys=None, keep_record=False):
        for key, d in list(self.state['devices'].items()):
            if keys is not None and key not in keys:
                continue
            self.check_owner(d)
            self.stop_google_dns(d)
            d.pop('google_active', None)
            links = {x['ifname']: x for x in js(IP, '-j', 'link', 'show')}
            tables = js(NFT, '-j', 'list', 'tables')['nftables']
            if any(t.get('table', {}).get('name') == d['table'] and t['table']['family'] == 'netdev' for t in tables):
                owned = js(NFT, '-j', 'list', 'table', 'netdev', d['table'])['nftables']
                if not any(t.get('table', {}).get('comment') == d['alias'] for t in owned):
                    raise RuntimeError('netdev 表所有权不匹配，拒绝删除')
                run(NFT, 'delete', 'table', 'netdev', d['table'])
            for role in ('direct', 'vpn'):
                table = str(d['route_' + role])
                rules = js(IP, '-j', '-4', 'rule', 'show')
                for r in rules:
                    if r.get('iif') == d[role] and str(r.get('table')) == table and r.get('priority') == 1:
                        run(IP, '-4', 'rule', 'del', 'pref', '1', 'iif', d[role], 'lookup', table)
                if any(str(r.get('table')) == table for r in js(IP, '-N', '-j', '-4', 'route', 'show', 'table', 'all')):
                    run(IP, '-4', 'route', 'flush', 'table', table)
            tables = js(NFT, '-j', 'list', 'tables')['nftables']
            if any(t.get('table', {}).get('name') == d['table'] and t['table']['family'] == 'inet' for t in tables):
                owned = js(NFT, '-j', 'list', 'table', 'inet', d['table'])['nftables']
                if not any(t.get('table', {}).get('comment') == d['alias'] for t in owned):
                    raise RuntimeError('nft 表所有权不匹配，拒绝删除')
                run(NFT, 'delete', 'table', 'inet', d['table'])
            for name in (d['host_lan'], d['direct'], d['vpn']):
                if name in links:
                    if not self.owns_link(d, links[name]):
                        raise RuntimeError('veth 所有权不匹配，拒绝删除')
                    result = run(IP, 'link', 'del', name, check=False)
                    if result.returncode and 'Cannot find device' not in result.stderr:
                        raise RuntimeError(result.stderr)
            if 'pid' in d:
                try:
                    same = os.readlink(f'/proc/{d["pid"]}/ns/net') == d['netns_inode']
                except FileNotFoundError:
                    same = False
                if same:
                    os.kill(d['pid'], signal.SIGTERM)
                    keeper = self.keepers.pop(d['pid'], None)
                    if keeper:
                        keeper.wait(timeout=3)
                    else:
                        try:
                            os.waitpid(d['pid'], 0)
                        except ChildProcessError:
                            pass
                NAMESPACES.pop(d['namespace'], None)
            if keep_record:
                for field in ('pid', 'netns_inode', 'host_rules_signature', 'host_rules_digest', 'ns_rules_signature',
                              'ingress_rules_signature', 'rules_revision', 'ingress_rules_revision'):
                    d.pop(field, None)
                d.update(created=False, attached=False, ready=False, host_config=None)
            else:
                self.release_guard(d)
                del self.state['devices'][key]
            self.save()


def shared_segments(ports, links, tables, upstream=None):
    """Select live shared prefixes and the explicitly configured physical LAN."""
    segments = []
    for port in ports:
        table = 'nm-shared-' + port
        link = next((item for item in links if item['ifname'] == port), None)
        if not link or 'UP' not in link['flags'] or table not in tables:
            continue
        entries = tables[table]
        chains = {item['chain']['name'] for item in entries if 'chain' in item}
        if not {'nat_postrouting', 'filter_forward'} <= chains:
            continue
        # NM's own masquerade rule identifies exactly which prefix is shared;
        # secondary addresses and an interface that became an uplink are excluded.
        networks = set()
        for item in entries:
            rule = item.get('rule', {})
            expr = rule.get('expr', [])
            if rule.get('chain') != 'nat_postrouting' or not any('masquerade' in e for e in expr):
                continue
            for e in expr:
                match = e.get('match', {})
                if match.get('op') != '==' or match.get('left') != {'payload': {'protocol': 'ip', 'field': 'saddr'}}:
                    continue
                right = match['right']
                if isinstance(right, dict) and 'prefix' in right:
                    networks.add(ipaddress.IPv4Network('{addr}/{len}'.format(**right['prefix'])))
        live = {ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}").network
                for a in link['addr_info'] if a['family'] == 'inet'}
        valid = networks & live
        if len(valid) != 1:
            continue
        network = valid.pop()
        private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
        if network.prefixlen > 30 or not any(network.subnet_of(ipaddress.IPv4Network(p)) for p in private):
            continue
        if any(network.overlaps(other[1]) for other in segments):
            return []
        segments.append((port, network, link))
    if upstream:
        port, network = upstream
        link = next((item for item in links if item['ifname'] == port), None)
        if link and 'UP' in link['flags'] and any(
                a['family'] == 'inet' and ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}").network == network
                for a in link['addr_info']):
            if any(network.overlaps(other[1]) for other in segments):
                return []
            segments.append((port, network, link))
    return segments


def shared_rules(segments, shared_ports):
    netdev = [f'create table netdev {SHARED_TABLE} {{ comment "{SHARED_OWNER}"; }}']
    inet = [f'create table inet {SHARED_TABLE} {{ comment "{SHARED_OWNER}"; }}']
    for name, hook in (
            ('restore', 'filter hook prerouting priority -151'),
            ('pre', 'filter hook prerouting priority -90'),
            ('forward', 'filter hook forward priority -10'),
            ('reply', 'route hook output priority -151'),
            ('egress', 'filter hook postrouting priority -150'),
            ('source_nat', 'nat hook postrouting priority 98')):
        inet.append(f'add chain inet {SHARED_TABLE} {name} {{ type {hook}; policy accept; }}')
    exceptions = []
    mark = f'ct mark set 0xf41 meta mark set {BYPASS_MARK}'
    for idx, (src, srcnet, link) in enumerate(segments):
        mac = link['address']
        chain = f'lan{idx}'
        netdev.append(f'add chain netdev {SHARED_TABLE} {chain} {{ type filter hook ingress device "{src}" priority -510; policy accept; }}')
        ingress = f'add rule netdev {SHARED_TABLE} {chain}'
        unicast = f'{srcnet.network_address + 1}-{srcnet.broadcast_address - 1}'
        # Restore the route mark while the packet still targets this interface,
        # before reverse SNAT restores the host's original VPN address.
        pre = f'add rule inet {SHARED_TABLE} pre iifname "{src}" meta mark {SHARED_MARK}'
        local = Backend.discovery_config(link)
        hosts = ', '.join(local['inet'])
        inet.append(f'add rule inet {SHARED_TABLE} restore iifname "{src}" meta mark {SHARED_MARK} '
                    f'ip saddr {unicast} ip daddr {{ {hosts} }} ct direction reply ct status snat ct mark 0xf41 {mark}')
        # The first route lookup may already have chosen the tunnel's source.
        inet.extend([
            f'add rule inet {SHARED_TABLE} reply oifname != "lo" ip daddr {unicast} {mark}',
            f'add rule inet {SHARED_TABLE} egress meta iif 0 oifname != {{ "lo", "{src}" }} ip daddr {unicast} meta mark {BYPASS_MARK} counter drop',
            f'add rule inet {SHARED_TABLE} source_nat meta iif 0 oifname "{src}" ip daddr {unicast} ip saddr != {srcnet} ct direction original ct mark 0xf41 masquerade',
        ])
        # Multicast and broadcast stay on the ingress link. Keep the port
        # number out of the match so arbitrary local discovery protocols work.
        for frame in (f'ether daddr ff:ff:ff:ff:ff:ff ip daddr {{ 255.255.255.255, {srcnet.broadcast_address} }}',
                      'ether daddr & ff:ff:ff:80:00:00 == 01:00:5e:00:00:00 ip daddr 224.0.0.0/4'):
            netdev.append(f'{ingress} ip saddr {unicast} {frame} meta mark set {SHARED_MARK}')
        group = f'{{ {srcnet.broadcast_address}, 255.255.255.255, 224.0.0.0/4 }}'
        inet.append(f'{pre} ip saddr {unicast} ip daddr {group} {mark}')
        inet.append(f'add rule inet {SHARED_TABLE} reply oifname "{src}" ip daddr {group} {mark}')
        local6 = local['inet6_prefixes']
        if local6:
            prefixes = ', '.join(local6)
            for frame in (f'ip6 saddr {{ {prefixes} }} ip6 daddr {{ {prefixes} }}',
                          f'ip6 saddr {{ ::, {prefixes} }} ip6 daddr ff00::/8 ether daddr & ff:ff:00:00:00:00 == 33:33:00:00:00:00'):
                netdev.append(f'{ingress} {frame} meta mark set {SHARED_MARK}')
            inet.append(f'{pre} meta nfproto ipv6 {mark}')
            inet.append(f'add rule inet {SHARED_TABLE} reply oifname "{src}" ip6 daddr {{ {prefixes}, ff00::/8 }} {mark}')
        for dst, dstnet, _ in segments:
            target = f'{dstnet.network_address + 1}-{dstnet.broadcast_address - 1}'
            ips = f'ip saddr {unicast} ip daddr {target}'
            ether = '' if src == dst else f'ether daddr {mac} '
            netdev.append(f'{ingress} {ether}{ips} meta mark set {SHARED_MARK}')
            inet.append(f'{pre} {ips} ct status != dnat {mark}')
            path = f'iifname "{src}" {ips} oifname "{dst}"'
            inet.append(f'add rule inet {SHARED_TABLE} forward iifname "{src}" {ips} oifname != "{dst}" counter drop')
            if src != dst:
                if dst in shared_ports:
                    exceptions.append((dst, 'filter_forward', f'{path} meta mark {BYPASS_MARK} counter accept'))
                if src in shared_ports:
                    exceptions.append((src, 'nat_postrouting', f'{path} meta mark {BYPASS_MARK} counter return'))
    return netdev + inet, exceptions


def refresh_shared_lan(backend, ports, upstream=None):
    tables = js(NFT, '-j', 'list', 'tables')['nftables']
    names = {(t['table']['family'], t['table']['name']) for t in tables if 'table' in t}
    old = backend.state.get('shared_lan', {})
    inspect = set(ports) | set(old.get('ports', []))
    nm = {name: js(NFT, '-a', '-j', 'list', 'table', 'ip', name)['nftables']
          for port in inspect if ('ip', name := 'nm-shared-' + interface(port)) in names}
    links = js(IP, '-j', 'address', 'show') if ports else []
    segments = shared_segments(ports, links, nm, upstream)
    commands, own = [], {}
    for family in ('inet', 'netdev'):
        if (family, SHARED_TABLE) in names:
            entries = backend.table_state({'alias': SHARED_OWNER}, family, SHARED_TABLE)
            own[family] = rules_signature(entries)
            commands.append(f'delete table {family} {SHARED_TABLE}')
    actual = []
    first = True
    for name, entries in nm.items():
        seen = set()
        for item in entries:
            rule = item.get('rule', {})
            if not rule:
                continue
            chain = rule['chain']
            if rule.get('comment') == SHARED_OWNER:
                first &= chain not in seen
                actual.append(rule)
                commands.append(f'delete rule ip {name} {chain} handle {int(rule["handle"])}')
            else:
                seen.add(chain)
    wanted = []
    if segments:
        owned_script, exceptions = shared_rules(segments, ports)
        wanted = owned_script + [f'insert rule ip nm-shared-{p} {chain} {expr} comment "{SHARED_OWNER}"'
                                  for p, chain, expr in exceptions]
    if not wanted and not commands:
        if old:
            backend.state.pop('shared_lan', None)
            backend.save()
        return segments
    def signature(rules):
        return rules_signature([{'rule': r} for r in sorted(rules, key=lambda r: (r['table'], r['chain']))])
    digest = hashlib.sha256('\n'.join(wanted).encode()).hexdigest()
    if wanted and first and old.get('digest') == digest and old.get('owned') == own and old.get('rules') == signature(actual):
        return segments
    # Record where to remove our tagged NM exceptions even if interrupted
    # between the atomic nft transaction and reading its normalized signature.
    backend.state['shared_lan'] = {'ports': sorted(inspect)}
    backend.save()
    backend.nft('\n'.join(commands + wanted) + '\n')
    if wanted:
        own = {f: rules_signature(backend.table_state({'alias': SHARED_OWNER}, f, SHARED_TABLE)) for f in ('inet', 'netdev')}
        actual = [item['rule'] for p in ports if 'nm-shared-' + p in nm
                  for item in js(NFT, '-j', 'list', 'table', 'ip', 'nm-shared-' + p)['nftables']
                  if item.get('rule', {}).get('comment') == SHARED_OWNER]
        backend.state['shared_lan'] = dict(ports=ports, digest=digest, owned=own, rules=signature(actual))
    else:
        backend.state.pop('shared_lan', None)
    backend.save()
    return segments


def shared_config(fields):
    if len(fields) not in (2, 4):
        raise ValueError('共享互通配置需要两个共享接口，可附加上游接口和 IPv4 网段')
    ports = [interface(p) for p in fields[:2]]
    upstream = None
    if len(fields) == 4:
        network = ipaddress.IPv4Network(fields[3])
        if network.prefixlen > 30 or not any(network.subnet_of(ipaddress.IPv4Network(p))
                                             for p in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
            raise ValueError('上游必须是指定接口上的私有 IPv4 局域网段')
        upstream = (interface(fields[2]), network)
    if len(set(fields[:3])) != len(fields[:3]):
        raise ValueError('共享接口和上游接口必须各不相同')
    return ports, upstream


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--state-dir', default='/run/nmctl')
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--connect-shares', nargs=2, metavar=('WIFI', 'WIRED'))
    actions.add_argument('--refresh-shares', action='store_true')
    actions.add_argument('--disconnect-shares', action='store_true')
    parser.add_argument('--upstream', nargs=2, metavar=('IFACE', 'CIDR'))
    args = parser.parse_args()
    if args.upstream and not args.connect_shares:
        parser.error('--upstream 需配合 --connect-shares')
    if os.geteuid() != 0:
        raise RuntimeError('namespace 后端需要 root')
    backend = Backend(args.state_dir)
    with backend.lock:
        handle_request(backend, args)


def handle_request(backend, args):
    if args.connect_shares:
        fields = args.connect_shares + (args.upstream or [])
        shared_config(fields)
        SHARED_CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = SHARED_CONFIG.with_suffix('.tmp')
        temp.write_text('\n'.join(fields) + '\n')
        os.replace(temp, SHARED_CONFIG)
    if args.disconnect_shares:
        SHARED_CONFIG.unlink(missing_ok=True)
    shared_action = args.connect_shares or args.refresh_shares or args.disconnect_shares
    req = None if shared_action else json.load(sys.stdin)
    if req and req['action'] in ('service-settings', 'set-service'):
        backend.load_services(req if req['action'] == 'set-service' else None)
        print('{}')
        return
    if req and req['action'] == 'forget':
        validate_device_key(req['key'])
        backend.cleanup(keys=[req['key']])
        print('{}')
        return
    ports, upstream = shared_config(SHARED_CONFIG.read_text().split()) if SHARED_CONFIG.exists() else ([], None)
    if shared_action:
        segments = []
        if ports or backend.state.get('shared_lan'):
            segments = refresh_shared_lan(backend, ports, upstream)
        if args.connect_shares or args.refresh_shares:
            print('当前互通接口：' + ('、'.join(f'{port} {net}' for port, net, _ in segments) or '无'))
        return
    if req['action'] == 'cleanup':
        if backend.state.get('shared_lan'):
            refresh_shared_lan(backend, [])
        backend.cleanup()
        if backend.state.pop('service_settings', None) is not None:
            backend.save()
        changed = []
    elif req['action'] in ('apply', 'reconcile'):
        backend.load_services()
        config = validate(req)
        lan_error = None
        if ports or backend.state.get('shared_lan'):
            try:
                refresh_shared_lan(backend, ports, upstream)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
                lan_error = str(e)
        changed = backend.apply(req, config) if req['action'] == 'apply' else backend.reconcile(config)
        if lan_error:
            backend.errors = {**getattr(backend, 'errors', {}), 'shared-lan': lan_error}
    else:
        raise ValueError('未知 namespace 操作')
    print(json.dumps({'changed': changed, 'errors': getattr(backend, 'errors', {})}))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError) as e:
        print(f'设备 namespace 操作失败：{e}', file=sys.stderr)
        sys.exit(1)
