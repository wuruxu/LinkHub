#!/usr/bin/python3
"""Refresh the IPv4 ranges for Google services, excluding Google Cloud customers."""
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import urllib.request


def networks(feed):
    result = list(ipaddress.collapse_addresses(
        ipaddress.IPv4Network(row['ipv4Prefix']) for row in feed['prefixes'] if 'ipv4Prefix' in row))
    if not result or any(net.prefixlen < 8 or not net.is_global for net in result):
        raise ValueError('Invalid Google IPv4 feed')
    return result


def service_ranges(google, cloud):
    included = networks(google)
    for excluded in networks(cloud):
        remaining = []
        for net in included:
            if net.subnet_of(excluded):
                continue
            if excluded.subnet_of(net):
                remaining.extend(net.address_exclude(excluded))
            else:
                remaining.append(net)
        included = remaining
    if not included:
        raise ValueError('Empty Google service range list')
    return sorted(included)


def update(dest=Path('/var/lib/nmctl/google-ipv4.txt')):
    feeds = []
    for name in ('goog', 'cloud'):
        with urllib.request.urlopen(f'https://www.gstatic.com/ipranges/{name}.json', timeout=25) as response:
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                raise ValueError('Oversized Google address feed')
            feeds.append(json.loads(data))
    ranges = service_ranges(*feeds)
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=dest.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(''.join(f'{net}\n' for net in ranges))
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)


if __name__ == '__main__':
    update()
