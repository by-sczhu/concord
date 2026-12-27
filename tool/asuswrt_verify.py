"""Verify the AsusWrt lowmem client binary on native ARM64 or qemu-user ARMv7."""
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

exe = Path(sys.argv[1]).resolve()
arch = sys.argv[2]
qemu = sys.argv[3] if len(sys.argv) > 3 else None
runner = ([qemu, str(exe)] if qemu else [str(exe)])
timeout = 20 if qemu else 8

digest = hashlib.sha256(exe.read_bytes()).hexdigest()
print(f'VERIFY arch={arch} exe={exe} sha256={digest} '
      f'size={exe.stat().st_size} runner={runner}')


def cli(*args, ok=True):
    p = subprocess.run([*runner, *args], capture_output=True, text=True,
                       timeout=timeout * 2, stdin=subprocess.DEVNULL)
    assert (p.returncode == 0) == ok, (args, p.returncode, p.stdout[:300], p.stderr[:300])
    print('cli', args, p.returncode, p.stdout.strip()[:120], p.stderr.strip()[:160])
    return p.stdout.strip(), p.stderr.strip()


def api(path, method='GET', body=None, expected=200, auth=True):
    headers = {'Authorization': 'Bearer local-test'} if auth else {}
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request('http://127.0.0.1:19090' + path, data, headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, text = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode()
    if expected is not None:
        assert status == expected, (method, path, status, text[:200])
    print('api', method, path, status)
    return status, text


measurements = sqlite3.connect(':memory:')
measurements.execute('''CREATE TABLE IF NOT EXISTS memory (
    arch TEXT, runner TEXT, sha256 TEXT, phase TEXT, rss_kib INTEGER,
    hwm_kib INTEGER, threads INTEGER, PRIMARY KEY (arch, sha256, phase))''')
report = Path('memory.sql').resolve()


def memory(proc, phase):
    status = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
    fields = {line.split(':')[0]: int(line.split()[1]) for line in status
              if line.startswith(('VmRSS:', 'VmHWM:', 'Threads:'))}
    print('memory', phase, fields)
    measurements.execute('INSERT INTO memory VALUES (?, ?, ?, ?, ?, ?, ?)',
                         (arch, qemu or 'native', digest, phase, fields['VmRSS'],
                          fields['VmHWM'], fields['Threads']))
    measurements.commit()
    report.write_text('\n'.join(measurements.iterdump()) + '\n')


class Capture:
    def __init__(self, udp=False):
        self.udp = udp
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(timeout)
        if not udp:
            self.sock.listen(4)
        self.port = self.sock.getsockname()[1]

    def read(self):
        if self.udp:
            data, _ = self.sock.recvfrom(4096)
        else:
            conn, _ = self.sock.accept()
            with conn:
                conn.settimeout(timeout)
                data = conn.recv(4096)
        return data

    def close(self):
        self.sock.close()


version, _ = cli('--version')
short, _ = cli('-v')
assert short.startswith('Concord v' + version + '-mc2-lowmem.'), short

protocols = [
    ('ss', 'Shadowsocks', False, 'cipher: aes-256-gcm, password: secret'),
    ('vmess', 'Vmess', False, 'uuid: 6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11, alterId: 0, cipher: auto'),
    ('vless', 'Vless', False, 'uuid: 6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11'),
    ('trojan', 'Trojan', False, 'password: secret, sni: localhost, skip-cert-verify: true'),
    ('hysteria2', 'Hysteria2', True, 'password: secret, sni: localhost, skip-cert-verify: true'),
    ('tuic', 'Tuic', True, 'uuid: 6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11, password: secret, '
                           'sni: localhost, skip-cert-verify: true, alpn: [h3]'),
    ('anytls', 'AnyTLS', False, 'password: secret, sni: localhost, skip-cert-verify: true'),
    ('mieru', 'Mieru', False, 'transport: TCP, username: u, password: p'),
]

captures = {name: Capture(udp) for name, _, udp, _ in protocols}
try:
    proxy_lines = []
    names = []
    for name, _, _, opts in protocols:
        node = f'p-{name}'
        names.append(node)
        proxy_lines.append(f'  - {{name: {node}, type: {name}, server: 127.0.0.1, '
                           f'port: {captures[name].port}, {opts}}}')
    config = '\n'.join([
        'mixed-port: 18380',
        'external-controller: 127.0.0.1:19090',
        'secret: local-test',
        'profile: {store-fake-ip: false, store-selected: false}',
        'dns: {enable: false}',
        'proxies:',
        *proxy_lines,
        'proxy-groups:',
        '  - {name: Select, type: select, proxies: [DIRECT, ' + ', '.join(names) + ']}',
        'rules:',
        '  - MATCH,Select',
        '',
    ])

    with tempfile.TemporaryDirectory() as temp:
        os.chdir(temp)
        home = Path('home')
        home.mkdir()
        sample = home / 'config.yaml'
        sample.write_text(config)
        cli('-t', '-d', str(home), '-f', str(sample))

        for label, extra in [
            ('listeners', 'listeners:\n  - {name: srv, type: vmess, port: 1443, '
                          'users: [{uuid: 6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11}]}\n'),
            ('tunnels', "tunnels: ['tcp,127.0.0.1:1444,127.0.0.1:53']\n"),
            ('ss-config', "ss-config: 'ss://aes-128-gcm:password@127.0.0.1:8388'\n"),
            ('vmess-config', "vmess-config: 'vmess://1:6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11@127.0.0.1:8389'\n"),
            ('tuic-server', 'tuic-server: {enable: true, listen: 127.0.0.1:1445, '
                            'users: {6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11: pw}}\n'),
            ('tun', 'tun: {enable: true}\n'),
        ]:
            bad = home / f'reject-{label}.yaml'
            bad.write_text(config + extra)
            out, err = cli('-t', '-d', str(home), '-f', str(bad), ok=False)
            err = out + err
            assert 'disabled in this build' in err, (label, err)
            print('REJECT', label, err.strip()[:160])
        wg = home / 'reject-wireguard.yaml'
        wg.write_text(config.replace('proxies:\n', 'proxies:\n'
                                     '  - {name: wg, type: wireguard, server: 127.0.0.1, port: 1446, '
                                     'private-key: x, public-key: y, ip: 10.0.0.2/32}\n', 1))
        out, err = cli('-t', '-d', str(home), '-f', str(wg), ok=False)
        err = out + err
        assert 'disabled in this build' in err, err
        print('REJECT wireguard', err.strip()[:160])

        with open('runtime.log', 'w+') as log:
            p = subprocess.Popen([*runner, '-d', str(home), '-f', str(sample)],
                                 stdout=log, stderr=log, stdin=subprocess.DEVNULL)
            try:
                for _ in range(150):
                    assert p.poll() is None, (p.returncode, Path('runtime.log').read_text()[-1500:])
                    try:
                        if json.loads(api('/version')[1])['meta']:
                            break
                    except (OSError, ValueError, AssertionError):
                        pass
                    time.sleep(.1)
                else:
                    raise AssertionError('controller timeout')
                memory(p, 'ready')
                api('/version', expected=401, auth=False)

                views = json.loads(api('/proxies')[1])['proxies']
                for name, wire, _, _ in protocols:
                    assert views[f'p-{name}']['type'] == wire, (name, views[f'p-{name}'])
                print('PROXIES', ','.join(f'{n}={w}' for n, w, _, _ in protocols))

                for name, wire, udp, _ in protocols:
                    api('/proxies/Select', 'PUT', {'name': f'p-{name}'}, 204)
                    with socket.create_connection(('127.0.0.1', 18380), timeout=timeout) as client:
                        client.sendall(b'CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n')
                        client.sendall(b'local verification')
                        data = captures[name].read()
                    assert data, name
                    print('PROTOCOL', name, wire, 'udp' if udp else 'tcp', len(data), data[:20].hex())
                    captures[name].close()

                status, text = api('/configs', 'PATCH', {'tun': {'enable': True}}, expected=None)
                assert 400 <= status < 500 and 'disabled in this build' in text, (status, text)
                assert not json.loads(api('/configs')[1])['tun']['enable']
                print('REJECT PATCH /configs tun:enable ->', status, text.strip()[:160])
                memory(p, 'after_probes')
            finally:
                p.terminate()
                try:
                    p.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                print('runtime.log tail:', Path('runtime.log').read_text()[-900:])
finally:
    for c in captures.values():
        c.close()

print('PASS', arch)
