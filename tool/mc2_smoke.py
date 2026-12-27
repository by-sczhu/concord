"""Run against one standalone executable and ephemeral local fixtures."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

exe = Path(sys.argv[1]).resolve()
assert os.uname().machine == 'aarch64'
print('ARM64', hashlib.sha256(exe.read_bytes()).hexdigest(), exe.stat().st_size)


def cli(*args, ok=True):
    p = subprocess.run([exe, *args], capture_output=True, text=True, timeout=8,
                       stdin=subprocess.DEVNULL)
    print('cli', args, p.returncode, p.stdout[:240], p.stderr[:240])
    assert (p.returncode == 0) == ok
    return p.stdout.strip()


def varint(n):
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + varint(n >> 7)


def field(k, data):
    return varint(k * 8 + 2) + varint(len(data)) + data


def group(code, *nets, reverse=False):
    data = field(1, code.encode())
    for net in nets:
        ip, bits = net.split('/')
        data += field(2, field(1, ipaddress.ip_address(ip).packed) + b'\x10' + varint(int(bits)))
    return field(1, data + (b'\x18\x01' if reverse else b''))


def api(path, method='GET', body=None, expected=200, auth=True):
    headers = {'Authorization': 'Bearer local-test'} if auth else {}
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request('http://127.0.0.1:19090' + path, data, headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            status, text = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read()
    assert status == expected, (method, path, status, text[:160])
    print(method, path, status)
    return text


def ready(proc):
    for _ in range(120):
        assert proc.poll() is None, proc.returncode
        try:
            if json.loads(api('/version'))['meta']:
                return
        except OSError:
            pass
        time.sleep(.1)
    raise AssertionError('controller timeout')


def memory(p):
    info = Path(f'/proc/{p.pid}/status').read_text().splitlines()
    print(' '.join(x for x in info if x.startswith(('Name:', 'VmRSS:', 'VmHWM:', 'Threads:'))))
    assert Path(f'/proc/{p.pid}/comm').read_text().strip() == 'clash'


def dns(tcp):
    query = struct.pack('!6H', 123, 256, 1, 0, 0, 0) + b'\x03www\x07example\x03org\x00\x00\x01\x00\x01'
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect(('127.0.0.1', 19353))
        s.sendall((struct.pack('!H', len(query)) if tcp else b'') + query)
        if tcp:
            assert len(s.recv(2, socket.MSG_WAITALL)) == 2
        response = s.recv(4096)
        assert response[:2] == query[:2] and response[-4:-2] == bytes([198, 18]), response
        print('FakeIP', 'tcp' if tcp else 'udp', socket.inet_ntoa(response[-4:]))


def through_proxy():
    with socket.socket() as listener:
        listener.settimeout(3)
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        listener.listen()
        with socket.create_connection(('127.0.0.1', 18380), timeout=3) as client:
            client.sendall(f'CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n'.encode())
            assert b'200' in client.recv(2048)
            client.sendall(b'test')
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(3)
                assert peer.recv(4) == b'test'
            print('local TCP forwarding via PRIVATE')


with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    home = Path('home')
    ui = home / 'dashboard/zashboard'
    ui.mkdir(parents=True)
    (ui / 'index.html').write_text('static-test')
    (home / 'config.yaml').write_text('do not overwrite')
    source = home / 'input.yaml'
    dat = home / 'GeoIP.dat'
    cn = group('CN', '192.0.2.0/24', '2001:db8::/32')
    dat.write_bytes(cn + group('PRIVATE', '127.0.0.0/8', '::1/128') + group('other', '127.0.0.0/8', reverse=True))
    sites = home / 'GeoSite.dat'
    sites.write_bytes(field(1, field(1, b'CN') + field(2, b'\x08\x03' + field(2, b'test.invalid'))))
    sample = '''mixed-port: 18380
external-controller: 127.0.0.1:19090
secret: local-test
external-ui: dashboard
external-ui-name: zashboard
external-ui-url: https://example.invalid/ui.zip
geodata-mode: true
profile: {store-fake-ip: false, store-selected: false}
dns:
  enable: true
  listen: 127.0.0.1:19353
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: ['127.0.0.1:19354']
proxy-groups:
  - {name: Choice, type: select, proxies: [DIRECT, REJECT]}
rules:
  - GEOSITE,CN,Choice
  - GEOIP,CN,REJECT,no-resolve
  - GEOIP,other,REJECT,no-resolve
  - GEOIP,!PRIVATE,REJECT,no-resolve
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - MATCH,REJECT
'''
    source.write_text(sample)
    source.chmod(0o444)
    args = ['-d', str(home), '-f', str(source)]
    version = cli('--version')
    short = cli('-v').split()
    assert short[0] == 'Concord' and short[1].startswith('v' + version + '-mc2-lowmem.')
    cli('-t', *args)
    Path('invalid.yaml').write_text('rules: ["UNKNOWN-TEST,x,REJECT"]')
    cli('-d', 'home', '-t', '-f', 'invalid.yaml', ok=False)
    cli(*args, '1>/other', '2>&1', '&', ok=False)
    cli(*args, ';', 'ignored', ok=False)
    for launch in (args, args + ['1>/tmp/clash_run.log', '2>&1', '&'], ['run', *args]):
        print('launch', launch)
        with open('runtime.log', 'w+') as log:
            p = subprocess.Popen([exe, *launch], stdout=log, stderr=log, stdin=subprocess.DEVNULL)
            try:
                ready(p)
                memory(p)
                api('/version', expected=401, auth=False)
                api('/restart', 'POST', expected=401, auth=False)
                assert b'static-test' in api('/ui/zashboard/', auth=False)
                for route in ('/configs', '/rules', '/providers/proxies', '/providers/rules', '/connections'):
                    json.loads(api(route))
                groups = json.loads(api('/proxies'))['proxies']
                assert groups['Choice']['type'] == 'Selector'
                api('/proxies/Choice', 'PUT', {'name': 'REJECT'}, 204)
                assert json.loads(api('/proxies/Choice'))['now'] == 'REJECT'
                api('/upgrade', 'POST', expected=403)
                api('/configs', 'PATCH', {'mode': 'rule'}, 204)
                dns(False)
                dns(True)
                through_proxy()
                if launch == args:
                    api('/configs?force=true', 'PUT', {}, 204)
                    p.send_signal(signal.SIGHUP)
                    time.sleep(.7)
                    ready(p)
                    api('/restart', 'POST', expected=204)
                    for _ in range(90):
                        if Path('runtime.log').read_text().count('[INFO] started') >= 2:
                            break
                        time.sleep(.1)
                    else:
                        raise AssertionError('restart not observed')
                    ready(p)
                    through_proxy()
                assert source.read_text() == sample
                assert (home / 'config.yaml').read_text() == 'do not overwrite'
                assert not (home / 'Country.mmdb').exists()
                memory(p)
            finally:
                if p.poll() is None:
                    p.send_signal(signal.SIGINT if launch[0] == 'run' else signal.SIGTERM)
                try:
                    p.wait(8)
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.wait()
                    print(Path('runtime.log').read_text()[-1800:])
            assert p.returncode == 0, p.returncode
    dat.write_bytes(b'invalid')
    cli(*args, ok=False)
    dat.write_bytes(cn)
    cli(*args, ok=False)
    print('PASS ARM64 MC2 lifecycle')
