#!/usr/bin/env python3
"""Exercise the two real ZIPs in disposable Wine, never a user's Windows profile.

Requires X11 (Xvfb works), Wine with x86/x64 support, OpenSSL, curl, xdotool and
an amd64 Windows build of ./tests/windriver. The fixture binds loopback only.
"""
import argparse
import base64
import http.server
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess as sp
import tempfile
import threading
import time
import urllib.parse
import zipfile

MARKER = b"ZXray HTTPS through authorized loopback fixture\n"
ID = "67ba8c47-8e4a-4a56-9c9b-e6c94a94d14e"


def until(fn, desc, timeout=15):
    start = time.monotonic()
    while True:
        if result := fn():
            return result
        if time.monotonic() - start > timeout:
            raise AssertionError(f"timed out: {desc}")
        time.sleep(0.1)


def port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            return True
    except OSError:
        return False


def run(args, **kw):
    return sp.run(args, check=True, timeout=kw.pop('timeout',20), **kw)


def available_ports():
    with socket.socket() as a, socket.socket() as b:
        for s in [a, b]:
            s.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


def win_path(path):
    return "Z:" + str(path.resolve()).replace("/", "\\")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--wine", default="wine64-stable")
    p.add_argument("--driver", type=Path, required=True)
    p.add_argument("--xray", type=Path, required=True)
    p.add_argument("--packages", type=Path, required=True)
    p.add_argument("--focused", action="store_true", help="limit Wine testing to import, proxied HTTPS, and crash recovery")
    p.add_argument("--repair-preflight", action="store_true", help="also exercise UAC IPC and no-op recovery in the disposable prefix")
    p.add_argument("--screens", type=Path, help="write evidence screenshots (requires Pillow)")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="zxray-wine-") as temp:
        work = Path(temp)
        env = dict(os.environ, WINEPREFIX=str(work / "wine"), WINEDEBUG="-all",
                   WINEDLLOVERRIDES="mscoree,mshtml=")
        wine = [args.wine]
        run(wine + ["wineboot", "-u"], env=env, timeout=80)
        run(wine + ["reg", "add", "HKCU\\Software\\Wine", "/v", "Version", "/t", "REG_SZ", "/d", "win7", "/f"], env=env)
        run(wine + ["cmd", "/c", "ver"], env=env)
        def drive(*argv, optional=False):
            r = sp.run(wine + [str(args.driver.resolve()), *map(str, argv)], capture_output=True,
                       text=True, env=env, timeout=7)
            if r.returncode == 3 and optional:
                return None
            r.check_returncode()
            return r.stdout

        try:
            fixture(args, work, env, wine, drive)
        finally:
            sp.run(wine + ["wineboot", "-k"], env=env, timeout=15, check=False)


def fixture(args, work, env, wine, drive):
    cert, key, der = [work / n for n in ('root.pem', 'key.pem', 'root.der')]
    run(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
         '-subj', '/CN=ZXray Local Test Root', '-addext', 'subjectAltName=IP:127.0.0.1',
         '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', str(key), '-out', str(cert)], stderr=sp.DEVNULL)
    run(['openssl', 'x509', '-in', str(cert), '-outform', 'der', '-out', str(der)])
    drive('trust-fixture-ca', win_path(der))
    # The test starts with non-default WinINet proxy/PAC data, then compares every field.
    drive('set-proxy-fixture')
    prior = json.loads(drive('proxy'))
    assert prior[0] == 3 and prior[1] == '127.0.0.1:9', prior
    remote, legacy = available_ports()
    keys = run([args.xray.resolve(), 'mlkem768'], capture_output=True, text=True).stdout
    seed, client = [re.search(rf'^{kind}:\s*(\S+)$', keys, re.M | re.I).group(1) for kind in ('Seed','Client')]
    def share(port, mode, name):
        query = urllib.parse.urlencode(dict(type='tcp', encryption=mode))
        return f'vless://{ID}@127.0.0.1:{port}?{query}#{name}'
    encrypted = share(remote, 'mlkem768x25519plus.native.1rtt.' + client, 'ML-KEM')
    updated = share(remote, 'mlkem768x25519plus.native.0rtt.' + client, 'Subscription-v2')
    old = share(legacy, 'none', 'Legacy')
    sub = [encrypted]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = base64.b64encode(sub[0].encode()) if self.path == '/sub' else MARKER
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_):
            pass

    def inbound(port, decryption):
        return dict(listen='127.0.0.1', port=port, protocol='vless',
                    settings=dict(decryption=decryption, clients=[dict(id=ID)]))
    server_cfg = dict(log=dict(loglevel='warning'),
                      inbounds=[inbound(remote, 'mlkem768x25519plus.native.120s.' + seed), inbound(legacy, 'none')])
    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler) as tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        threading.Thread(target=tls.serve_forever, daemon=True).start()
        origin = f'https://127.0.0.1:{tls.server_port}'
        # Keep Xray's default private-target denial except for the test HTTPS socket.
        server_cfg['outbounds'] = [dict(protocol='freedom', settings=dict(finalRules=[
            dict(action='allow', network='tcp', ip=['127.0.0.1/32'], port=tls.server_port)
        ]))]
        with sp.Popen([args.xray.resolve(), 'run', '-format', 'json', '-c', 'stdin:'], stdin=sp.PIPE,
                      stdout=sp.DEVNULL, stderr=sp.DEVNULL) as server:
            server.stdin.write(json.dumps(server_cfg).encode()); server.stdin.close()
            try:
                until(lambda: port_open(remote) and port_open(legacy), 'test VLESS server')
                for arch in ['x64', 'x86']:
                    sub[0] = encrypted
                    smoke_arch(args, arch, work, env, wine, drive, prior, origin, cert, encrypted, updated, old, sub)
            finally:
                server.terminate()
                server.wait(timeout=5)
                tls.shutdown()


def smoke_arch(args, arch, work, env, wine, drive, prior, origin, cert, encrypted, updated, old, sub):
    dest = work / arch
    with zipfile.ZipFile(args.packages / f'ZXray-Win7-{arch}-tun-candidate.zip') as z:
        z.extractall(dest)
    exe = dest / 'ZXray.exe'
    drive_file = dest / 'legacy.txt'
    drive_file.write_text(old)

    def count(n):
        return until(lambda: drive('count',104) == str(n), f'{n} visible rows')
    def clipboard(uri):
        drive('click',106)
        until(lambda: drive('clipboard') == uri, 'exact clipboard export')
    def connect(from_port=None):
        drive('click',108)
        def active():
            m = re.search(r'127\.0\.0\.1:(\d+)', drive('text',114))
            return m and int(m.group(1)) != from_port and int(m.group(1))
        port = until(active, 'local proxy shown')
        until(lambda: json.loads(drive('proxy'))[1] == f'127.0.0.1:{port}', 'WinINet lease active')
        return port
    def transfer(port, scheme):
        data = run(['curl', '-fsS', '--max-time', '8', '--cacert', str(cert), '--noproxy', '',
                    '--proxy', f'{scheme}://127.0.0.1:{port}', origin], capture_output=True).stdout
        assert data == MARKER, data
    def check_released(port):
        until(lambda: not port_open(port), 'owned core terminated')
        observed = until(lambda: json.loads(drive('proxy')) == prior, 'exact WinINet snapshot restored')
        assert observed
    def screenshot():
        if args.screens:
            from PIL import ImageGrab
            args.screens.mkdir(parents=True,exist_ok=True)
            ImageGrab.grab(xdisplay=os.environ['DISPLAY']).save(args.screens / f'wine-{arch}.png')

    with sp.Popen(wine + [str(exe)], env=env) as gui:
        try:
            until(lambda: drive('show',optional=True) is not None, 'GUI window started')
            count(0)
            assert drive('checked',116) == '0' and drive('checked',110) == '1', 'System Proxy must remain the default'
            drive('type',112,encrypted);drive('click',100);count(1)
            if args.focused:
                port=connect()
                assert drive('enabled',116) == '0', 'cannot change the mode while connected'
                transfer(port,'http');transfer(port,'socks5h')
                screenshot()
                drive('crash');gui.wait(timeout=10)
                check_released(port)
                print(f'{arch}: default GUI import, HTTPS via HTTP/SOCKS5 and WinINet restoration after crash OK',flush=True)
                check_tun_without_driver(exe, dest, env, wine, drive, prior)
                if args.repair_preflight:
                    check_tun_repair(exe, arch, env, wine, drive, prior)
                return
            clipboard(encrypted)
            drive('click',105)
            until(lambda: drive('text',112) == encrypted, 'edit field shows exact share URI')
            edited = encrypted.rsplit('#',1)[0] + '#Edited'
            drive('type',112,edited);drive('click',100);count(1);clipboard(edited)
            drive('click',101);count(2)
            drive('click',102)
            h = run(['xdotool', 'search', '--sync', '--onlyvisible', '--name', '^Open$'], capture_output=True, text=True).stdout.splitlines()[0]
            run(['xdotool', 'windowfocus', h, 'key', 'alt+n', 'ctrl+a'])
            run(['xdotool', 'type', '--clearmodifiers', win_path(drive_file)])
            run(['xdotool', 'key', 'Return']);count(3)
            drive('type',112,origin+'/sub');drive('click',100);count(4)
            clipboard(encrypted)
            sub[0]=updated;drive('click',103)
            until(lambda: '1 به‌روز شد' in drive('text',115), 'subscription refresh')
            drive('select',104,3);clipboard(updated)
            sub[0]='not valid';drive('click',103)
            until(lambda: '1 ناموفق' in drive('text',115), 'subscription failure preserves previous rows')
            clipboard(updated)
            port=connect()
            transfer(port,'http');transfer(port,'socks5h')
            drive('type',113,origin);drive('click',111)
            until(lambda: 'HTTP 200' in drive('text',115), 'GUI HTTPS latency test')
            screenshot()
            drive('select',104,2)
            new_port=connect(port)
            until(lambda: not port_open(port), 'old core stops on switch')
            transfer(new_port,'http')
            drive('click',109);check_released(new_port)
            last=connect();transfer(last,'socks5h')
            drive('close');assert gui.wait(timeout=10)==0
            check_released(last)
            print(f'{arch}: GUI file/clipboard/edit/export, HTTPS subscription+refresh, HTTPS via HTTP/SOCKS5, latency, switch, disconnect, normal restore OK',flush=True)
        finally:
            if gui.poll() is None:
                gui.kill()
    with sp.Popen(wine + [str(exe)], env=env) as gui:
        try:
            until(lambda: drive('show',optional=True) is not None, 'restart')
            count(4);drive('select',104,3);clipboard(updated)
            port=connect();transfer(port,'http')
            drive('crash');gui.wait(timeout=10)
            check_released(port)
            print(f'{arch}: saved encryption round-trip after restart; force termination restored prior flags/server/bypass/PAC and closed listener',flush=True)
        finally:
            if gui.poll() is None:
                gui.kill()


def check_tun_without_driver(exe, dest, env, wine, drive, prior):
    driver = dest / 'wintun.dll'
    parked = driver.with_suffix('.dll.test-parked')
    driver.rename(parked)
    try:
        with sp.Popen(wine + [str(exe)], env=env) as gui:
            try:
                until(lambda: drive('show',optional=True) is not None, 'GUI relaunch for TUN preflight')
                until(lambda: drive('count',104) == '1', 'saved profile still available')
                drive('click',116)
                until(lambda: drive('checked',116) == '1' and drive('enabled',110) == '0' and
                      drive('checked',110) == '0', 'TUN selected independently')
                drive('click',116)
                until(lambda: drive('checked',116) == '0' and drive('checked',110) == '1', 'System Proxy preference restored')
                drive('click',116)
                until(lambda: drive('checked',116) == '1', 'TUN reselected')
                drive('click',108)
                until(lambda: 'TUN فعال نشد' in drive('text',114), 'missing driver reported without fallback')
                assert json.loads(drive('proxy')) == prior, 'TUN failure changed System Proxy'
                print(f'{dest.name}: TUN opt-in, missing-driver failure and no System Proxy fallback OK',flush=True)
            finally:
                if gui.poll() is None:
                    drive('crash')
    finally:
        parked.rename(driver)


def check_tun_repair(exe, arch, env, wine, drive, prior):
    with sp.Popen(wine + [str(exe)], env=env) as gui:
        try:
            until(lambda: drive('show',optional=True) is not None, 'GUI relaunch for repair')
            drive('click',117)
            try:
                until(lambda: 'بررسی بازیابی TUN کامل شد' in drive('text',115), 'repair worker completed')
            except AssertionError as err:
                raise AssertionError(drive('text',115)) from err
            assert json.loads(drive('proxy')) == prior, 'repair without journal changed System Proxy'
            drive('close')
            assert gui.wait(timeout=10) == 0
            print(f'{arch}: elevated TUN repair round-trip with no journal OK',flush=True)
        finally:
            if gui.poll() is None:
                drive('crash')


if __name__ == '__main__':
    main()
