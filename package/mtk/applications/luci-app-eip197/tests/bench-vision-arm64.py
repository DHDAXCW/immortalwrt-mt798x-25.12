#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated ARM64 Vision simulation. Requires unshare -Ur, qemu-user and OpenSSL."""
import argparse
import csv
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

HOST = '127.0.0.1'
EMU = 'qemu-aarch64-static'
FIELDS = 'go_rx go_tx kernel_rx kernel_tx direct_rx direct_tx fail_rx fail_tx'.split()


def digest(sock, size):
    result = hashlib.sha256()
    while size:
        data = sock.recv(min(65536, size))
        if not data:
            raise EOFError('short read')
        result.update(data)
        size -= len(data)
    return result.digest()


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(30)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if s.recv(1, socket.MSG_PEEK) == b'\x16':
            s = self.server.ctx.wrap_socket(s, server_side=True)
        with s:
            while op := s.recv(1):
                if op == b'U':
                    s.sendall(digest(s, len(self.server.block)))
                elif op == b'D':
                    s.sendall(self.server.block)
                else:
                    raise ValueError('bad command')


class Handshake(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            with self.server.ctx.wrap_socket(self.request, server_side=True) as s:
                s.recv(1)
        except OSError:
            pass  # The local REALITY server only needs the handshake.


def config(tmp, core, peer, handshake):
    keys = subprocess.check_output([EMU, core, 'generate', 'reality-keypair'], text=True)
    private, public = [line.split(':', 1)[1].strip() for line in keys.splitlines() if ':' in line]
    short = secrets.token_hex(8)
    ins, outs, rules, ports = [], [], [], {}
    with ExitStack() as stack:
        def port():
            sock = stack.enter_context(socket.socket())
            sock.bind((HOST, 0))
            return sock.getsockname()[1]

        for kind in ('tls', 'utls', 'reality'):
            user = dict(uuid=str(uuid.uuid4()), flow='xtls-rprx-vision')
            server, ports[kind] = port(), port()
            inbound = dict(enabled=True, min_version='1.3')
            client = dict(inbound, server_name='localhost')
            if kind != 'tls':
                client['utls'] = dict(enabled=True, fingerprint='chrome')
            if kind == 'reality':
                inbound['server_name'] = 'localhost'
                inbound['reality'] = dict(enabled=True, private_key=private, short_id=[short],
                                          handshake=dict(server=HOST, server_port=handshake))
                client['reality'] = dict(enabled=True, public_key=public, short_id=short)
            else:
                inbound.update(certificate_path='cert.pem', key_path='key.pem')
                client.update(certificate_path='cert.pem')
            tag = 'local-' + kind
            ins.append(dict(type='direct', tag=tag, listen=HOST, listen_port=ports[kind],
                            override_address=HOST, override_port=peer))
            ins.append(dict(type='vless', tag='server-' + kind, listen=HOST, listen_port=server,
                            tls=inbound, users=[user]))
            outs.append(dict(type='vless', tag=kind, server=HOST, server_port=server,
                             detour='direct', tls=client, **user))
            rules.append(dict(inbound=tag, action='route', outbound=kind))
        outs.append(dict(type='direct', tag='direct', connect_timeout='6s'))
        cfg = dict(inbounds=ins, outbounds=outs, route=dict(rules=rules, final='direct'),
                   log=dict(level='debug'))
        (tmp / 'config.json').write_text(json.dumps(cfg))
    return ports


def run(tmp, args):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', 'key.pem', '-out', 'cert.pem'], cwd=tmp, check=True,
                   stderr=subprocess.PIPE)
    client = ssl.create_default_context(cafile=str(tmp / 'cert.pem'))
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp / 'cert.pem', tmp / 'key.pem')
    server.set_alpn_protocols(['h2', 'http/1.1'])
    block = os.urandom(1 << 20)
    expected = hashlib.sha256(block).digest()
    runtime = tmp / 'prefix/var/run'
    runtime.mkdir(parents=True)
    stats = runtime / 'mtk-vision-stats'
    policy = runtime / 'mtk-vision-mode'
    stats.write_bytes(bytes(64))
    policy.write_text('off\n')
    stats.chmod(0o600)
    policy.chmod(0o644)

    def snapshot():
        return struct.unpack('<8Q', stats.read_bytes())

    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow('round mode outer inner streams direction bytes seconds Mbps cpu_s_per_GB sha256'.split() + FIELDS)
    with ExitStack() as stack:
        def start(cls):
            obj = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), cls))
            obj.ctx, obj.block = server, block
            threading.Thread(target=obj.serve_forever, daemon=True).start()
            stack.callback(obj.shutdown)
            return obj.server_address[1]

        ports = config(tmp, args.core, start(Target), start(Handshake))
        log = tmp / 'run.log'
        out = stack.enter_context(log.open('w'))
        proc = subprocess.Popen([EMU, '-L', str(tmp / 'prefix'), args.core, 'run', '-c', 'config.json'],
                                cwd=tmp, stdout=out, stderr=out, env=dict(os.environ, GOMAXPROCS='4'))
        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError('core exited')
                if 'sing-box started' in log.read_text():
                    break
                time.sleep(.1)
            else:
                raise TimeoutError('startup')
            clock = ctypes.c_int()
            rc = ctypes.CDLL(None).clock_getcpuclockid(proc.pid, ctypes.byref(clock))
            if rc:
                raise OSError(rc, os.strerror(rc))

            def order(seq):
                return seq if args.round == 1 else list(reversed(seq))

            for mode in order(('off', 'rx', 'both')):
                policy.write_text(mode + '\n')
                failed = snapshot()[6]
                for kind in order(ports):
                    for inner in order(('plain', 'https')):
                        for streams in order((1, 4)):
                            attempts = snapshot()[6]
                            with ExitStack() as conns:
                                socks = []
                                for _ in range(streams):
                                    s = conns.enter_context(socket.create_connection((HOST, ports[kind]), timeout=30))
                                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                                    if inner == 'https':
                                        s = conns.enter_context(client.wrap_socket(s, server_hostname='localhost'))
                                    socks.append(s)
                                pool = conns.enter_context(ThreadPoolExecutor(max_workers=streams))

                                def transfer(sock):
                                    sock.sendall(direction.encode())
                                    if direction == 'U':
                                        sock.sendall(block)
                                        data = bytearray()
                                        while len(data) < 32:
                                            part = sock.recv(32 - len(data))
                                            if not part:
                                                raise EOFError('missing hash')
                                            data.extend(part)
                                    else:
                                        data = digest(sock, len(block))
                                    if data != expected:
                                        raise ValueError('digest mismatch')

                                for direction in 'UD':
                                    list(pool.map(transfer, socks))
                                if inner == 'https' and snapshot()[6] != attempts:
                                    raise ValueError('unexpected outer handoff on direct flow')
                                if inner == 'plain' and mode != 'off' and snapshot()[6] == attempts:
                                    raise ValueError('missing outer handoff attempt')
                                for direction in order('UD'):
                                    before = snapshot()
                                    cpu = time.clock_gettime(clock.value)
                                    t = time.perf_counter()
                                    for _ in range(args.repeats):
                                        list(pool.map(transfer, socks))
                                    dt = time.perf_counter() - t
                                    cpu = time.clock_gettime(clock.value) - cpu
                                    size = len(block) * args.repeats * streams
                                    delta = [a-b for a, b in zip(snapshot(), before)]
                                    writer.writerow([args.round, mode, kind, inner, streams, direction, size,
                                                     round(dt, 6), round(size*8/dt/1e6, 3),
                                                     round(cpu*1e9/size, 3), 'OK', *delta])
                                    sys.stdout.flush()
                                    idx = int(direction == 'U')
                                    if any(delta[2:4]) or (inner == 'https' and (any(delta[:2]) or delta[4+idx] < size)) or (
                                            inner == 'plain' and (any(delta[4:6]) or delta[idx] < size)):
                                        raise ValueError('path mismatch on simulation host')
                print(mode, 'cumulative', snapshot(), file=sys.stderr)
                if (snapshot()[6] > failed) != (mode != 'off'):
                    raise ValueError('unexpected fallback counter')
        except Exception:
            time.sleep(.2)
            print(log.read_text()[-1500:], file=sys.stderr)
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=lambda x: str(Path(x).resolve()))
    parser.add_argument('--round', type=int, required=True, choices=(1, 2))
    parser.add_argument('--repeats', type=int, default=4, choices=range(1, 65))
    args = parser.parse_args()
    if os.getuid() != 0 or Path('/proc/self/uid_map').read_text().split()[1] == '0':
        parser.error('run with unshare -Ur as a regular user')
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), args)
