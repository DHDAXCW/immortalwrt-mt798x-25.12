#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Loopback benchmark for an ARM64 sing-box under qemu-user, without a router."""
import argparse
import csv
import math
import ctypes
import hashlib
import os
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import json
import runpy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

HOST = '127.0.0.1'
KINDS = ('tcp', 'ws', 'grpc')


def receive(sock, size):
    buf = bytearray()
    while len(buf) < size:
        data = sock.recv(min(size - len(buf), 65536))
        if not data:
            raise EOFError('short transfer')
        buf.extend(data)
    return buf


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(60)
        payload = self.server.payload
        sock.sendall(b'R')
        while op := sock.recv(1):
            if op == b'P':
                sock.sendall(b'P')
            elif op == b'U':
                digest = hashlib.sha256(receive(sock, len(payload))).digest()
                sock.sendall(digest)
            elif op == b'D':
                sock.sendall(payload)
            else:
                raise ValueError('unknown transfer')


def config(tmp):
    inbound, outbound, rules, ports = [], [], [], {}
    with ExitStack() as resources:
        def port():
            s = resources.enter_context(socket.socket())
            s.bind((HOST, 0))
            return s.getsockname()[1]

        for kind in KINDS:
            server, ports[kind] = port(), port()
            key = secrets.token_hex(20)
            tag = 'in-' + kind
            tls = dict(enabled=True, min_version='1.3', certificate_path='cert.pem')
            transport = {}
            if kind == 'grpc':
                transport = dict(transport=dict(type='grpc', service_name='test'))
            if kind == 'ws':
                transport = dict(transport=dict(type='ws', path='/test'))
            inbound.append(dict(type='socks', tag=tag, listen=HOST, listen_port=ports[kind]))
            inbound.append(dict(type='trojan', tag='srv-' + kind, listen=HOST, listen_port=server,
                                users=[dict(password=key)], tls=dict(tls, key_path='key.pem'), **transport))
            if kind == 'ws':
                # PassWall emits this name even with no Early Data.
                transport = dict(transport=dict(type='ws', path='/test',
                                                early_data_header_name='Sec-WebSocket-Protocol'))
            outbound.append(dict(type='trojan', tag=kind, server=HOST, server_port=server,
                                 detour='direct', password=key, tls=dict(tls, server_name='localhost'),
                                 **transport))
            rules.append(dict(inbound=tag, action='route', outbound=kind))
        outbound.append(dict(type='direct', tag='direct', connect_timeout='6s'))
        cfg = dict(inbounds=inbound, outbounds=outbound, log=dict(level='debug'),
                   route=dict(rules=rules, final='direct'))
        (tmp / 'config.json').write_text(json.dumps(cfg))
    return ports


def connect(resources, port, dest):
    sock = resources.enter_context(socket.create_connection((HOST, port), timeout=60))
    sock.sendall(b'\x05\x01\x00')
    if receive(sock, 2) != b'\x05\x00':
        raise RuntimeError('SOCKS handshake')
    sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(HOST) + dest.to_bytes(2, 'big'))
    reply = receive(sock, 4)
    if reply[1] or reply[3] not in (1, 4):
        raise RuntimeError('SOCKS connect')
    receive(sock, 6 if reply[3] == 1 else 18)
    if receive(sock, 1) != b'R':
        raise RuntimeError('missing ready signal')
    return sock


def probe(sock, stop):
    samples = []
    while not stop.is_set():
        start = time.perf_counter()
        sock.sendall(b'P')
        if receive(sock, 1) != b'P':
            raise ValueError('probe mismatch')
        samples.append(1000 * (time.perf_counter() - start))
        stop.wait(.02)
    return sorted(samples)


def measure(peer, ports, mode, clock, args, writer):
    payload = peer.payload
    expected = hashlib.sha256(payload).digest()
    for kind in (KINDS if args.round == 1 else reversed(KINDS)):
        for streams in (1, 4):
            with ExitStack() as resources:
                sockets = [connect(resources, ports[kind], peer.server_address[1]) for _ in range(streams)]
                ping = connect(resources, ports[kind], peer.server_address[1])
                pool = resources.enter_context(ThreadPoolExecutor(max_workers=streams + 1))
                for direction in (('U', 'D') if args.round == 1 else ('D', 'U')):
                    def transfer(sock):
                        sock.sendall(direction.encode())
                        if direction == 'U':
                            sock.sendall(payload)
                            actual = receive(sock, 32)
                        else:
                            actual = hashlib.sha256(receive(sock, len(payload))).digest()
                        if actual != expected:
                            raise ValueError('payload digest mismatch')

                    list(pool.map(transfer, sockets))  # Warm this connection and direction.
                    stop = threading.Event()
                    activity = pool.submit(probe, ping, stop)
                    try:
                        cpu = time.clock_gettime(clock)
                        start = time.perf_counter()
                        for _ in range(args.repeats):
                            list(pool.map(transfer, sockets))
                        seconds = time.perf_counter() - start
                        cpu = time.clock_gettime(clock) - cpu
                    finally:
                        stop.set()
                    samples = activity.result()
                    p95 = round(samples[math.ceil(.95 * len(samples)) - 1], 3) if samples else ''
                    size = len(payload) * streams * args.repeats
                    writer.writerow([args.round, mode, kind, streams, direction, size,
                                     round(seconds, 6), round(8 * size / seconds / 1e6, 3),
                                     round(cpu, 6), round(cpu * 1e9 / size, 3), len(samples), p95, 'OK'])
                    sys.stdout.flush()


def run(tmp, peer, args):
    rpc = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'root/usr/libexec/rpcd/luci.eip197'))
    missing = set()
    if not rpc['supports_policy'](args.core, set(), missing) or missing:
        raise RuntimeError('incomplete core: ' + str(missing))
    policy = tmp / 'prefix/var/run/mtk-trojan-tx'
    policy.parent.mkdir(parents=True)
    publish = rpc['publish']
    publish.__globals__['POLICY'] = str(policy)
    publish('native')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', 'key.pem', '-out', 'cert.pem'], cwd=tmp, check=True,
                   stderr=subprocess.PIPE)
    ports = config(tmp)
    log = tmp / 'run.log'
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow('round mode transport streams direction bytes seconds Mbps cpu_seconds cpu_s_per_GB probes p95_ms sha256'.split())
    with log.open('w') as out:
        proc = subprocess.Popen(['qemu-aarch64-static', '-L', str(tmp / 'prefix'), args.core,
                                 'run', '-c', 'config.json'], cwd=tmp, stdout=out, stderr=out,
                                env=dict(os.environ, GOMAXPROCS='4'))
        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError(log.read_text()[-1024:])
                if 'sing-box started' in log.read_text():
                    break
                time.sleep(.1)
            else:
                raise TimeoutError('core startup')
            clock_id = ctypes.c_int()
            rc = ctypes.CDLL(None).clock_getcpuclockid(proc.pid, ctypes.byref(clock_id))
            if rc:
                raise OSError(rc, os.strerror(rc))
            clock = clock_id.value
            for mode in (('native', 'eip') if args.round == 1 else ('eip', 'native')):
                publish(mode)
                offset = log.stat().st_size
                measure(peer, ports, mode, clock, args, writer)
                trace = log.read_bytes()[offset:]
                for marker in (b'MTK-WS-RX/2', b'MTK-GRPCLite-RX/1'):
                    if (marker in trace) != (mode == 'eip'):
                        raise RuntimeError('unexpected transport path: ' + str(marker))
                if mode == 'eip' and not (b'Trojan TX using Go' in trace or b'Trojan kTLS TX active' in trace):
                    raise RuntimeError('missing TCP path')
                for line in trace.splitlines():
                    if b'Trojan ' in line and (b'kTLS' in line or b'TX using Go' in line):
                        print(mode, line.decode(errors='replace'), file=sys.stderr)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=lambda x: str(Path(x).resolve()))
    parser.add_argument('--round', type=int, required=True, choices=(1, 2))
    parser.add_argument('--repeats', type=int, default=24, choices=range(1, 65))
    args = parser.parse_args()
    if os.getuid() != 0 or Path('/proc/self/uid_map').read_text().split()[1] == '0':
        parser.error('run as a regular user with unshare -Ur (isolated root-owned policy)')
    with tempfile.TemporaryDirectory() as tmp, socketserver.ThreadingTCPServer((HOST, 0), Peer) as peer:
        peer.payload = os.urandom(1 << 20)
        threading.Thread(target=peer.serve_forever, daemon=True).start()
        try:
            run(Path(tmp), peer, args)
        finally:
            peer.shutdown()
