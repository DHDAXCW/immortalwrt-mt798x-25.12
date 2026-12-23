#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated Xray Trojan TCP queue test. Requires an unprivileged user+network namespace."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

bench = runpy.run_path(str(Path(__file__).with_name('bench-mihomo-arm64.py')))
HOST = bench['HOST']
SIZE = 24 << 20


def receive(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n-len(data))
        if not chunk:
            raise EOFError('short read')
        data.extend(chunk)
    return bytes(data)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(20)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        op = receive(s, 1)
        if op == b'U':
            s.sendall(bench['helper']['digest'](s, SIZE))
        elif op == b'D':
            s.sendall(self.server.data)
        elif op == b'P':
            while buf := s.recv(64):
                s.sendall(buf)
        else:
            raise ValueError('unknown command')


def tc(*args):
    subprocess.run(['tc', *args], check=True)


def test(server, port, direction, mode, data, writer, rnd):
    # Only the tunnel leg is shaped. Local client and target sockets stay unshaped.
    tc('qdisc', 'add', 'dev', 'lo', 'root', 'handle', '1:', 'prio', 'bands', '3',
       'priomap', *(['1']*16))
    try:
        tc('filter', 'add', 'dev', 'lo', 'parent', '1:', 'protocol', 'ip', 'prio', '1',
           'u32', 'match', 'ip', 'dport' if direction == 'U' else 'sport', str(server), '0xffff',
           'flowid', '1:1')
        opts = (['tbf', 'rate', '40mbit', 'burst', '32kb', 'limit', '1000000'] if mode == 'fifo'
                else ['cake', 'bandwidth', '38mbit', 'besteffort', 'triple-isolate', 'no-ack-filter'])
        tc('qdisc', 'add', 'dev', 'lo', 'parent', '1:1', 'handle', '10:', *opts)
        with socket.create_connection((HOST, port), timeout=10) as probe, \
             socket.create_connection((HOST, port), timeout=20) as bulk, ThreadPoolExecutor(1) as pool:
            probe.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            probe.sendall(b'P')
            token = os.urandom(32)

            def ping():
                start = time.perf_counter()
                probe.sendall(token)
                if receive(probe, len(token)) != token:
                    raise ValueError('echo mismatch')
                return 1000*(time.perf_counter()-start)

            def transfer():
                start = time.perf_counter()
                bulk.sendall(direction.encode())
                if direction == 'U':
                    bulk.sendall(data)
                    digest = receive(bulk, 32)
                else:
                    digest = bench['helper']['digest'](bulk, SIZE)
                elapsed = time.perf_counter()-start
                if digest != hashlib.sha256(data).digest():
                    raise ValueError('digest mismatch')
                return 8*SIZE/elapsed/1e6

            ping()
            idle = statistics.median(ping() for _ in range(10))
            task = pool.submit(transfer)
            time.sleep(.4)
            rtt = []
            while not task.done():
                rtt.append(ping())
                time.sleep(.02)
            speed = task.result()
            if len(rtt) < 10 or not 25 < speed < 42:
                raise ValueError(('shaper check failed', len(rtt), speed))
            jitter = statistics.mean(abs(a-b) for a, b in zip(rtt, rtt[1:]))
            p95 = sorted(rtt)[(95*len(rtt)-1)//100]
            writer.writerow([rnd, direction, mode, len(rtt), *(round(x, 3) for x in
                             (idle, statistics.median(rtt), p95, jitter, speed)), 'OK'])
            sys.stdout.flush()
    finally:
        tc('qdisc', 'del', 'dev', 'lo', 'root')


def run(tmp, args):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', 'key.pem', '-out', 'cert.pem'], cwd=tmp, check=True, stderr=subprocess.PIPE)
    os.environ['SSL_CERT_FILE'] = str(tmp/'cert.pem')
    with ExitStack() as stack:
        target = stack.enter_context(bench['CheckedServer']((HOST, 0), Echo))
        target.data = os.urandom(SIZE)
        threading.Thread(target=target.serve_forever, daemon=True).start()
        stack.callback(target.shutdown)
        ports = bench['configure_xray'](tmp, args, target.server_address[1], target.server_address[1])
        server = json.loads((tmp/'peer.json').read_text())['inbounds'][0]['listen_port']
        bench['process'](stack, tmp, 'server', [args.peer, 'run', '-c', 'peer.json'], 'sing-box started')
        bench['process'](stack, tmp, 'client', [args.core, 'run', '-c', 'config.json'], ' started')
        writer = csv.writer(sys.stdout, lineterminator='\n')
        writer.writerow('round direction queue samples idle_ms median_ms p95_ms jitter_ms Mbps sha256'.split())
        for direction in ('UD' if args.round == 1 else 'DU'):
            for mode in (['fifo', 'cake'] if args.round == 1 else ['cake', 'fifo']):
                test(server, ports['tcp'], direction, mode, target.data, writer, args.round)
        if target.failed:
            raise ValueError('echo failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=lambda x: str(Path(x).resolve()))
    parser.add_argument('peer', type=lambda x: str(Path(x).resolve()))
    parser.add_argument('--round', type=int, required=True, choices=(1, 2))
    args = parser.parse_args()
    if (os.getuid() != 0 or Path('/proc/self/uid_map').read_text().split()[1] == '0'
            or socket.if_nameindex() != [(1, 'lo')]):
        parser.error('run inside unshare -Urn with only lo')
    subprocess.run(['ip', 'link', 'set', 'lo', 'mtu', '1500', 'up'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), args)
