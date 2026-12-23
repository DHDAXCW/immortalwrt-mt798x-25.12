#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""ARM64 Mihomo or Xray client with a local native sing-box peer, without MTK hardware."""
import argparse
import csv
import ctypes
import hashlib
import json
import os
from pathlib import Path
import runpy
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

helper = runpy.run_path(str(Path(__file__).with_name('bench-vision-arm64.py')))
HOST, FIELDS = helper['HOST'], helper['FIELDS']
KINDS = ['tcp', 'ws', 'grpc', 'tls', 'utls', 'reality']


def configure(tmp, args, target, handshake):
    pair = subprocess.check_output([args.peer, 'generate', 'reality-keypair'], text=True)
    private, public = [line.split(':', 1)[1].strip() for line in pair.splitlines() if ':' in line]
    short = secrets.token_hex(8)
    ins, proxies, listeners, ports = [], [], [], {}
    with ExitStack() as resources:
        def port():
            sock = resources.enter_context(socket.socket())
            sock.bind((HOST, 0))
            return sock.getsockname()[1]

        for kind in KINDS:
            server, ports[kind] = port(), port()
            tls = dict(enabled=True, min_version='1.3')
            if kind == 'reality':
                tls.update(server_name='localhost', reality=dict(enabled=True, private_key=private,
                           short_id=[short], handshake=dict(server=HOST, server_port=handshake)))
            else:
                tls.update(certificate_path='cert.pem', key_path='key.pem')
            inbound = dict(tag='in-'+kind, listen=HOST, listen_port=server, tls=tls)
            proxy = dict(name='p-'+kind, server=HOST, port=server, udp=True)
            if kind in KINDS[:3]:
                user = dict(password=secrets.token_hex(16))
                proxy.update(type='trojan', sni='localhost', network=kind, **user)
                if args.round == 2:
                    proxy['client-fingerprint'] = 'chrome'
                if kind == 'grpc':
                    inbound['transport'] = dict(type='grpc', service_name='test')
                    proxy['grpc-opts'] = {'grpc-service-name': 'test'}
                if kind == 'ws':
                    inbound['transport'] = dict(type='ws', path='/test')
                    proxy['ws-opts'] = dict(path='/test')
            else:
                user = dict(uuid=str(uuid.uuid4()), flow='xtls-rprx-vision')
                proxy.update(type='vless', tls=True, servername='localhost', network='tcp', **user)
                if kind in ('utls', 'reality'):
                    proxy['client-fingerprint'] = 'chrome'
                if kind == 'reality':
                    proxy['reality-opts'] = {'public-key': public, 'short-id': short}
            ins.append(dict(inbound, type=proxy['type'], users=[user]))
            proxies.append(proxy)
            listeners.append(dict(name='l-'+kind, type='tunnel', listen=HOST, port=ports[kind],
                                  target=f'{HOST}:{target}', network=['tcp'], proxy=proxy['name']))
    peer = dict(inbounds=ins, outbounds=[dict(type='direct')])
    client = dict(listeners=listeners, proxies=proxies, rules=['MATCH,REJECT'],
                  tls={'custom-certifactes': [(tmp/'cert.pem').read_text()]})
    (tmp/'peer.json').write_text(json.dumps(peer))
    (tmp/'config.yaml').write_text(json.dumps(client))
    return ports


def configure_xray(tmp, args, target, handshake):
    ports = configure(tmp, args, target, handshake)
    spec = json.loads((tmp/'config.yaml').read_text())
    ins, outs, rules = [], [], []
    for kind, p in zip(KINDS, spec['proxies']):
        ins.append(dict(tag=kind, listen=HOST, port=ports[kind], protocol='dokodemo-door',
                        settings=dict(address=HOST, port=target, network='tcp')))
        rules.append(dict(type='field', inboundTag=[kind], outboundTag=kind))
        tls = dict(serverName='localhost', fingerprint=p.get('client-fingerprint', 'unsafe'))
        stream = dict(network=p['network'], security='tls', tlsSettings=tls)
        if kind != 'reality':
            tls.update(useSystemCA=True)
        if kind == 'reality':
            stream.pop('tlsSettings')
            stream.update(security='reality', realitySettings=dict(tls,
                          publicKey=p['reality-opts']['public-key'], shortId=p['reality-opts']['short-id']))
        elif kind == 'ws':
            tls.update(alpn=['http/1.1'])
            stream.update(wsSettings=dict(path='/test'))
        elif kind == 'grpc':
            tls.update(alpn=['h2'])
            stream.update(grpcSettings=dict(serviceName='test'))
        endpoint = dict(address=HOST, port=p['port'])
        if p['type'] == 'trojan':
            settings = dict(servers=[dict(endpoint, password=p['password'])])
        else:
            user = dict(id=p['uuid'], flow=p['flow'], encryption='none')
            settings = dict(vnext=[dict(endpoint, users=[user])])
        outs.append(dict(tag=kind, protocol=p['type'], settings=settings, streamSettings=stream))
    config = dict(inbounds=ins, outbounds=outs, routing=dict(rules=rules), log=dict(loglevel='warning'))
    (tmp/'config.json').write_text(json.dumps(config))
    return ports


def process(stack, tmp, name, argv, marker):
    log = tmp/(name+'.log')
    out = stack.enter_context(log.open('w'))
    proc = subprocess.Popen(argv, cwd=tmp, stdout=out, stderr=out, env=dict(os.environ, GOMAXPROCS='4'))

    def stop():
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    stack.callback(stop)
    for _ in range(250):
        if proc.poll() is not None:
            raise RuntimeError(name+' exited')
        if marker in log.read_text():
            return proc
        time.sleep(.08)
    raise TimeoutError(name+' startup')


def measure(tmp, args, port, client, clock, mode, kind, inner, streams, block, writer):
    stats = tmp/'prefix/var/run'/('mtk-xray-stats' if args.xray else 'mtk-mihomo-stats')
    base = min(KINDS.index(kind), 3)*64

    def snapshot():
        return struct.unpack_from('<8Q', stats.read_bytes(), base)

    expected = hashlib.sha256(block).digest()
    # Xray publishes splice progress in 1 MiB chunks and flushes the remainder
    # on EOF. Check the final RX total after closing each isolated group.
    splice = args.xray and inner == 'https'
    start_stats = snapshot()
    with ExitStack() as stack:
        socks = []
        for _ in range(streams):
            s = stack.enter_context(socket.create_connection((HOST, port), timeout=30))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if inner == 'https':
                s = stack.enter_context(client.wrap_socket(s, server_hostname='localhost'))
            socks.append(s)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=streams))

        def transfer(sock):
            sock.sendall(direction.encode())
            if direction == 'U':
                sock.sendall(block)
                data = bytearray()
                while len(data) < 32:
                    part = sock.recv(32-len(data))
                    if not part:
                        raise EOFError('missing digest')
                    data.extend(part)
            else:
                data = helper['digest'](sock, len(block))
            if data != expected:
                raise ValueError('digest mismatch')

        for direction in 'UDU':
            list(pool.map(transfer, socks))
        warm = snapshot()
        print(mode, kind, inner, streams, 'warmup', tuple(a-b for a, b in zip(warm, start_stats)), file=sys.stderr)
        if (mode == 'off' or inner == 'https') and warm[6:] != start_stats[6:]:
            raise ValueError('unexpected install attempt')
        if mode != 'off' and inner == 'plain' and streams == 1 and warm[6] == start_stats[6]:
            raise ValueError('missing simulated RX fallback')
        for direction in ('UD' if args.round == 1 else 'DU'):
            before = snapshot()
            cpu = time.clock_gettime(clock)
            start = time.perf_counter()
            for _ in range(args.repeats):
                list(pool.map(transfer, socks))
            seconds = time.perf_counter()-start
            cpu = time.clock_gettime(clock)-cpu
            size = len(block)*args.repeats*streams
            delta = [a-b for a, b in zip(snapshot(), before)]
            writer.writerow([args.round, mode, kind, inner, streams, direction, size, round(seconds, 6),
                             round(8*size/seconds/1e6, 3), round(cpu, 6), round(cpu*1e9/size, 3), 'OK', *delta])
            sys.stdout.flush()
            idx = int(direction == 'U')
            path = 4 if inner == 'https' else 0
            minimum = size - streams*(1 << 20) if splice and not idx else size
            if delta[path+idx] < minimum or any(delta[j] for j in range(6) if j//2 != path//2):
                raise ValueError('unexpected path or byte count')
    if splice:
        limit = time.monotonic()+3
        while snapshot()[4]-start_stats[4] < (1+args.repeats)*len(block)*streams:
            if time.monotonic() > limit:
                raise ValueError('missing direct bytes at EOF')
            time.sleep(.02)
        time.sleep(1.35)  # Xray defaults to a 1 s half-close timeout.


class CheckedServer(socketserver.ThreadingTCPServer):
    failed = False

    def handle_error(self, request, client_address):
        self.failed = True
        super().handle_error(request, client_address)


def run(tmp, args):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', 'key.pem', '-out', 'cert.pem'], cwd=tmp, check=True, stderr=subprocess.PIPE)
    client = ssl.create_default_context(cafile=str(tmp/'cert.pem'))
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp/'cert.pem', tmp/'key.pem')
    server.set_alpn_protocols(['h2', 'http/1.1'])
    block = os.urandom(1 << 20)
    runtime = tmp/'prefix/var/run'
    runtime.mkdir(parents=True)
    policy, stats = runtime/'mtk-mihomo-mode', runtime/'mtk-mihomo-stats'
    if args.xray:
        policy, stats = runtime/'mtk-xray-mode', runtime/'mtk-xray-stats'
        os.environ['SSL_CERT_FILE'] = str(tmp/'cert.pem')
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow('round mode transport inner streams direction bytes seconds Mbps cpu_seconds cpu_s_per_GB sha256'.split()+FIELDS)

    def order(seq):
        return seq if args.round == 1 else list(reversed(seq))

    servers = []
    with ExitStack() as stack:
        def start(cls):
            obj = stack.enter_context(CheckedServer((HOST, 0), cls))
            servers.append(obj)
            obj.ctx, obj.block = server, block
            threading.Thread(target=obj.serve_forever, daemon=True).start()
            stack.callback(obj.shutdown)
            return obj.server_address[1]

        ports = (configure_xray if args.xray else configure)(tmp, args, start(helper['Target']), start(helper['Handshake']))
        process(stack, tmp, 'server', [args.peer, 'run', '-c', 'peer.json'], 'sing-box started')
        for mode in order(['off', 'rx', 'both']):
            stats.write_bytes(bytes(256))
            stats.chmod(0o600)
            policy.write_text(mode+' '+mode+'\n')
            policy.chmod(0o644)
            with ExitStack() as resources:
                argv = ['qemu-aarch64-static', '-L', str(tmp/'prefix'), args.core]
                if args.xray:
                    proc = process(resources, tmp, 'client', argv+['run', '-c', 'config.json'], ' started')
                else:
                    proc = process(resources, tmp, 'client', argv+['-d', str(tmp), '-f', str(tmp/'config.yaml')],
                                   'Start initial compatible provider default')
                time.sleep(.3)
                clock = ctypes.c_int()
                rc = ctypes.CDLL(None).clock_getcpuclockid(proc.pid, ctypes.byref(clock))
                if rc:
                    raise OSError(rc, os.strerror(rc))
                for kind in order(KINDS):
                    for inner in order(['plain', 'https'] if kind in KINDS[3:] else ['plain']):
                        for streams in (1, 4):
                            measure(tmp, args, ports[kind], client, clock.value, mode, kind, inner, streams, block, writer)
    if any(s.failed for s in servers):
        raise ValueError('target connection error')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=lambda x: str(Path(x).resolve()))
    parser.add_argument('peer', type=lambda x: str(Path(x).resolve()))
    parser.add_argument('--round', type=int, required=True, choices=(1, 2))
    parser.add_argument('--repeats', type=int, default=8, choices=range(1, 65))
    parser.add_argument('--xray', action='store_true')
    args = parser.parse_args()
    if os.getuid() != 0 or Path('/proc/self/uid_map').read_text().split()[1] == '0':
        parser.error('run with unshare -Ur as a regular user')
    with tempfile.TemporaryDirectory() as tmp:
        try:
            run(Path(tmp), args)
        except Exception:
            for path in Path(tmp).glob('*.log'):
                print(path.read_text()[-1100:], file=sys.stderr)
            raise
