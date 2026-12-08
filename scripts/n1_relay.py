"""Loopback-only TCP relays for the four-validator acceptance fixture."""

import itertools
import secrets
import select
import socket
import socketserver
import threading
from contextlib import ExitStack, contextmanager

EDGES = tuple(itertools.combinations(range(4), 2))


def relay_port(base, edge):
    left, right = edge
    return base + 8 + 4 * left + right


def free_base():
    for _ in range(100):
        base = 20000 + secrets.randbelow(38000)
        ports = [base + offset for offset in range(8)]
        ports.extend(relay_port(base, edge) for edge in EDGES)
        try:
            with ExitStack() as stack:
                for port in ports:
                    probe = stack.enter_context(socket.socket())
                    probe.bind(("127.0.0.1", port))
            return base
        except PermissionError:
            raise
        except OSError:
            continue
    raise RuntimeError("could not reserve a contiguous loopback port range")


class _RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        relay, edge, destination = self.server.route
        client = self.request
        try:
            with socket.create_connection(destination, timeout=1) as peer:
                sockets = client, peer
                with relay.track(edge, sockets) as allowed:
                    if not allowed:
                        return
                    client.settimeout(1)
                    while True:
                        readable, _, _ = select.select(sockets, [], [], 1)
                        for source in readable:
                            chunk = source.recv(65536)
                            if not chunk:
                                return
                            target = peer if source is client else client
                            target.sendall(chunk)
        except OSError:
            return


class Relay:
    def __init__(self, base):
        self.base = base
        self.lock = threading.Lock()
        self.blocked = set()
        self.connections = {edge: set() for edge in EDGES}
        self.servers = []
        self.threads = []

    def __enter__(self):
        try:
            for edge in EDGES:
                server = _RelayServer(("127.0.0.1", relay_port(self.base, edge)), _RelayHandler)
                server.route = self, edge, ("127.0.0.1", self.base + 4 + edge[1])
                self.servers.append(server)
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
                thread.start()
                self.threads.append(thread)
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        self.deny(EDGES)
        for server in self.servers[:len(self.threads)]:
            server.shutdown()
        for server in self.servers:
            server.server_close()
        for thread in self.threads:
            thread.join()

    @contextmanager
    def track(self, edge, sockets):
        with self.lock:
            allowed = edge not in self.blocked
            if allowed:
                self.connections[edge].add(sockets)
        try:
            yield allowed
        finally:
            with self.lock:
                self.connections[edge].discard(sockets)

    def deny(self, edges):
        with self.lock:
            self.blocked = set(edges)
            for edge in self.blocked:
                for sockets in self.connections[edge]:
                    for connection in sockets:
                        try:
                            connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass

    def active_edges(self):
        with self.lock:
            return {edge for edge, sessions in self.connections.items() if sessions}
