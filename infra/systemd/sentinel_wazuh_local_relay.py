"""TLS-pass-through Unix-socket relays to host-local native Wazuh services."""

import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import stat
import threading


RELAY_TARGETS = {"wazuh-api.sock": 55000, "wazuh-indexer.sock": 9200}
CONNECT_TIMEOUT_SECONDS = 5
CONNECTION_IDLE_TIMEOUT_SECONDS = 300
SOCKET_MODE = 0o660
MAX_CONNECTIONS = 32
_CONNECTION_SLOTS = threading.BoundedSemaphore(MAX_CONNECTIONS)


if hasattr(socket, "AF_UNIX"):
    class _ThreadingUnixStreamServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
        allow_reuse_address = False

        def process_request(self, request, client_address):
            if not _CONNECTION_SLOTS.acquire(blocking=False):
                request.close()
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                _CONNECTION_SLOTS.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                _CONNECTION_SLOTS.release()
else:
    _ThreadingUnixStreamServer = None


class _RelayHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        upstream = None
        try:
            upstream = socket.create_connection(("127.0.0.1", self.server.target_port),
                                                timeout=CONNECT_TIMEOUT_SECONDS)
            upstream.setblocking(True)
            self.request.setblocking(True)
            _forward(self.request, upstream)
        except OSError:
            pass
        finally:
            if upstream is not None:
                upstream.close()


def _forward(client: socket.socket, upstream: socket.socket) -> None:
    endpoints = {client: upstream, upstream: client}
    open_readers = set(endpoints)
    while open_readers:
        readable, _, _ = select.select(list(open_readers), [], [], CONNECTION_IDLE_TIMEOUT_SECONDS)
        if not readable:
            return
        for source in readable:
            destination = endpoints[source]
            try:
                chunk = source.recv(64 * 1024)
            except OSError:
                return
            if not chunk:
                open_readers.remove(source)
                try:
                    destination.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            try:
                destination.sendall(chunk)
            except OSError:
                return


def start_local_relays(socket_dir: str | Path) -> list[_ThreadingUnixStreamServer]:
    return _start_local_relays(socket_dir, RELAY_TARGETS)


def _start_local_relays(socket_dir: str | Path,
                        targets: dict[str, int]) -> list[_ThreadingUnixStreamServer]:
    if _ThreadingUnixStreamServer is None:
        raise RuntimeError("Unix domain sockets are not available on this operating system")
    directory = Path(socket_dir)
    if not directory.is_dir():
        raise RuntimeError("Wazuh relay socket directory is unavailable")
    if stat.S_IMODE(directory.stat().st_mode) != 0o750:
        raise RuntimeError("Wazuh relay socket directory must have mode 0750")
    servers: list[_ThreadingUnixStreamServer] = []
    try:
        for socket_name, target_port in targets.items():
            if socket_name not in RELAY_TARGETS or not 1 <= target_port <= 65535:
                raise ValueError("Invalid local Wazuh relay target")
            path = directory / socket_name
            if path.exists() or path.is_symlink():
                if not stat.S_ISSOCK(path.lstat().st_mode):
                    raise RuntimeError("Refusing to replace a non-socket Wazuh relay path")
                path.unlink()
            server = _ThreadingUnixStreamServer(str(path), _RelayHandler)
            server.target_port = target_port
            servers.append(server)
            os.chmod(path, SOCKET_MODE)
    except Exception:
        for server in servers:
            server.server_close()
            path = directory / Path(server.server_address).name
            try:
                if stat.S_ISSOCK(path.lstat().st_mode):
                    path.unlink()
            except FileNotFoundError:
                pass
        raise
    return servers


def stop_local_relays(servers: list[_ThreadingUnixStreamServer], socket_dir: str | Path) -> None:
    directory = Path(socket_dir)
    for server in servers:
        server.shutdown()
        server.server_close()
    for server in servers:
        path = directory / Path(server.server_address).name
        try:
            if stat.S_ISSOCK(path.lstat().st_mode):
                path.unlink()
        except FileNotFoundError:
            pass


def serve(socket_dir: str | Path) -> None:
    servers = start_local_relays(socket_dir)
    stopped = threading.Event()
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    stopped.wait()
    stop_local_relays(servers, socket_dir)


def main() -> None:
    socket_dir = os.environ.get("SENTINEL_WAZUH_RELAY_SOCKET_DIR", "/run/sentinel-wazuh-relay")
    serve(socket_dir)


if __name__ == "__main__":
    main()
