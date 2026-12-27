from __future__ import annotations

import json
import os
import pwd
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from ratatosk.common import ConfigError
from ratatosk.egress_proxy import (
    ProxyConfig,
    ProxyError,
    _serve_client,
    handle_connection,
    load_proxy_config,
    parse_connect_request,
    validate_client_hello,
)


class MemoryConnection:
    def __init__(self, request: bytes, *, peer_uid: int | None = None) -> None:
        self.chunks = [request]
        self.responses: list[bytes] = []
        self.timeouts: list[float] = []
        self.peer_uid = os.geteuid() if peer_uid is None else peer_uid
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeouts.append(timeout)

    def recv(self, _size: int) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""

    def sendall(self, response: bytes) -> None:
        self.responses.append(response)

    def getsockopt(self, _level: int, _option: int, _size: int) -> bytes:
        return struct.pack("3i", 1234, self.peer_uid, 1234)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> "MemoryConnection":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


class SlowDripConnection(MemoryConnection):
    def __init__(self, request: bytes) -> None:
        super().__init__(request)
        self.chunks = [request[index : index + 1] for index in range(len(request))]
        self.recv_count = 0

    def recv(self, size: int) -> bytes:
        self.recv_count += 1
        return super().recv(size)


class AdvancingClock:
    def __init__(self, step: float) -> None:
        self.now = -step
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


class EgressProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ProxyConfig(
            socket_path=Path("/run/ratatosk-egress/proxy.sock"),
            expected_client_uid=os.geteuid(),
            allowed_host="api.linear.app",
            allowed_port=443,
            connect_timeout_seconds=2,
            idle_timeout_seconds=5,
            max_header_bytes=8192,
            max_client_hello_bytes=32768,
            max_tunnel_bytes=65536,
        )

    def client_hello(self, host: str) -> bytes:
        incoming = ssl.MemoryBIO()
        outgoing = ssl.MemoryBIO()
        client = ssl.create_default_context().wrap_bio(
            incoming,
            outgoing,
            server_side=False,
            server_hostname=host,
        )
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        return outgoing.read()

    def test_non_linear_connect_is_denied_before_remote_dial(self) -> None:
        connection = MemoryConnection(
            b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"
        )
        called = False

        def forbidden_remote(_address, _timeout):  # type: ignore[no-untyped-def]
            nonlocal called
            called = True
            raise AssertionError("remote dial must not occur")

        handle_connection(connection, self.config, remote_factory=forbidden_remote)  # type: ignore[arg-type]
        self.assertFalse(called)
        self.assertTrue(connection.responses[0].startswith(b"HTTP/1.1 403"))

    def test_only_exact_linear_connect_is_accepted_by_policy(self) -> None:
        request = (
            b"CONNECT api.linear.app:443 HTTP/1.1\r\n"
            b"Host: api.linear.app:443\r\n\r\npost-header"
        )
        self.assertEqual(parse_connect_request(request, self.config), b"post-header")
        with self.assertRaises(PermissionError):
            parse_connect_request(request.replace(b":443", b":444"), self.config)
        with self.assertRaises(PermissionError):
            parse_connect_request(request.replace(b"api.linear.app", b"evil.invalid"), self.config)

    def test_proxy_authorization_and_non_connect_methods_fail_closed(self) -> None:
        requests = (
            b"CONNECT api.linear.app:443 HTTP/1.1\r\nProxy-Authorization: secret\r\n\r\n",
            b"POST /graphql HTTP/1.1\r\nHost: api.linear.app\r\n\r\n",
        )
        for request in requests:
            with self.subTest(request=request.split(b" ", 1)[0]):
                with self.assertRaises(ProxyError):
                    parse_connect_request(request, self.config)

    def test_malformed_connect_is_contained_at_the_socket_boundary(self) -> None:
        for request in (b"BROKEN\r\n\r\n", b"CONNECT\x00 bad HTTP/1.1\r\n\r\n"):
            with self.subTest(request=request):
                connection = MemoryConnection(request)
                handle_connection(connection, self.config)  # type: ignore[arg-type]
                self.assertTrue(connection.responses[0].startswith(b"HTTP/1.1 400"))

    def test_oversized_numeric_port_is_rejected_without_integer_conversion_crash(self) -> None:
        request = (
            b"CONNECT api.linear.app:"
            + b"9" * 5000
            + b" HTTP/1.1\r\nHost: api.linear.app\r\n\r\n"
        )
        with self.assertRaises(ProxyError):
            parse_connect_request(request, self.config)
        connection = MemoryConnection(request)
        handle_connection(connection, self.config)  # type: ignore[arg-type]
        self.assertTrue(connection.responses[0].startswith(b"HTTP/1.1 400"))

    def test_slow_drip_is_stopped_by_one_total_handshake_deadline(self) -> None:
        connection = SlowDripConnection(
            b"CONNECT api.linear.app:443 HTTP/1.1\r\nHost: api.linear.app:443\r\n\r\n"
        )
        handle_connection(  # type: ignore[arg-type]
            connection,
            self.config,
            monotonic=AdvancingClock(0.75),
        )
        self.assertLessEqual(connection.recv_count, 3)
        self.assertEqual(connection.timeouts, sorted(connection.timeouts, reverse=True))
        self.assertTrue(connection.responses[0].startswith(b"HTTP/1.1 400"))

    def test_non_watcher_peer_is_rejected_before_reading(self) -> None:
        connection = SlowDripConnection(b"CONNECT api.linear.app:443 HTTP/1.1\r\n")
        connection.peer_uid = self.config.expected_client_uid + 1
        handle_connection(connection, self.config)  # type: ignore[arg-type]
        self.assertEqual(connection.recv_count, 0)
        self.assertEqual(connection.responses, [])

    def test_client_bug_is_contained_and_releases_concurrency_slot(self) -> None:
        connection = MemoryConnection(b"")
        slots = threading.BoundedSemaphore(1)
        self.assertTrue(slots.acquire(blocking=False))

        def crash(*_args, **_kwargs):  # type: ignore[no-untyped-def]
            raise ValueError("hostile client reached an unexpected edge")

        _serve_client(connection, self.config, slots, crash)  # type: ignore[arg-type]
        self.assertTrue(connection.closed)
        self.assertTrue(slots.acquire(blocking=False))
        slots.release()

    def test_tls_client_hello_sni_must_match_linear_host(self) -> None:
        validate_client_hello(self.client_hello("api.linear.app"), self.config)
        with self.assertRaises(PermissionError):
            validate_client_hello(self.client_hello("evil.invalid"), self.config)

    def test_non_linear_sni_is_denied_before_remote_dial(self) -> None:
        request = (
            b"CONNECT api.linear.app:443 HTTP/1.1\r\n"
            b"Host: api.linear.app:443\r\n\r\n"
            + self.client_hello("evil.invalid")
        )
        connection = MemoryConnection(request)
        called = False

        def forbidden_remote(_address, _timeout):  # type: ignore[no-untyped-def]
            nonlocal called
            called = True
            raise AssertionError("remote dial must not occur")

        handle_connection(connection, self.config, remote_factory=forbidden_remote)  # type: ignore[arg-type]
        self.assertFalse(called)
        self.assertTrue(connection.responses[0].startswith(b"HTTP/1.1 200"))

    def test_proxy_config_requires_absolute_socket_known_user_and_port_443(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "proxy.json"
            value = {
                "schema_version": 2,
                "socket_path": "relative.sock",
                "expected_client_user": pwd.getpwuid(os.geteuid()).pw_name,
                "allowed_host": "api.linear.app",
                "allowed_port": 443,
                "connect_timeout_seconds": 5,
                "idle_timeout_seconds": 30,
                "max_header_bytes": 8192,
                "max_client_hello_bytes": 32768,
                "max_tunnel_bytes": 1048576,
            }
            path.write_text(json.dumps(value), encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaises(ConfigError):
                load_proxy_config(path)
            value["socket_path"] = "/run/ratatosk-egress/proxy.sock"
            value["allowed_port"] = 80
            path.write_text(json.dumps(value), encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaises(ConfigError):
                load_proxy_config(path)
            value["allowed_port"] = 443
            value["expected_client_user"] = "ratatosk-user-does-not-exist"
            path.write_text(json.dumps(value), encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaises(ConfigError):
                load_proxy_config(path)


class ProxyProcessRecoveryTest(unittest.TestCase):
    """Exercise the systemd socket model where the listener survives SIGKILL."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.socket_path = self.base / "proxy.sock"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.listener.bind(str(self.socket_path))
            self.listener.listen(16)
        except PermissionError:
            self.listener.close()
            self.temporary.cleanup()
            self.skipTest("sandbox does not permit isolated AF_UNIX sockets")
        self.config_path = self.base / "proxy.json"
        self.config_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "socket_path": str(self.socket_path),
                    "expected_client_user": pwd.getpwuid(os.geteuid()).pw_name,
                    "allowed_host": "api.linear.app",
                    "allowed_port": 443,
                    "connect_timeout_seconds": 2,
                    "idle_timeout_seconds": 5,
                    "max_header_bytes": 8192,
                    "max_client_hello_bytes": 32768,
                    "max_tunnel_bytes": 65536,
                }
            ),
            encoding="utf-8",
        )
        self.config_path.chmod(0o600)
        self.processes: list[subprocess.Popen[bytes]] = []

    def tearDown(self) -> None:
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
        self.listener.close()
        self.temporary.cleanup()

    def start_proxy(self) -> subprocess.Popen[bytes]:
        source_fd = self.listener.fileno()
        launcher = (
            "import os,runpy,sys; "
            "source=int(os.environ.pop('RATATOSK_TEST_LISTEN_FD')); "
            "os.dup2(source,3); "
            "os.environ['LISTEN_PID']=str(os.getpid()); "
            "os.environ['LISTEN_FDS']='1'; "
            "sys.argv=['ratatosk.egress_proxy','--config',"
            "os.environ.pop('RATATOSK_TEST_CONFIG')]; "
            "runpy.run_module('ratatosk.egress_proxy',run_name='__main__')"
        )
        environment = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "RATATOSK_TEST_LISTEN_FD": str(source_fd),
            "RATATOSK_TEST_CONFIG": str(self.config_path),
        }
        process = subprocess.Popen(
            [sys.executable, "-c", launcher],
            cwd=Path(__file__).resolve().parents[1],
            env=environment,
            pass_fds=(source_fd,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.processes.append(process)
        return process

    def malformed_status(self) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            connection.connect(str(self.socket_path))
            connection.sendall(b"BROKEN\r\n\r\n")
            return connection.recv(256)

    def test_proxy_kill_and_restart_reuses_persistent_activation_socket(self) -> None:
        first = self.start_proxy()
        self.assertTrue(self.malformed_status().startswith(b"HTTP/1.1 400"))
        first.kill()
        first.wait(timeout=5)

        second = self.start_proxy()
        self.assertTrue(self.malformed_status().startswith(b"HTTP/1.1 400"))
        self.assertIsNone(second.poll())


if __name__ == "__main__":
    unittest.main()
