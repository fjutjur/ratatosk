"""A tiny allowlisting CONNECT proxy for the isolated watcher account."""

from __future__ import annotations

import argparse
import logging
import os
import pwd
import re
import select
import signal
import socket
import stat
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .common import ConfigError, DataError, is_plain_int, load_trusted_config
from .config import ACCOUNT_RE, absolute_path, bounded_integer, config_object


LOGGER = logging.getLogger("ratatosk.egress_proxy")
PROXY_SCHEMA_VERSION = 2
HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}\Z")
SYSTEMD_LISTEN_FDS_START = 3
MAX_CONCURRENT_CLIENTS = 8


class ProxyError(DataError):
    """A proxy request or tunnel failed without exposing request bytes."""


@dataclass(frozen=True)
class ProxyConfig:
    socket_path: Path
    expected_client_uid: int
    allowed_host: str
    allowed_port: int
    connect_timeout_seconds: int
    idle_timeout_seconds: int
    max_header_bytes: int
    max_client_hello_bytes: int
    max_tunnel_bytes: int


def load_proxy_config(path: Path) -> ProxyConfig:
    raw = config_object(
        load_trusted_config(path),
        {
            "schema_version",
            "socket_path",
            "expected_client_user",
            "allowed_host",
            "allowed_port",
            "connect_timeout_seconds",
            "idle_timeout_seconds",
            "max_header_bytes",
            "max_client_hello_bytes",
            "max_tunnel_bytes",
        },
        "egress proxy config",
    )
    if not is_plain_int(raw["schema_version"]) or raw["schema_version"] != PROXY_SCHEMA_VERSION:
        raise ConfigError("egress proxy schema version is unsupported")
    expected_user = raw["expected_client_user"]
    if not isinstance(expected_user, str) or ACCOUNT_RE.fullmatch(expected_user) is None:
        raise ConfigError("egress proxy client user is invalid")
    try:
        expected_uid = pwd.getpwnam(expected_user).pw_uid
    except KeyError as exc:
        raise ConfigError("egress proxy client user does not exist") from exc
    allowed_host = raw["allowed_host"]
    if not isinstance(allowed_host, str) or HOST_RE.fullmatch(allowed_host) is None:
        raise ConfigError("egress proxy allowed host is invalid")
    if raw["allowed_port"] != 443 or isinstance(raw["allowed_port"], bool):
        raise ConfigError("egress proxy may allow only HTTPS port 443")
    return ProxyConfig(
        socket_path=absolute_path(raw["socket_path"], "egress proxy socket path"),
        expected_client_uid=expected_uid,
        allowed_host=allowed_host.lower(),
        allowed_port=443,
        connect_timeout_seconds=bounded_integer(
            raw["connect_timeout_seconds"], 1, 30, "proxy connect timeout"
        ),
        idle_timeout_seconds=bounded_integer(
            raw["idle_timeout_seconds"], 5, 120, "proxy idle timeout"
        ),
        max_header_bytes=bounded_integer(
            raw["max_header_bytes"], 1024, 16384, "proxy header cap"
        ),
        max_client_hello_bytes=bounded_integer(
            raw["max_client_hello_bytes"],
            4096,
            65536,
            "TLS ClientHello cap",
        ),
        max_tunnel_bytes=bounded_integer(
            raw["max_tunnel_bytes"], 65536, 16 * 1024 * 1024, "proxy tunnel cap"
        ),
    )


def _send_status(connection: socket.socket, status: bytes) -> None:
    try:
        connection.sendall(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n\r\n")
    except OSError:
        pass


def parse_connect_request(request: bytes, config: ProxyConfig) -> bytes:
    """Validate a complete CONNECT header and return only post-header bytes."""
    marker = b"\r\n\r\n"
    if marker not in request:
        raise ProxyError("proxy request ended before its headers")
    if request.index(marker) + len(marker) > config.max_header_bytes:
        raise ProxyError("proxy request headers exceed their cap")
    head, remainder = request.split(marker, 1)
    try:
        lines = head.decode("ascii", errors="strict").split("\r\n")
    except UnicodeDecodeError as exc:
        raise ProxyError("proxy request headers are not ASCII") from exc
    if not lines or len(lines) > 65:
        raise ProxyError("proxy request header count is invalid")
    request_parts = lines[0].split(" ")
    if len(request_parts) != 3 or request_parts[0] != "CONNECT" or request_parts[2] not in {
        "HTTP/1.0",
        "HTTP/1.1",
    }:
        raise ProxyError("proxy permits only HTTP CONNECT")
    target = request_parts[1].rsplit(":", 1)
    if (
        len(target) != 2
        or not 1 <= len(target[1]) <= 5
        or not target[1].isascii()
        or not target[1].isdigit()
    ):
        raise ProxyError("proxy CONNECT target is invalid")
    try:
        target_port = int(target[1], 10)
    except ValueError as exc:
        raise ProxyError("proxy CONNECT port is invalid") from exc
    if target[1] != str(target_port):
        raise ProxyError("proxy CONNECT port is not canonical")
    if target[0].lower() != config.allowed_host or target_port != config.allowed_port:
        raise PermissionError("proxy CONNECT target is not allowlisted")
    host_seen = False
    for line in lines[1:]:
        if ":" not in line:
            raise ProxyError("proxy request header is malformed")
        name, value = line.split(":", 1)
        if HEADER_NAME_RE.fullmatch(name) is None:
            raise ProxyError("proxy request header name is invalid")
        if any(
            ord(character) < 32 and character != "\t" or ord(character) > 126
            for character in value
        ):
            raise ProxyError("proxy request header value is invalid")
        name = name.lower()
        if name == "proxy-authorization":
            raise ProxyError("proxy credentials are not accepted")
        if name in {"content-length", "transfer-encoding"}:
            raise ProxyError("proxy CONNECT does not accept body framing")
        if name == "host":
            if host_seen:
                raise ProxyError("duplicate Host header")
            host_seen = True
            host = value.strip(" \t").lower()
            if host not in {config.allowed_host, f"{config.allowed_host}:{config.allowed_port}"}:
                raise ProxyError("Host header does not match CONNECT target")
    return remainder


def _remaining(deadline: float, monotonic: Callable[[], float]) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ProxyError("proxy handshake reached its total deadline")
    return remaining


def _recv_before_deadline(
    connection: socket.socket,
    size: int,
    deadline: float,
    monotonic: Callable[[], float],
) -> bytes:
    connection.settimeout(_remaining(deadline, monotonic))
    try:
        return connection.recv(size)
    except (socket.timeout, TimeoutError) as exc:
        raise ProxyError("proxy handshake reached its total deadline") from exc


def _read_connect(
    connection: socket.socket,
    config: ProxyConfig,
    deadline: float,
    monotonic: Callable[[], float],
) -> bytes:
    request = bytearray()
    marker = b"\r\n\r\n"
    while marker not in request:
        if len(request) >= config.max_header_bytes:
            raise ProxyError("proxy request headers exceed their cap")
        chunk = _recv_before_deadline(
            connection,
            min(4096, config.max_header_bytes + 1 - len(request)),
            deadline,
            monotonic,
        )
        if not chunk:
            raise ProxyError("proxy request ended before its headers")
        request.extend(chunk)
    return parse_connect_request(bytes(request), config)


def _take(raw: bytes, offset: int, length: int) -> tuple[bytes, int]:
    end = offset + length
    if length < 0 or end > len(raw):
        raise ProxyError("TLS ClientHello is truncated")
    return raw[offset:end], end


def validate_client_hello(raw: bytes, config: ProxyConfig) -> None:
    """Require a complete TLS ClientHello whose SNI is the configured host."""
    if not raw or len(raw) > config.max_client_hello_bytes:
        raise ProxyError("TLS ClientHello size is invalid")
    handshake = bytearray()
    offset = 0
    expected_handshake_length: int | None = None
    while offset + 5 <= len(raw):
        content_type = raw[offset]
        record_length = int.from_bytes(raw[offset + 3 : offset + 5], "big")
        record, next_offset = _take(raw, offset + 5, record_length)
        if content_type != 22:
            raise ProxyError("TLS ClientHello record type is invalid")
        handshake.extend(record)
        offset = next_offset
        if len(handshake) >= 4 and expected_handshake_length is None:
            if handshake[0] != 1:
                raise ProxyError("first TLS handshake message is not ClientHello")
            expected_handshake_length = int.from_bytes(handshake[1:4], "big") + 4
        if expected_handshake_length is not None and len(handshake) >= expected_handshake_length:
            break
    if expected_handshake_length is None or len(handshake) < expected_handshake_length:
        raise ProxyError("TLS ClientHello is incomplete")

    hello = bytes(handshake[4:expected_handshake_length])
    cursor = 0
    _legacy_version, cursor = _take(hello, cursor, 2)
    _random, cursor = _take(hello, cursor, 32)
    session_length_raw, cursor = _take(hello, cursor, 1)
    _session, cursor = _take(hello, cursor, session_length_raw[0])
    cipher_length_raw, cursor = _take(hello, cursor, 2)
    cipher_length = int.from_bytes(cipher_length_raw, "big")
    if cipher_length < 2 or cipher_length % 2:
        raise ProxyError("TLS ClientHello cipher list is invalid")
    _ciphers, cursor = _take(hello, cursor, cipher_length)
    compression_length_raw, cursor = _take(hello, cursor, 1)
    _compression, cursor = _take(hello, cursor, compression_length_raw[0])
    extensions_length_raw, cursor = _take(hello, cursor, 2)
    extensions_length = int.from_bytes(extensions_length_raw, "big")
    extensions, cursor = _take(hello, cursor, extensions_length)
    if cursor != len(hello):
        raise ProxyError("TLS ClientHello has trailing bytes")

    names: list[str] = []
    extension_cursor = 0
    while extension_cursor < len(extensions):
        extension_type_raw, extension_cursor = _take(extensions, extension_cursor, 2)
        extension_length_raw, extension_cursor = _take(extensions, extension_cursor, 2)
        extension_data, extension_cursor = _take(
            extensions,
            extension_cursor,
            int.from_bytes(extension_length_raw, "big"),
        )
        if int.from_bytes(extension_type_raw, "big") != 0:
            continue
        if len(extension_data) < 2 or int.from_bytes(extension_data[:2], "big") != len(extension_data) - 2:
            raise ProxyError("TLS SNI list is invalid")
        name_cursor = 2
        while name_cursor < len(extension_data):
            name_type_raw, name_cursor = _take(extension_data, name_cursor, 1)
            name_length_raw, name_cursor = _take(extension_data, name_cursor, 2)
            name_raw, name_cursor = _take(
                extension_data,
                name_cursor,
                int.from_bytes(name_length_raw, "big"),
            )
            if name_type_raw[0] != 0:
                continue
            try:
                names.append(name_raw.decode("ascii", errors="strict").lower())
            except UnicodeDecodeError as exc:
                raise ProxyError("TLS SNI is not ASCII") from exc
    if names != [config.allowed_host]:
        raise PermissionError("TLS SNI is not allowlisted")


def _read_client_hello(
    connection: socket.socket,
    config: ProxyConfig,
    initial: bytes,
    deadline: float,
    monotonic: Callable[[], float],
) -> bytes:
    collected = bytearray(initial)
    while len(collected) <= config.max_client_hello_bytes:
        try:
            validate_client_hello(bytes(collected), config)
            return bytes(collected)
        except PermissionError:
            raise
        except ProxyError:
            pass
        chunk = _recv_before_deadline(
            connection,
            min(4096, config.max_client_hello_bytes + 1 - len(collected)),
            deadline,
            monotonic,
        )
        if not chunk:
            raise ProxyError("TLS ClientHello ended before validation")
        collected.extend(chunk)
    raise ProxyError("TLS ClientHello exceeds its cap")


def _relay(client: socket.socket, remote: socket.socket, config: ProxyConfig, initial: bytes) -> None:
    total = 0
    if initial:
        remote.sendall(initial)
        total += len(initial)
    deadline = time.monotonic() + config.idle_timeout_seconds
    while total <= config.max_tunnel_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProxyError("proxy tunnel reached its idle timeout")
        readable, _, _ = select.select([client, remote], [], [], remaining)
        if not readable:
            raise ProxyError("proxy tunnel reached its idle timeout")
        for source in readable:
            target = remote if source is client else client
            chunk = source.recv(65536)
            if not chunk:
                return
            total += len(chunk)
            if total > config.max_tunnel_bytes:
                raise ProxyError("proxy tunnel exceeds its byte cap")
            target.sendall(chunk)
            deadline = time.monotonic() + config.idle_timeout_seconds


def peer_uid(connection: socket.socket) -> int:
    """Return the kernel-authenticated UID for one connected Unix peer."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise ProxyError("SO_PEERCRED is unavailable")
    size = struct.calcsize("3i")
    try:
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
        _pid, uid, _gid = struct.unpack("3i", credentials)
    except (OSError, struct.error) as exc:
        raise ProxyError("proxy peer credentials are unavailable") from exc
    return uid


def handle_connection(
    client: socket.socket,
    config: ProxyConfig,
    *,
    remote_factory: Callable[[tuple[str, int], float], socket.socket] = socket.create_connection,
    peer_uid_getter: Callable[[socket.socket], int] = peer_uid,
    monotonic: Callable[[], float] = time.monotonic,
    authenticate: bool = True,
) -> None:
    if authenticate:
        try:
            if peer_uid_getter(client) != config.expected_client_uid:
                return
        except (OSError, ProxyError):
            return
    deadline = monotonic() + config.connect_timeout_seconds
    try:
        initial = _read_connect(client, config, deadline, monotonic)
    except PermissionError:
        _send_status(client, b"403 Forbidden")
        return
    except (ProxyError, OSError):
        _send_status(client, b"400 Bad Request")
        return
    try:
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        client_hello = _read_client_hello(
            client,
            config,
            initial,
            deadline,
            monotonic,
        )
    except (OSError, ProxyError, PermissionError):
        return
    try:
        remote = remote_factory(
            (config.allowed_host, config.allowed_port),
            config.connect_timeout_seconds,
        )
    except OSError:
        return
    try:
        client.settimeout(config.idle_timeout_seconds)
        remote.settimeout(config.idle_timeout_seconds)
        _relay(client, remote, config, client_hello)
    except (OSError, ProxyError):
        return
    finally:
        remote.close()


def activated_listener(config: ProxyConfig) -> socket.socket:
    """Claim and validate the single descriptor passed by systemd."""
    try:
        listen_pid = int(os.environ.get("LISTEN_PID", ""), 10)
        listen_fds = int(os.environ.get("LISTEN_FDS", ""), 10)
    except ValueError as exc:
        raise ConfigError("systemd socket activation metadata is invalid") from exc
    if listen_pid != os.getpid() or listen_fds != 1:
        raise ConfigError("exactly one systemd activation socket is required")
    listener = socket.socket(fileno=SYSTEMD_LISTEN_FDS_START)
    try:
        metadata = os.fstat(listener.fileno())
        if (
            listener.family != socket.AF_UNIX
            or listener.type & socket.SOCK_STREAM != socket.SOCK_STREAM
            or not stat.S_ISSOCK(metadata.st_mode)
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getsockname() != str(config.socket_path)
        ):
            raise ConfigError("systemd activation socket is not the allowlisted listener")
    except BaseException:
        listener.close()
        raise
    return listener


def _serve_client(
    client: socket.socket,
    config: ProxyConfig,
    slots: threading.BoundedSemaphore,
    handler: Callable[..., None],
) -> None:
    try:
        with client:
            handler(client, config, authenticate=False)
    except Exception as exc:  # contain bugs and hostile client edge cases
        LOGGER.warning("proxy_client_failed class=%s", type(exc).__name__)
    finally:
        slots.release()


def _close_client(client: socket.socket) -> None:
    try:
        client.close()
    except OSError:
        pass


def serve(
    listener: socket.socket,
    config: ProxyConfig,
    stopped: threading.Event,
    *,
    handler: Callable[..., None] = handle_connection,
) -> None:
    """Accept authenticated peers concurrently without client-to-loop failure."""
    listener.settimeout(1.0)
    slots = threading.BoundedSemaphore(MAX_CONCURRENT_CLIENTS)
    LOGGER.info("proxy_ready socket=activated")
    while not stopped.is_set():
        try:
            client, _address = listener.accept()
        except socket.timeout:
            continue
        except OSError as exc:
            if stopped.is_set():
                break
            raise ProxyError("proxy listener failed") from exc
        try:
            authorized = peer_uid(client) == config.expected_client_uid
        except (OSError, ProxyError):
            authorized = False
        if not authorized or not slots.acquire(blocking=False):
            _close_client(client)
            continue
        try:
            worker = threading.Thread(
                target=_serve_client,
                args=(client, config, slots, handler),
                daemon=True,
            )
            worker.start()
        except Exception:
            _close_client(client)
            slots.release()
            LOGGER.warning("proxy_client_failed class=ThreadStartError")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Allowlist watcher HTTPS CONNECT egress")
    parser.add_argument("--config", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        config = load_proxy_config(args.config)
        listener = activated_listener(config)
    except (ConfigError, OSError) as exc:
        LOGGER.error("proxy_startup_failed class=%s", type(exc).__name__)
        return 2
    stopped = threading.Event()

    def stop(_signum: int, _frame: object) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        with listener:
            serve(listener, config, stopped)
    except (ProxyError, OSError) as exc:
        LOGGER.error("proxy_failed class=%s", type(exc).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
