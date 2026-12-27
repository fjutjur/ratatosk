"""Credential-free provisioning check for the watcher egress boundary."""

from __future__ import annotations

import argparse
import http.client
import os
import pwd
import socket
import ssl
from pathlib import Path

from .common import ConfigError
from .egress_proxy import ProxyConfig, load_proxy_config
from .linear import UnixProxyHTTPSConnection


def _response_head(connection: socket.socket, cap: int = 4096) -> bytes:
    with connection.makefile("rb") as response:
        head = response.readline(cap + 1)
    if len(head) > cap or not head.endswith(b"\r\n"):
        return b""
    return head.removesuffix(b"\r\n")


def _proxy_status(config: ProxyConfig, target: str) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(config.socket_path))
        connection.sendall(
            f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii")
        )
        return _response_head(connection)


def _linear_tls_reachable(config: ProxyConfig) -> bool:
    connection = UnixProxyHTTPSConnection(
        config.allowed_host,
        proxy_socket=config.socket_path,
        timeout=10,
        context=ssl.create_default_context(),
    )
    try:
        connection.request(
            "POST",
            "/graphql",
            body=b'{"query":"query RatatoskEgressCheck { __typename }"}',
            headers={"Content-Type": "application/json", "User-Agent": "Ratatosk-Egress-Check/1"},
        )
        response = connection.getresponse()
        response.read(4096)
        return 100 <= response.status <= 499
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return False
    finally:
        connection.close()


def check(config: ProxyConfig, expected_user: str) -> bool:
    try:
        expected_uid = pwd.getpwnam(expected_user).pw_uid
    except KeyError as exc:
        raise ConfigError("expected watcher account does not exist") from exc
    if config.expected_client_uid != expected_uid:
        raise ConfigError("proxy client account does not match expected watcher account")
    if os.geteuid() != expected_uid:
        raise ConfigError("egress check must run as the watcher account")

    direct_denied = False
    try:
        connection = socket.create_connection(("1.1.1.1", 443), timeout=2)
    except OSError:
        direct_denied = True
    else:
        connection.close()
    if not direct_denied:
        return False

    denied = _proxy_status(config, "example.invalid:443")
    if not denied.startswith(b"HTTP/1.1 403"):
        return False
    return _linear_tls_reachable(config)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify Ratatosk's credential-free egress denial")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--expected-user", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_proxy_config(args.config)
        passed = check(config, args.expected_user)
    except (ConfigError, OSError):
        return 2
    print("ratatosk egress check: PASS" if passed else "ratatosk egress check: FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
