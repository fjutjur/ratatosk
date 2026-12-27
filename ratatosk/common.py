"""Small, dependency-free primitives shared by the watcher and reader."""

from __future__ import annotations

import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any


# Linear returns at most 250 nodes per page; the snapshot is one page by design.
SNAPSHOT_ISSUE_MAX = 250

# Open before inspecting the descriptor, even when the path names a FIFO.
REGULAR_READ_FLAGS = (
    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
)


class RatatoskError(Exception):
    """Base class for expected, safely reportable failures."""


class ConfigError(RatatoskError):
    """Configuration is invalid or insufficiently trusted."""


class DataError(RatatoskError):
    """Untrusted input failed closed."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DataError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise DataError("invalid JSON")


def strict_json_bytes(raw: bytes, *, max_bytes: int) -> Any:
    """Decode bounded UTF-8 JSON, rejecting duplicate keys and non-JSON constants."""
    if not raw or len(raw) > max_bytes:
        raise DataError("JSON size outside allowed bounds")
    try:
        text = raw.decode("utf-8", errors="strict")
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise DataError("invalid JSON") from exc


def canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("ascii")


def require_exact_keys(value: object, expected: set[str], where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DataError(f"{where} must be an object")
    actual = set(value)
    if actual != expected:
        raise DataError(f"{where} has an invalid key set")
    return value


def is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def atomic_write(
    path: Path,
    raw: bytes,
    *,
    mode: int,
    max_bytes: int,
    fsync_parent: bool = True,
) -> None:
    """Flush and atomically rename a capped file from its destination directory.

    Persistent state keeps the default parent-directory fsync. Ephemeral relay
    directories can disable it so a publisher with write/execute-only directory
    access does not need permission to list the directory.
    """
    if not raw or len(raw) > max_bytes:
        raise DataError("serialized file size outside allowed bounds")
    parent = path.parent
    if not path.is_absolute() or not parent.is_dir():
        raise DataError("atomic-write destination directory is unavailable")

    fd = -1
    temporary = ""
    try:
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=parent)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            fd = -1
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = ""
        if fsync_parent:
            directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        if temporary:
            Path(temporary).unlink(missing_ok=True)


def secure_read(
    path: Path,
    *,
    max_bytes: int,
    expected_uid: int,
    expected_gid: int,
    expected_mode: int,
) -> bytes:
    """Open without following symlinks, validate metadata, then read through the fd."""
    try:
        fd = os.open(path, REGULAR_READ_FLAGS)
    except OSError as exc:
        raise DataError("trusted file could not be opened") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise DataError("trusted file is not a single-link regular file")
        if metadata.st_uid != expected_uid or metadata.st_gid != expected_gid:
            raise DataError("trusted file ownership mismatch")
        if stat.S_IMODE(metadata.st_mode) != expected_mode:
            raise DataError("trusted file mode mismatch")
        if metadata.st_size < 1 or metadata.st_size > max_bytes:
            raise DataError("trusted file size outside allowed bounds")
        raw = bytearray()
        while len(raw) <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) != metadata.st_size or len(raw) > max_bytes:
            raise DataError("trusted file changed or exceeded its size cap")
        return bytes(raw)
    finally:
        os.close(fd)


def load_trusted_config(path: Path, *, max_bytes: int = 65536) -> Any:
    """Read a root- or caller-owned config that no other account may modify."""
    try:
        fd = os.open(path, REGULAR_READ_FLAGS)
    except OSError as exc:
        raise ConfigError("configuration could not be opened") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ConfigError("configuration must be a single-link regular file")
        if metadata.st_uid not in {0, os.geteuid()}:
            raise ConfigError("configuration owner is not trusted")
        if stat.S_IMODE(metadata.st_mode) & 0o022:
            raise ConfigError("configuration is writable by group or other")
        if metadata.st_size < 1 or metadata.st_size > max_bytes:
            raise ConfigError("configuration size outside allowed bounds")
        raw = bytearray()
        while len(raw) <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) != metadata.st_size or len(raw) > max_bytes:
            raise ConfigError("configuration changed or exceeded its size cap")
    finally:
        os.close(fd)
    try:
        return strict_json_bytes(bytes(raw), max_bytes=max_bytes)
    except DataError as exc:
        raise ConfigError("configuration JSON is invalid") from exc
