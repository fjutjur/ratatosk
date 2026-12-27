"""Trusted relay reader with persistent tmux and bounded log backends."""

from __future__ import annotations

import argparse
import fcntl
import grp
import logging
import os
import pwd
import stat
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from .common import DataError, RatatoskError, atomic_write, canonical_json_bytes, secure_read, strict_json_bytes
from .config import LogDelivery, ReaderConfig, ReaderLaneConfig, TmuxDelivery, load_reader_config
from .heartbeat import Liveness, check_heartbeat
from .relay import render_display, render_layout_data, render_pending_status, validate_relay


LOGGER = logging.getLogger("ratatosk.reader")
RECEIPT_SCHEMA_VERSION = 2
LEGACY_RECEIPT_SCHEMA_VERSION = 1
DELIVERY_AMBIGUOUS_FLAG = "delivery_ambiguous"
MAX_AMBIGUOUS_SEQUENCES = 32
TMUX_STATUS_OPTION = "@ratatosk_pending"
TMUX_LAYOUT_PREFIX = "@ratatosk_"
TMUX_STDERR_MAX_BYTES = 512
# tmux 3.6a reports an absent target session or server with these fixed lines.
# Any other failure text remains a delivery fault.
TMUX_NO_SERVER_PREFIX = b"no server running on "
TMUX_CONNECT_PREFIX = b"error connecting to "
TMUX_CONNECT_ABSENT_SUFFIX = b" (No such file or directory)"
# tmux creates its per-user socket directory before it connects. A host cleaner may
# age that directory out while no server runs, and the sandboxed reader sees a
# read-only parent. Only that exact errno means "absent"; other errnos stay failures.
TMUX_SOCKET_DIR_PREFIX = b"couldn't create directory "
TMUX_SOCKET_DIR_ABSENT_SUFFIX = b" (Read-only file system)"
# A lane without a relay file holds no issue that the watcher has published.
NO_RELAY: dict[str, Any] = {"issues": ()}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DeliveryError(RatatoskError):
    """A validated record could not be delivered through its trusted backend."""


class SessionAbsent(RatatoskError):
    """The exact tmux session or its server does not exist yet; delivery waits."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"tmux delivery is waiting: {reason}")
        self.reason = reason


def _absent_reason(stderr: bytes | None, session: str) -> str | None:
    """Classify tmux's one-line error without logging or relaying its text."""
    lines = (stderr or b"")[:TMUX_STDERR_MAX_BYTES].splitlines()
    if len(lines) != 1:
        return None
    line = lines[0]
    if line == b"no such session: =" + session.encode("ascii") + b":":
        return "no_session"
    if (
        line.startswith(TMUX_NO_SERVER_PREFIX)
        or (line.startswith(TMUX_CONNECT_PREFIX) and line.endswith(TMUX_CONNECT_ABSENT_SUFFIX))
        or (
            line.startswith(TMUX_SOCKET_DIR_PREFIX)
            and line.endswith(TMUX_SOCKET_DIR_ABSENT_SUFFIX)
        )
    ):
        return "no_server"
    return None


@dataclass(frozen=True)
class ReceiptState:
    last_delivered_sequence: int
    in_progress_sequence: int | None
    ambiguous_sequences: tuple[int, ...]

    @property
    def finalized_sequence(self) -> int:
        return max((self.last_delivered_sequence, *self.ambiguous_sequences))


def _identity(owner: str, group: str) -> tuple[int, int]:
    try:
        return pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid
    except KeyError as exc:
        raise DataError("configured relay identity does not exist") from exc


@contextmanager
def _receipt_lock(path: Path) -> Iterator[None]:
    lock_path = Path(str(path) + ".lock")
    if not lock_path.parent.is_dir():
        raise DataError("receipt directory is unavailable")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise DataError("receipt lock could not be opened") from exc
    try:
        metadata = os.fstat(fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise DataError("receipt lock metadata is unsafe")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _load_receipt(path: Path, lane_id: str, max_bytes: int) -> ReceiptState:
    if not path.exists():
        return ReceiptState(0, None, ())
    raw = secure_read(
        path,
        max_bytes=max_bytes,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
        expected_mode=0o600,
    )
    receipt = strict_json_bytes(raw, max_bytes=max_bytes)
    if not isinstance(receipt, dict):
        raise DataError("receipt state schema is invalid")
    version = receipt.get("schema_version")
    if version == LEGACY_RECEIPT_SCHEMA_VERSION and not isinstance(version, bool):
        if set(receipt) != {"schema_version", "lane", "last_sequence"}:
            raise DataError("legacy receipt state schema is invalid")
        sequence = receipt["last_sequence"]
        if (
            receipt["lane"] != lane_id
            or not isinstance(sequence, int)
            or isinstance(sequence, bool)
            or not 1 <= sequence <= (2**63 - 1)
        ):
            raise DataError("legacy receipt state tokens are invalid")
        return ReceiptState(sequence, None, ())
    if version != RECEIPT_SCHEMA_VERSION or isinstance(version, bool):
        raise DataError("receipt state version is unsupported")
    if set(receipt) != {
        "schema_version",
        "lane",
        "last_delivered_sequence",
        "in_progress_sequence",
        "ambiguous_sequences",
    }:
        raise DataError("receipt state schema is invalid")
    last_delivered = receipt["last_delivered_sequence"]
    in_progress = receipt["in_progress_sequence"]
    ambiguous = receipt["ambiguous_sequences"]
    if (
        receipt["lane"] != lane_id
        or not isinstance(last_delivered, int)
        or isinstance(last_delivered, bool)
        or not 0 <= last_delivered <= (2**63 - 1)
    ):
        raise DataError("receipt state tokens are invalid")
    if in_progress is not None and (
        not isinstance(in_progress, int)
        or isinstance(in_progress, bool)
        or not 1 <= in_progress <= (2**63 - 1)
    ):
        raise DataError("receipt in-progress sequence is invalid")
    if (
        not isinstance(ambiguous, list)
        or len(ambiguous) > MAX_AMBIGUOUS_SEQUENCES
        or any(
            not isinstance(sequence, int)
            or isinstance(sequence, bool)
            or not 1 <= sequence <= (2**63 - 1)
            for sequence in ambiguous
        )
        or ambiguous != sorted(set(ambiguous))
    ):
        raise DataError("receipt ambiguous sequences are invalid")
    state = ReceiptState(last_delivered, in_progress, tuple(ambiguous))
    if in_progress is not None and in_progress <= state.finalized_sequence:
        raise DataError("receipt in-progress sequence is already finalized")
    return state


def _save_receipt(path: Path, lane_id: str, receipt: ReceiptState, max_bytes: int) -> None:
    raw = canonical_json_bytes(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "lane": lane_id,
            "last_delivered_sequence": receipt.last_delivered_sequence,
            "in_progress_sequence": receipt.in_progress_sequence,
            "ambiguous_sequences": list(receipt.ambiguous_sequences),
        }
    )
    atomic_write(path, raw, mode=0o600, max_bytes=max_bytes)


def deliver_tmux_status(
    delivery: TmuxDelivery,
    marker: str,
    *,
    layout: dict[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> None:
    """Write the fixed options in one tmux command sequence, ``@ratatosk_pending`` last.

    ``;`` is a separate argument, so tmux splits the sequence itself; no shell is involved.
    tmux stops the sequence at its first error, so an absent session reports one line.
    """
    target = f"={delivery.session}:"
    args = [str(delivery.binary)]
    if delivery.socket_name is not None:
        args.extend(["-L", delivery.socket_name])
    for name, value in (layout or {}).items():
        args.extend(["set-option", "-t", target, TMUX_LAYOUT_PREFIX + name, value, ";"])
    args.extend(["set-option", "-t", target, TMUX_STATUS_OPTION, marker])
    environment = {
        "HOME": pwd.getpwuid(os.geteuid()).pw_dir,
        "LANG": "C",
        "PATH": "/usr/bin:/bin",
    }
    if delivery.socket_directory is not None:
        environment["TMUX_TMPDIR"] = str(delivery.socket_directory)
    try:
        result = runner(
            args,
            check=False,
            close_fds=True,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=delivery.timeout_seconds,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeliveryError("tmux status delivery failed") from exc
    if result.returncode != 0:
        reason = _absent_reason(result.stderr, delivery.session)
        if reason is not None:
            raise SessionAbsent(reason)
        raise DeliveryError("tmux status delivery returned failure")


def _write_all(fd: int, raw: bytes) -> None:
    offset = 0
    while offset < len(raw):
        written = os.write(fd, raw[offset:])
        if written <= 0:
            raise DeliveryError("log delivery write failed")
        offset += written


def deliver_log(delivery: LogDelivery, message: str) -> None:
    owner_uid, group_gid = _identity(delivery.expected_owner, delivery.expected_group)
    flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(delivery.path, flags)
    except OSError as exc:
        raise DeliveryError("log delivery file could not be opened") from exc
    try:
        metadata = os.fstat(fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != owner_uid
            or metadata.st_gid != group_gid
            or stat.S_IMODE(metadata.st_mode) != delivery.expected_mode
        ):
            raise DeliveryError("log delivery metadata is unsafe")
        fcntl.flock(fd, fcntl.LOCK_EX)
        metadata = os.fstat(fd)
        raw = message.encode("ascii") + b"\n"
        if metadata.st_size + len(raw) > delivery.max_bytes:
            raise DeliveryError("log delivery reached its configured cap")
        _write_all(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)


def _watcher_stale(
    config: ReaderConfig,
    lane: ReaderLaneConfig,
    clock: Callable[[], datetime],
) -> bool | None:
    """Judge the watcher heartbeat beside the lane's relay.

    ``None`` means unchecked: the configuration names no bound, or the lane delivers to a
    log, whose one-shot events have no persistent state to mark. Anything but a fresh
    heartbeat is stale.
    """
    if config.heartbeat_max_age_seconds is None or not isinstance(lane.delivery, TmuxDelivery):
        return None
    uid, gid = _identity(lane.expected_owner, lane.expected_group)
    try:
        liveness = check_heartbeat(
            lane.relay_path.parent,
            lane_id=lane.id,
            expected_uid=uid,
            expected_gid=gid,
            expected_mode=lane.expected_mode,
            max_age_seconds=config.heartbeat_max_age_seconds,
            now=clock(),
        )
    except PermissionError:
        liveness = Liveness("invalid")
    if liveness.fresh:
        return False
    LOGGER.warning("reader_watcher_silent lane=%s heartbeat=%s", lane.id, liveness.state)
    return True


def reconcile_without_relay(
    config: ReaderConfig,
    lane: ReaderLaneConfig,
    *,
    tmux_runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
    clock: Callable[[], datetime] = _utc_now,
) -> bool:
    """Set a relay-less tmux lane's marker from the heartbeat alone; False when unchecked.

    The watcher writes a relay only when its lane changes, so a lane that never held an
    issue has none. A fresh heartbeat then proves the lane is clear; any other heartbeat
    shows the fixed stale marker. Without a bound the lane keeps waiting, as before.
    """
    if config.heartbeat_max_age_seconds is None or not isinstance(lane.delivery, TmuxDelivery):
        # Unchecked lanes keep waiting and touch nothing, not even the receipt lock.
        return False
    with _receipt_lock(lane.receipt_path):
        if os.path.lexists(lane.relay_path):
            # A relay landed since the caller looked; its own path-unit run delivers it.
            return False
        stale = bool(_watcher_stale(config, lane, clock))
        deliver_tmux_status(
            lane.delivery,
            render_pending_status(NO_RELAY, stale=stale),
            layout=render_layout_data(NO_RELAY, stale=stale),
            runner=tmux_runner,
        )
        return True


def _ambiguous_message(lane_id: str, sequence: int) -> str:
    return (
        f"Ratatosk lane={lane_id} seq={sequence} "
        f"validation={DELIVERY_AMBIGUOUS_FLAG}"
    )


def process_lane(
    config: ReaderConfig,
    lane: ReaderLaneConfig,
    *,
    tmux_runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
    before_delivery: Callable[[], None] | None = None,
    after_delivery: Callable[[], None] | None = None,
    clock: Callable[[], datetime] = _utc_now,
) -> bool:
    """Reconcile tmux state, or deliver a one-shot log event at most once."""
    with _receipt_lock(lane.receipt_path):
        uid, gid = _identity(lane.expected_owner, lane.expected_group)
        raw = secure_read(
            lane.relay_path,
            max_bytes=config.relay_max_bytes,
            expected_uid=uid,
            expected_gid=gid,
            expected_mode=lane.expected_mode,
        )
        record = validate_relay(
            strict_json_bytes(raw, max_bytes=config.relay_max_bytes),
            allowed_lane=lane.id,
        )
        receipt = _load_receipt(lane.receipt_path, lane.id, config.receipt_max_bytes)
        if isinstance(lane.delivery, TmuxDelivery):
            if record["sequence"] < receipt.finalized_sequence:
                return False
            if (
                receipt.in_progress_sequence is not None
                and record["sequence"] < receipt.in_progress_sequence
            ):
                raise DataError("relay sequence precedes an interrupted delivery")

            stale = _watcher_stale(config, lane, clock)
            marker = render_pending_status(record, stale=bool(stale))
            layout = render_layout_data(record, stale=stale)
            if before_delivery is not None:
                before_delivery()
            deliver_tmux_status(
                lane.delivery,
                marker,
                layout=layout,
                runner=tmux_runner,
            )
            if after_delivery is not None:
                after_delivery()

            advanced = (
                record["sequence"] > receipt.finalized_sequence
                or receipt.in_progress_sequence is not None
            )
            reconciled = replace(
                receipt,
                last_delivered_sequence=max(
                    receipt.last_delivered_sequence,
                    record["sequence"],
                ),
                in_progress_sequence=None,
                ambiguous_sequences=tuple(
                    sequence
                    for sequence in receipt.ambiguous_sequences
                    if sequence > record["sequence"]
                ),
            )
            if reconciled != receipt:
                _save_receipt(
                    lane.receipt_path,
                    lane.id,
                    reconciled,
                    config.receipt_max_bytes,
                )
            return advanced

        delivered = False
        if receipt.in_progress_sequence is not None:
            interrupted = receipt.in_progress_sequence
            ambiguous = sorted(set((*receipt.ambiguous_sequences, interrupted)))[
                -MAX_AMBIGUOUS_SEQUENCES:
            ]
            receipt = replace(
                receipt,
                in_progress_sequence=None,
                ambiguous_sequences=tuple(ambiguous),
            )
            # Persist ambiguity first. A second interruption cannot replay either
            # the original event or this one-shot validation notification.
            _save_receipt(lane.receipt_path, lane.id, receipt, config.receipt_max_bytes)
            LOGGER.warning(
                "reader_validation lane=%s sequence=%d flag=%s",
                lane.id,
                interrupted,
                DELIVERY_AMBIGUOUS_FLAG,
            )
            deliver_log(lane.delivery, _ambiguous_message(lane.id, interrupted))
            delivered = True
        if record["sequence"] <= receipt.finalized_sequence:
            return delivered
        message = render_display(record)
        receipt = replace(
            receipt,
            in_progress_sequence=record["sequence"],
        )
        _save_receipt(lane.receipt_path, lane.id, receipt, config.receipt_max_bytes)
        if before_delivery is not None:
            before_delivery()
        deliver_log(lane.delivery, message)
        if after_delivery is not None:
            after_delivery()
        receipt = replace(
            receipt,
            last_delivered_sequence=record["sequence"],
            in_progress_sequence=None,
        )
        _save_receipt(lane.receipt_path, lane.id, receipt, config.receipt_max_bytes)
        return True


def process_all(
    config: ReaderConfig,
    *,
    tmux_runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
    clock: Callable[[], datetime] = _utc_now,
) -> tuple[int, int]:
    """Reconcile every available lane while containing per-lane failures."""
    delivered_count = 0
    failure_count = 0
    for lane_id in sorted(config.lanes):
        lane = config.lanes[lane_id]
        try:
            os.lstat(lane.relay_path)
        except FileNotFoundError:
            try:
                marked = reconcile_without_relay(config, lane, tmux_runner=tmux_runner, clock=clock)
            except SessionAbsent as exc:
                LOGGER.info("reader_waiting lane=%s reason=%s", lane.id, exc.reason)
                continue
            except (RatatoskError, OSError) as exc:
                failure_count += 1
                LOGGER.error("reader_failed lane=%s class=%s", lane.id, type(exc).__name__)
                continue
            if marked:
                LOGGER.info("reader_ok lane=%s delivered=no relay=none", lane.id)
            else:
                LOGGER.info("reader_waiting lane=%s", lane.id)
            continue
        except OSError as exc:
            failure_count += 1
            LOGGER.error("reader_failed lane=%s class=%s", lane.id, type(exc).__name__)
            continue
        try:
            delivered = process_lane(config, lane, tmux_runner=tmux_runner, clock=clock)
        except SessionAbsent as exc:
            LOGGER.info("reader_waiting lane=%s reason=%s", lane.id, exc.reason)
            continue
        except (RatatoskError, OSError) as exc:
            failure_count += 1
            LOGGER.error("reader_failed lane=%s class=%s", lane.id, type(exc).__name__)
            continue
        delivered_count += int(delivered)
        LOGGER.info(
            "reader_ok lane=%s delivered=%s",
            lane.id,
            "yes" if delivered else "no",
        )
    return delivered_count, failure_count


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate and deliver Ratatosk relays")
    parser.add_argument("--config", required=True, type=Path)
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--lane")
    scope.add_argument("--all", action="store_true", help="reconcile every configured lane")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        config = load_reader_config(args.config)
        if args.all:
            _delivered, failures = process_all(config)
            return 1 if failures else 0
        lane = config.lanes.get(args.lane)
        if lane is None:
            raise DataError("requested reader lane is not allowlisted")
        delivered = process_lane(config, lane)
    except SessionAbsent as exc:
        LOGGER.info("reader_waiting lane=%s reason=%s", args.lane, exc.reason)
        return 0
    except (RatatoskError, OSError) as exc:
        LOGGER.error("reader_failed lane=%s class=%s", args.lane, type(exc).__name__)
        return 1
    LOGGER.info("reader_ok lane=%s delivered=%s", lane.id, "yes" if delivered else "no")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
