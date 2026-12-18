"""Cross-platform JSONL rollout persistence store for codex-core."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
import tempfile
from collections.abc import AsyncIterator, Callable, Collection, Iterator, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any, Literal

from pydantic import TypeAdapter, ValidationError

from codex_core.memories import redact_data
from codex_core.paths import get_sessions_dir
from codex_protocol import (
    ProtocolEvent,
    Thread,
    ThreadMetadataUpdatedEvent,
    ThreadStartedEvent,
    TokenUsage,
    Turn,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
)

logger = logging.getLogger(__name__)

_EVENT_ADAPTER: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)

# Structural top-level event fields that must never be mangled during secret redaction.
_PRESERVED_EVENT_FIELDS: frozenset[str] = frozenset(
    {
        "type",
        "schema_version",
        "seq",
        "timestamp",
        "thread_id",
        "turn_id",
        "task_id",
        "item_id",
        "tool_call_id",
        "request_id",
        "status",
        "execution_status",
        "kind",
        "field",
        "decision",
        "code",
        "idempotency_key",
    }
)


@dataclass(slots=True)
class IdempotentTurnRecord:
    """Recovered durable state for a turn initiated with an ``idempotency_key``."""

    idempotency_key: str
    turn_id: str
    thread_id: str
    status: TurnStatus | None = None
    final_response: str = ""
    error: str | None = None
    usage: TokenUsage | None = None
    task_id: str | None = None
    is_continuation: bool = False
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_seconds: float | None = None
    tokens_per_second: float | None = None

    @property
    def is_terminal(self) -> bool:
        return self.status is not None and self.status.is_terminal

    def to_turn(self) -> Turn:
        """Convert this recovered record into a ``Turn`` model."""
        return Turn(
            id=self.turn_id,
            thread_id=self.thread_id,
            task_id=self.task_id,
            is_continuation=self.is_continuation,
            idempotency_key=self.idempotency_key,
            status=self.status if self.status is not None else TurnStatus.RUNNING,
            usage=self.usage.model_copy(deep=True) if self.usage is not None else TokenUsage(),
            duration_seconds=self.duration_seconds,
            tokens_per_second=self.tokens_per_second,
            error=self.error,
            created_at=self.started_at if self.started_at is not None else datetime.now(UTC),
            completed_at=self.completed_at,
        )


def _chmod_restrictive(path: Path, mode: int) -> None:
    """Apply restrictive POSIX permissions to ``path`` (best-effort; no-op on Windows)."""
    if sys.platform == "win32":
        return
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def _redact_event_payload(event: ProtocolEvent) -> dict[str, Any]:
    """Dump ``event`` to JSON-safe dict and redact secrets from non-structural fields."""
    raw: dict[str, Any] = event.model_dump(mode="json")
    redacted: dict[str, Any] = {}
    for key, value in raw.items():
        if key in _PRESERVED_EVENT_FIELDS:
            redacted[key] = value
        else:
            redacted[key] = redact_data(value)
    return redacted


def _serialize_event_line(event: ProtocolEvent) -> bytes:
    """Serialize a single ``ProtocolEvent`` to a redacted UTF-8 JSONL line."""
    payload_dict = _redact_event_payload(event)
    return (json.dumps(payload_dict, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def _thread_metadata_key(thread: Thread) -> tuple[Any, ...]:
    """Return a comparable tuple of all durable metadata fields on ``thread``."""
    return (
        thread.title,
        thread.cwd,
        thread.model,
        thread.provider,
        thread.reasoning_effort,
        thread.worktree_path,
        thread.parent_thread_id,
        thread.subagent_role,
        thread.archived,
        thread.ephemeral,
    )


def reconstruct_thread_from_events(events: Sequence[ProtocolEvent]) -> Thread | None:
    """Reconstruct the latest ``Thread`` metadata snapshot from ordered rollout events."""
    if not events:
        return None

    thread: Thread | None = None
    max_seq = 0
    for ev in events:
        if ev.seq > max_seq:
            max_seq = ev.seq
        if isinstance(ev, ThreadStartedEvent) and thread is None:
            thread = ev.thread.model_copy(deep=True)
        elif isinstance(ev, ThreadMetadataUpdatedEvent):
            if thread is None:
                thread = ev.thread.model_copy(deep=True)
            else:
                updated = ev.thread.model_copy(deep=True)
                updated.id = thread.id
                updated.created_at = thread.created_at
                thread = updated

    if thread is None:
        return None

    thread.last_seq = max(thread.last_seq, max_seq)
    thread.updated_at = events[-1].timestamp
    return thread


def reconstruct_idempotency_from_events(
    events: Sequence[ProtocolEvent],
) -> dict[str, IdempotentTurnRecord]:
    """Recover ``idempotency_key -> IdempotentTurnRecord`` from ordered rollout events."""
    by_key: dict[str, IdempotentTurnRecord] = {}
    key_by_turn_id: dict[str, str] = {}

    for ev in events:
        if isinstance(ev, TurnStartedEvent) and ev.idempotency_key:
            if ev.idempotency_key not in by_key:
                by_key[ev.idempotency_key] = IdempotentTurnRecord(
                    idempotency_key=ev.idempotency_key,
                    turn_id=ev.turn_id,
                    thread_id=ev.thread_id,
                    status=None,
                    task_id=ev.task_id,
                    is_continuation=ev.is_continuation,
                    started_at=ev.timestamp,
                )
                key_by_turn_id[ev.turn_id] = ev.idempotency_key
        elif isinstance(ev, TurnCompletedEvent):
            idem_key = key_by_turn_id.get(ev.turn_id)
            if idem_key is not None:
                rec = by_key[idem_key]
                rec.status = ev.status
                rec.final_response = ev.final_response
                rec.usage = ev.usage.model_copy(deep=True)
                rec.completed_at = ev.timestamp
                rec.duration_seconds = ev.duration_seconds
                rec.tokens_per_second = ev.tokens_per_second
        elif isinstance(ev, TurnFailedEvent):
            idem_key = key_by_turn_id.get(ev.turn_id)
            if idem_key is not None:
                rec = by_key[idem_key]
                rec.status = TurnStatus.FAILED
                rec.error = ev.error
                rec.completed_at = ev.timestamp

    return by_key


@dataclass(slots=True)
class PruneReport:
    """Summary returned by ``JsonlRolloutStore.prune_sessions``."""

    pruned_thread_ids: list[str]
    skipped_active_ids: list[str]
    freed_bytes: int
    dry_run: bool


@dataclass(slots=True)
class _RolloutFileStat:
    path: Path
    mtime: float
    mtime_ns: int
    size: int
    ino: int
    dev: int
    total_size_bytes: int


@dataclass(slots=True)
class _PruneCandidate:
    thread_id: str
    path: Path
    updated_at: datetime
    archived: bool
    size_bytes: int
    expected_ino: int
    expected_dev: int
    expected_size: int
    expected_mtime_ns: int
    expected_last_seq: int | None
    eligible_by_age: bool = False


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _primary_lock_path(rollout_path: Path) -> Path:
    """Return the canonical stable sidecar lock path (``<thread_id>.jsonl.lock``)."""
    return rollout_path.with_name(f"{rollout_path.name}.lock")


def _session_lock_paths(rollout_path: Path) -> tuple[Path, Path]:
    """Return candidate sidecar lock paths associated with ``rollout_path``."""
    return (
        rollout_path.with_suffix(".lock"),
        _primary_lock_path(rollout_path),
    )


def _try_lock_nonblocking_sync(file_obj: IO[bytes]) -> bool:
    """Attempt a non-blocking exclusive advisory lock on ``file_obj``.

    Fails closed (returns ``False``) on lock contention or any unexpected ``OSError``.
    """
    try:
        fd = file_obj.fileno()
        if sys.platform == "win32":
            import msvcrt

            file_obj.seek(0)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
    except OSError:
        return False


def _unlock_advisory_sync(file_obj: IO[bytes]) -> None:
    """Release an advisory lock held on ``file_obj`` (best-effort)."""
    with contextlib.suppress(OSError):
        fd = file_obj.fileno()
        if sys.platform == "win32":
            import msvcrt

            file_obj.seek(0)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)


def _is_file_locked_sync(path: Path) -> bool:
    """Non-blockingly probe whether ``path`` currently holds an advisory file lock.

    Fails closed (returns ``True``) on any unexpected ``OSError``; only
    ``FileNotFoundError`` indicates the file does not exist and is not locked.
    """
    try:
        with path.open("rb") as handle:
            if not _try_lock_nonblocking_sync(handle):
                return True
            _unlock_advisory_sync(handle)
            return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _is_session_locked_sync(rollout_path: Path) -> bool:
    """Return True if either the rollout file or a sidecar lock file is locked."""
    if _is_file_locked_sync(rollout_path):
        return True
    return any(_is_file_locked_sync(lock_path) for lock_path in _session_lock_paths(rollout_path))


@contextlib.asynccontextmanager
async def _allow_prune_guard() -> AsyncIterator[bool]:
    yield True


@contextlib.contextmanager
def _advisory_file_lock(file_obj: IO[bytes]) -> Iterator[None]:
    """Acquire an exclusive advisory lock on ``file_obj`` across Windows and POSIX."""
    fd = file_obj.fileno()
    if sys.platform == "win32":
        import msvcrt

        file_obj.seek(0)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            file_obj.flush()
            file_obj.seek(0)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            file_obj.flush()
            fcntl.flock(fd, fcntl.LOCK_UN)


class JsonlRolloutStore:
    """Pure JSONL-backed rollout store implementing the ``SessionStore`` contract.

    Each thread is stored at ``<sessions_dir>/<thread_id>.jsonl`` with one UTF-8
    JSON ``ProtocolEvent`` per line. Writes are serialized with both a per-thread
    ``asyncio.Lock`` and an OS advisory file lock.
    """

    def __init__(self, sessions_dir: Path | None = None) -> None:
        self._sessions_dir: Path = (
            sessions_dir.expanduser().resolve() if sessions_dir is not None else get_sessions_dir()
        )
        self._locks: dict[str, asyncio.Lock] = {}
        self._threads: dict[str, Thread] = {}
        self._turns: dict[str, Turn] = {}

    @property
    def sessions_dir(self) -> Path:
        return self._sessions_dir

    def _get_lock(self, thread_id: str) -> asyncio.Lock:
        lock = self._locks.get(thread_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[thread_id] = lock
        return lock

    def rollout_path(self, thread_id: str) -> Path:
        """Return the validated JSONL rollout path for ``thread_id``."""
        if not thread_id or Path(thread_id).name != thread_id or thread_id in {".", ".."}:
            raise ValueError(f"Invalid thread_id for rollout path: {thread_id!r}")
        return self._sessions_dir / f"{thread_id}.jsonl"

    def _lock_path(self, thread_id: str) -> Path:
        """Return the canonical sidecar lock path ``<thread_id>.jsonl.lock`` for ``thread_id``."""
        return _primary_lock_path(self.rollout_path(thread_id))

    def _append_line_sync(self, path: Path, payload: bytes, fsync: bool) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_restrictive(path.parent, 0o700)
        lock_path = _primary_lock_path(path)
        with lock_path.open("a+b") as lock_handle, _advisory_file_lock(lock_handle):
            _chmod_restrictive(lock_path, 0o600)
            with path.open("a+b") as handle, _advisory_file_lock(handle):
                handle.seek(0, os.SEEK_END)
                file_size = handle.tell()
                if file_size > 0:
                    handle.seek(file_size - 1)
                    if handle.read(1) != b"\n":
                        handle.seek(0)
                        raw = handle.read()
                        last_nl = raw.rfind(b"\n")
                        tail = raw[last_nl + 1 :].strip()
                        if tail:
                            try:
                                _EVENT_ADAPTER.validate_json(tail)
                            except (ValidationError, ValueError) as exc:
                                logger.warning(
                                    "Truncating incomplete final JSONL record before append "
                                    "at %s: %s",
                                    path,
                                    exc,
                                )
                                truncate_pos = last_nl + 1 if last_nl != -1 else 0
                                handle.seek(truncate_pos)
                                handle.truncate(truncate_pos)
                            else:
                                handle.seek(0, os.SEEK_END)
                                handle.write(b"\n")
                        else:
                            handle.seek(0, os.SEEK_END)
                            handle.write(b"\n")
                handle.seek(0, os.SEEK_END)
                handle.write(payload)
                handle.flush()
                if fsync:
                    os.fsync(handle.fileno())
            _chmod_restrictive(path, 0o600)

    def _replace_events_sync(self, path: Path, payload: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_restrictive(path.parent, 0o700)
        lock_path = _primary_lock_path(path)
        with lock_path.open("a+b") as lock_handle, _advisory_file_lock(lock_handle):
            _chmod_restrictive(lock_path, 0o600)
            tmp_fd, tmp_name = tempfile.mkstemp(
                dir=path.parent,
                prefix=f".{path.stem}.",
                suffix=".tmp",
            )
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(tmp_fd, "wb") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                _chmod_restrictive(tmp_path, 0o600)
                os.replace(tmp_path, path)
                _chmod_restrictive(path, 0o600)
            except BaseException:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
                raise

    def _unlink_sync(self, path: Path) -> bool:
        if not path.exists():
            return False
        lock_path = _primary_lock_path(path)
        existed = False
        with lock_path.open("a+b") as lock_handle, _advisory_file_lock(lock_handle):
            try:
                path.unlink()
                existed = True
            except FileNotFoundError:
                existed = False
            with contextlib.suppress(OSError):
                path.with_suffix(".lock").unlink()
        # Keep the canonical `<thread_id>.jsonl.lock` sidecar inode intact so
        # concurrent POSIX writers never race across unlinked/recreated lock inodes.
        return existed

    def _read_events_sync(self, path: Path, after_seq: int) -> list[ProtocolEvent]:
        if not path.exists():
            return []
        non_empty_lines: list[tuple[int, bytes]] = []
        with path.open("rb") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if stripped:
                    non_empty_lines.append((line_no, stripped))

        events: list[ProtocolEvent] = []
        last_idx = len(non_empty_lines) - 1
        for idx, (line_no, stripped) in enumerate(non_empty_lines):
            try:
                event = _EVENT_ADAPTER.validate_json(stripped)
            except (ValidationError, ValueError) as exc:
                if idx == last_idx:
                    logger.warning(
                        "Ignoring truncated final JSONL record at %s:%d: %s",
                        path,
                        line_no,
                        exc,
                    )
                    break
                raise
            if event.seq > after_seq:
                events.append(event)
        return events

    async def append_event(
        self,
        thread_id: str,
        event: ProtocolEvent,
        *,
        fsync: bool = False,
    ) -> None:
        """Atomically append one redacted ``ProtocolEvent`` line to the thread JSONL rollout."""
        path = self.rollout_path(thread_id)
        payload = _serialize_event_line(event)

        async with self._get_lock(thread_id):
            await asyncio.to_thread(self._append_line_sync, path, payload, fsync)

            if isinstance(event, ThreadStartedEvent | ThreadMetadataUpdatedEvent):
                thread_copy = event.thread.model_copy(deep=True)
                thread_copy.last_seq = max(thread_copy.last_seq, event.seq)
                self._threads[thread_id] = thread_copy
            elif thread_id in self._threads:
                cached = self._threads[thread_id]
                cached.last_seq = max(cached.last_seq, event.seq)
                cached.updated_at = event.timestamp

    async def read_events(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> list[ProtocolEvent]:
        """Read persisted events for ``thread_id`` with ``event.seq > after_seq``."""
        path = self.rollout_path(thread_id)
        async with self._get_lock(thread_id):
            return await asyncio.to_thread(self._read_events_sync, path, after_seq)

    async def reconstruct_thread(self, thread_id: str) -> Thread | None:
        """Reconstruct thread metadata from the JSONL rollout, applying metadata updates."""
        events = await self.read_events(thread_id, after_seq=0)
        thread = reconstruct_thread_from_events(events)
        if thread is None:
            return None
        self._threads[thread_id] = thread
        return thread.model_copy(deep=True)

    async def _reconstruct_thread(self, thread_id: str) -> Thread | None:
        return await self.reconstruct_thread(thread_id)

    async def reconstruct_idempotency_map(
        self,
        thread_id: str,
    ) -> dict[str, IdempotentTurnRecord]:
        """Recover ``idempotency_key -> IdempotentTurnRecord`` from the thread's rollout."""
        events = await self.read_events(thread_id, after_seq=0)
        return reconstruct_idempotency_from_events(events)

    async def save_thread(self, thread: Thread) -> None:
        """Persist thread metadata changes durably to JSONL and update in-memory cache."""
        thread_copy = thread.model_copy(deep=True)
        if thread_copy.ephemeral:
            self._threads[thread_copy.id] = thread_copy
            return

        path = self.rollout_path(thread_copy.id)
        async with self._get_lock(thread_copy.id):
            exists = await asyncio.to_thread(path.is_file)
            if not exists:
                self._threads[thread_copy.id] = thread_copy
                return

            baseline = self._threads.get(thread_copy.id)
            if baseline is None:
                disk_events = await asyncio.to_thread(self._read_events_sync, path, 0)
                baseline = reconstruct_thread_from_events(disk_events)

            if baseline is not None and _thread_metadata_key(baseline) == _thread_metadata_key(
                thread_copy
            ):
                self._threads[thread_copy.id] = thread_copy
                return

            base_seq = max(
                baseline.last_seq if baseline is not None else 0,
                thread_copy.last_seq,
            )
            next_seq = base_seq + 1
            thread_copy.last_seq = next_seq
            thread.last_seq = next_seq

            meta_event = ThreadMetadataUpdatedEvent(
                seq=next_seq,
                timestamp=thread_copy.updated_at,
                thread=thread_copy.model_copy(deep=True),
            )
            payload = _serialize_event_line(meta_event)
            await asyncio.to_thread(self._append_line_sync, path, payload, True)
            self._threads[thread_copy.id] = thread_copy

    async def get_thread(self, thread_id: str) -> Thread | None:
        """Return cached thread metadata or reconstruct it from the JSONL rollout."""
        cached = self._threads.get(thread_id)
        if cached is not None:
            return cached.model_copy(deep=True)
        return await self.reconstruct_thread(thread_id)

    def _list_rollout_ids_sync(self) -> list[str]:
        if not self._sessions_dir.exists():
            return []
        return sorted(path.stem for path in self._sessions_dir.glob("*.jsonl") if path.is_file())

    async def list_threads(self, *, include_archived: bool = False) -> list[Thread]:
        """List all known threads (in-memory and on-disk JSONL rollouts)."""
        disk_ids = await asyncio.to_thread(self._list_rollout_ids_sync)
        for thread_id in disk_ids:
            if thread_id not in self._threads:
                await self.reconstruct_thread(thread_id)

        threads = [
            thread.model_copy(deep=True)
            for thread in self._threads.values()
            if include_archived or not thread.archived
        ]
        threads.sort(key=lambda t: t.updated_at, reverse=True)
        return threads

    async def replace_events(self, thread_id: str, events: list[ProtocolEvent]) -> None:
        """Atomically replace a thread's JSONL rollout (temp + fsync + os.replace)."""
        path = self.rollout_path(thread_id)
        payload = b"".join(_serialize_event_line(ev) for ev in events)

        async with self._get_lock(thread_id):
            await asyncio.to_thread(self._replace_events_sync, path, payload)

            reconstructed = reconstruct_thread_from_events(events)
            if reconstructed is not None:
                max_seq = max((ev.seq for ev in events), default=0)
                has_metadata_event = any(
                    isinstance(ev, ThreadMetadataUpdatedEvent) for ev in events
                )
                existing = self._threads.get(thread_id)
                if existing is not None and not has_metadata_event:
                    reconstructed.archived = existing.archived
                reconstructed.last_seq = max_seq
                reconstructed.updated_at = events[-1].timestamp
                self._threads[thread_id] = reconstructed
            else:
                self._threads.pop(thread_id, None)

    def _evict_thread_cache(self, thread_id: str) -> bool:
        removed_cache = self._threads.pop(thread_id, None) is not None
        stale_turn_ids = [
            turn_id for turn_id, turn in self._turns.items() if turn.thread_id == thread_id
        ]
        for turn_id in stale_turn_ids:
            self._turns.pop(turn_id, None)
        return removed_cache

    def _list_rollout_files_with_stats_sync(self) -> list[_RolloutFileStat]:
        if not self._sessions_dir.exists():
            return []
        entries: list[_RolloutFileStat] = []
        for path in sorted(self._sessions_dir.glob("*.jsonl")):
            if not path.is_file():
                continue
            try:
                stat = path.stat()
            except OSError:
                continue
            size_bytes = stat.st_size
            legacy_lock_path = path.with_suffix(".lock")
            if legacy_lock_path != _primary_lock_path(path):
                with contextlib.suppress(OSError):
                    if legacy_lock_path.is_file():
                        size_bytes += legacy_lock_path.stat().st_size
            entries.append(
                _RolloutFileStat(
                    path=path,
                    mtime=stat.st_mtime,
                    mtime_ns=stat.st_mtime_ns,
                    size=stat.st_size,
                    ino=stat.st_ino,
                    dev=stat.st_dev,
                    total_size_bytes=size_bytes,
                )
            )
        return entries

    def _prune_single_session_locked_sync(
        self,
        candidate: _PruneCandidate,
        lock_path: Path,
        *,
        archived_only: bool,
        cutoff: datetime | None,
    ) -> tuple[Literal["pruned", "locked", "modified", "missing"], int]:
        """Acquire the exclusive sidecar lock, re-validate snapshot/eligibility, and unlink.

        Returns ``("pruned", freed_bytes)``, ``("locked", 0)`` (fail-closed on any
        contention or unexpected ``OSError``), ``("modified", 0)`` if the rollout was
        updated or became ineligible since candidate scan, or ``("missing", 0)`` if
        already gone.
        """
        jsonl_path = candidate.path
        try:
            if not jsonl_path.exists():
                return "missing", 0
        except OSError:
            return "locked", 0

        try:
            lock_handle = lock_path.open("a+b")
        except OSError:
            return "locked", 0

        lock_acquired = False
        try:
            if not _try_lock_nonblocking_sync(lock_handle):
                return "locked", 0
            lock_acquired = True

            # On POSIX, verify the locked descriptor still refers to the same inode on disk.
            if sys.platform != "win32":
                try:
                    fd_stat = os.fstat(lock_handle.fileno())
                    path_stat = os.stat(lock_path)
                except OSError:
                    return "locked", 0
                if (fd_stat.st_dev, fd_stat.st_ino) != (path_stat.st_dev, path_stat.st_ino):
                    return "locked", 0

            # While holding the canonical sidecar lock, also honor any legacy `.lock`
            # sidecar or direct advisory lock on the `.jsonl` file itself (fail-closed).
            legacy_lock_path = jsonl_path.with_suffix(".lock")
            if legacy_lock_path != lock_path and _is_file_locked_sync(legacy_lock_path):
                return "locked", 0
            if _is_file_locked_sync(jsonl_path):
                return "locked", 0

            try:
                jsonl_stat = os.stat(jsonl_path)
            except FileNotFoundError:
                return "missing", 0
            except OSError:
                return "locked", 0

            # Verify file identity, size, and mtime have not changed since candidate scan.
            if (
                jsonl_stat.st_dev != candidate.expected_dev
                or jsonl_stat.st_ino != candidate.expected_ino
                or jsonl_stat.st_size != candidate.expected_size
                or jsonl_stat.st_mtime_ns != candidate.expected_mtime_ns
            ):
                return "modified", 0

            # Re-read and reconstruct current metadata directly from disk under the lock.
            try:
                fresh_events = self._read_events_sync(jsonl_path, 0)
                fresh_thread = reconstruct_thread_from_events(fresh_events)
            except FileNotFoundError:
                return "missing", 0
            except (ValidationError, ValueError):
                fresh_thread = None
            except OSError:
                return "locked", 0

            if fresh_thread is not None:
                fresh_updated_at = _ensure_utc(fresh_thread.updated_at)
                fresh_archived = fresh_thread.archived
                fresh_last_seq: int | None = fresh_thread.last_seq
            else:
                fresh_updated_at = datetime.fromtimestamp(jsonl_stat.st_mtime, tz=UTC)
                fresh_archived = False
                fresh_last_seq = None

            if (
                fresh_last_seq != candidate.expected_last_seq
                or fresh_updated_at != candidate.updated_at
                or fresh_archived != candidate.archived
            ):
                return "modified", 0

            # Re-verify retention eligibility against fresh disk metadata.
            if archived_only and not fresh_archived:
                return "modified", 0
            if cutoff is not None and candidate.eligible_by_age and fresh_updated_at >= cutoff:
                return "modified", 0

            try:
                os.unlink(jsonl_path)
            except FileNotFoundError:
                return "missing", 0
            except OSError:
                return "locked", 0

            freed = jsonl_stat.st_size
            if legacy_lock_path != lock_path:
                try:
                    legacy_stat = os.stat(legacy_lock_path)
                    os.unlink(legacy_lock_path)
                    freed += legacy_stat.st_size
                except OSError:
                    pass
        finally:
            if lock_acquired:
                _unlock_advisory_sync(lock_handle)
            with contextlib.suppress(OSError):
                lock_handle.close()

        # Never unlink the canonical `<thread_id>.jsonl.lock` sidecar after unlock:
        # keeping the zero-byte lock artifact preserves a stable inode across concurrent
        # POSIX writers and prevents inode-unlink races.
        return "pruned", freed

    async def prune_sessions(
        self,
        *,
        retention_days: int | None = None,
        max_sessions: int | None = None,
        archived_only: bool = False,
        active_thread_ids: Collection[str] = (),
        dry_run: bool = False,
        now: datetime | None = None,
        acquire_thread_guard: Callable[[str], AbstractAsyncContextManager[bool]] | None = None,
    ) -> PruneReport:
        """Prune old or excess session JSONL rollouts under an opt-in retention policy.

        When both ``retention_days`` and ``max_sessions`` are ``None``, pruning is
        disabled and an empty ``PruneReport`` is returned without touching disk.
        """
        if retention_days is not None and (isinstance(retention_days, bool) or retention_days < 1):
            raise ValueError(f"retention_days must be >= 1, got {retention_days!r}")
        if max_sessions is not None and (isinstance(max_sessions, bool) or max_sessions < 1):
            raise ValueError(f"max_sessions must be >= 1, got {max_sessions!r}")
        if retention_days is None and max_sessions is None:
            return PruneReport(
                pruned_thread_ids=[],
                skipped_active_ids=[],
                freed_bytes=0,
                dry_run=dry_run,
            )

        raw_entries = await asyncio.to_thread(self._list_rollout_files_with_stats_sync)
        if not raw_entries:
            return PruneReport(
                pruned_thread_ids=[],
                skipped_active_ids=[],
                freed_bytes=0,
                dry_run=dry_run,
            )

        candidates: list[_PruneCandidate] = []
        for entry in raw_entries:
            path = entry.path
            thread_id = path.stem
            thread: Thread | None = None
            existing_lock = self._locks.get(thread_id)
            if existing_lock is not None and existing_lock.locked():
                thread = self._threads.get(thread_id)
            else:
                try:
                    thread = await self.reconstruct_thread(thread_id)
                except (OSError, ValidationError, ValueError):
                    thread = self._threads.get(thread_id)

            if thread is not None:
                updated_at = _ensure_utc(thread.updated_at)
                archived = thread.archived
                last_seq: int | None = thread.last_seq
            else:
                updated_at = datetime.fromtimestamp(entry.mtime, tz=UTC)
                archived = False
                last_seq = None

            if archived_only and not archived:
                continue

            candidates.append(
                _PruneCandidate(
                    thread_id=thread_id,
                    path=path,
                    updated_at=updated_at,
                    archived=archived,
                    size_bytes=entry.total_size_bytes,
                    expected_ino=entry.ino,
                    expected_dev=entry.dev,
                    expected_size=entry.size,
                    expected_mtime_ns=entry.mtime_ns,
                    expected_last_seq=last_seq,
                )
            )

        reference_now = _ensure_utc(now) if now is not None else datetime.now(UTC)
        cutoff = (
            reference_now - timedelta(days=retention_days) if retention_days is not None else None
        )

        eligible: list[_PruneCandidate] = []
        remaining: list[_PruneCandidate] = []
        for candidate in candidates:
            if cutoff is not None and candidate.updated_at < cutoff:
                candidate.eligible_by_age = True
                eligible.append(candidate)
            else:
                remaining.append(candidate)

        if max_sessions is not None and len(remaining) > max_sessions:
            remaining.sort(key=lambda item: (item.updated_at, item.thread_id), reverse=True)
            eligible.extend(remaining[max_sessions:])

        eligible.sort(key=lambda item: (item.updated_at, item.thread_id))

        active_set = set(active_thread_ids)
        pruned_thread_ids: list[str] = []
        skipped_active_ids: list[str] = []
        freed_bytes = 0

        for candidate in eligible:
            if candidate.thread_id in active_set:
                skipped_active_ids.append(candidate.thread_id)
                continue

            existing_lock = self._locks.get(candidate.thread_id)
            if existing_lock is not None and existing_lock.locked():
                skipped_active_ids.append(candidate.thread_id)
                continue

            guard_cm: AbstractAsyncContextManager[bool] = (
                acquire_thread_guard(candidate.thread_id)
                if acquire_thread_guard is not None
                else _allow_prune_guard()
            )

            if dry_run:
                async with guard_cm as can_prune:
                    if not can_prune:
                        skipped_active_ids.append(candidate.thread_id)
                        continue
                    is_locked = await asyncio.to_thread(_is_session_locked_sync, candidate.path)
                if is_locked:
                    skipped_active_ids.append(candidate.thread_id)
                    continue
                pruned_thread_ids.append(candidate.thread_id)
                freed_bytes += candidate.size_bytes
                continue

            async with guard_cm as can_prune:
                if not can_prune:
                    skipped_active_ids.append(candidate.thread_id)
                    continue

                existing_lock = self._locks.get(candidate.thread_id)
                if existing_lock is not None and existing_lock.locked():
                    skipped_active_ids.append(candidate.thread_id)
                    continue

                async with self._get_lock(candidate.thread_id):
                    lock_path = self._lock_path(candidate.thread_id)
                    outcome, deleted_bytes = await asyncio.to_thread(
                        self._prune_single_session_locked_sync,
                        candidate,
                        lock_path,
                        archived_only=archived_only,
                        cutoff=cutoff,
                    )
                    if outcome in ("locked", "modified"):
                        skipped_active_ids.append(candidate.thread_id)
                        continue
                    if outcome == "missing":
                        continue

                    self._evict_thread_cache(candidate.thread_id)
                    pruned_thread_ids.append(candidate.thread_id)
                    freed_bytes += deleted_bytes

        return PruneReport(
            pruned_thread_ids=pruned_thread_ids,
            skipped_active_ids=skipped_active_ids,
            freed_bytes=freed_bytes,
            dry_run=dry_run,
        )

    async def delete_thread(self, thread_id: str) -> bool:
        """Remove a thread's rollout file and in-memory cache entries."""
        path = self.rollout_path(thread_id)
        async with self._get_lock(thread_id):
            existed_on_disk = await asyncio.to_thread(self._unlink_sync, path)
            removed_cache = self._evict_thread_cache(thread_id)
            return existed_on_disk or removed_cache

    async def save_turn(self, turn: Turn) -> None:
        """Record turn metadata in memory (turn events are already persisted in JSONL)."""
        self._turns[turn.id] = turn.model_copy(deep=True)
