"""Cross-platform JSONL rollout persistence store for codex-core."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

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

    def _append_line_sync(self, path: Path, payload: bytes, fsync: bool) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_restrictive(path.parent, 0o700)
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
                                "Truncating incomplete final JSONL record before append at %s: %s",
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
        path.unlink()
        return True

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

    async def delete_thread(self, thread_id: str) -> bool:
        """Remove a thread's rollout file and in-memory cache entries."""
        path = self.rollout_path(thread_id)
        async with self._get_lock(thread_id):
            existed_on_disk = await asyncio.to_thread(self._unlink_sync, path)
            removed_cache = self._threads.pop(thread_id, None) is not None
            stale_turn_ids = [
                turn_id for turn_id, turn in self._turns.items() if turn.thread_id == thread_id
            ]
            for turn_id in stale_turn_ids:
                self._turns.pop(turn_id, None)
            return existed_on_disk or removed_cache

    async def save_turn(self, turn: Turn) -> None:
        """Record turn metadata in memory (turn events are already persisted in JSONL)."""
        self._turns[turn.id] = turn.model_copy(deep=True)
