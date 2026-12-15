"""Cross-platform JSONL rollout persistence store for codex-core."""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO

from pydantic import TypeAdapter

from codex_core.paths import get_sessions_dir
from codex_protocol import ProtocolEvent, Thread, ThreadStartedEvent, Turn

_EVENT_ADAPTER: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)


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
        with path.open("a+b") as handle, _advisory_file_lock(handle):
            handle.seek(0, os.SEEK_END)
            handle.write(payload)
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())

    def _replace_events_sync(self, path: Path, payload: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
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
            os.replace(tmp_path, path)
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
        events: list[ProtocolEvent] = []
        with path.open("rb") as handle:
            for raw_line in handle:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                event = _EVENT_ADAPTER.validate_json(stripped)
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
        """Atomically append one ``ProtocolEvent`` line to the thread JSONL rollout."""
        path = self.rollout_path(thread_id)
        payload = (event.model_dump_json() + "\n").encode("utf-8")

        async with self._get_lock(thread_id):
            await asyncio.to_thread(self._append_line_sync, path, payload, fsync)

            if isinstance(event, ThreadStartedEvent):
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

    async def _reconstruct_thread(self, thread_id: str) -> Thread | None:
        events = await self.read_events(thread_id, after_seq=0)
        if not events:
            return None

        thread: Thread | None = None
        max_seq = 0
        for ev in events:
            if ev.seq > max_seq:
                max_seq = ev.seq
            if isinstance(ev, ThreadStartedEvent) and thread is None:
                thread = ev.thread.model_copy(deep=True)

        if thread is None:
            return None

        thread.last_seq = max(thread.last_seq, max_seq)
        thread.updated_at = events[-1].timestamp
        self._threads[thread_id] = thread
        return thread.model_copy(deep=True)

    async def save_thread(self, thread: Thread) -> None:
        """Update in-memory thread metadata cache."""
        self._threads[thread.id] = thread.model_copy(deep=True)

    async def get_thread(self, thread_id: str) -> Thread | None:
        """Return cached thread metadata or reconstruct it from the JSONL rollout."""
        cached = self._threads.get(thread_id)
        if cached is not None:
            return cached.model_copy(deep=True)
        return await self._reconstruct_thread(thread_id)

    def _list_rollout_ids_sync(self) -> list[str]:
        if not self._sessions_dir.exists():
            return []
        return sorted(path.stem for path in self._sessions_dir.glob("*.jsonl") if path.is_file())

    async def list_threads(self, *, include_archived: bool = False) -> list[Thread]:
        """List all known threads (in-memory and on-disk JSONL rollouts)."""
        disk_ids = await asyncio.to_thread(self._list_rollout_ids_sync)
        for thread_id in disk_ids:
            if thread_id not in self._threads:
                await self._reconstruct_thread(thread_id)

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
        payload = "".join(ev.model_dump_json() + "\n" for ev in events).encode("utf-8")

        async with self._get_lock(thread_id):
            await asyncio.to_thread(self._replace_events_sync, path, payload)

            reconstructed: Thread | None = None
            max_seq = 0
            for ev in events:
                if ev.seq > max_seq:
                    max_seq = ev.seq
                if isinstance(ev, ThreadStartedEvent) and reconstructed is None:
                    reconstructed = ev.thread.model_copy(deep=True)

            if reconstructed is not None:
                existing = self._threads.get(thread_id)
                if existing is not None:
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
