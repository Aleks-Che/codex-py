"""Rebuildable SQLite + FTS5 thread metadata and full-text search index."""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import aiosqlite

from codex_core.memories import redact_text
from codex_core.paths import get_state_db_path
from codex_core.rollout import JsonlRolloutStore, reconstruct_thread_from_events
from codex_protocol import (
    AgentMessageItem,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
    ExternalMessage,
    FileChangeItem,
    FunctionCallOutputItem,
    ImageInput,
    InputItem,
    ItemCompletedEvent,
    LocalImageInput,
    McpToolCallItem,
    MentionInput,
    PlanItem,
    ProtocolEvent,
    ReasoningEffort,
    ReasoningItem,
    SkillInput,
    TextInput,
    Thread,
    TurnCompletedEvent,
    UserMessageItem,
    WebSearchItem,
)

_THREAD_SELECT_COLUMNS = (
    "id, title, cwd, model, provider, parent_thread_id, "
    "last_seq, archived, created_at, updated_at, subagent_role, "
    "reasoning_effort, worktree_path"
)


def _chmod_restrictive(path: Path, mode: int) -> None:
    """Apply restrictive POSIX permissions to ``path`` (best-effort; no-op on Windows)."""
    if sys.platform == "win32":
        return
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def _render_input_items(inputs: list[InputItem]) -> str:
    parts: list[str] = []
    for item in inputs:
        if isinstance(item, TextInput):
            parts.append(item.text)
        elif isinstance(item, MentionInput):
            parts.append(f"@{item.kind}:{item.target}")
        elif isinstance(item, SkillInput):
            suffix = f" {item.arguments}" if item.arguments else ""
            parts.append(f"${item.name}{suffix}")
        elif isinstance(item, ExternalMessage):
            parts.append(f"[{item.tool_name}] {item.content}")
        elif isinstance(item, LocalImageInput):
            parts.append(item.path)
        elif isinstance(item, ImageInput):
            parts.append(item.url)
    return "\n".join(part for part in parts if part)


def extract_event_text(event: ProtocolEvent) -> str:
    """Extract searchable plain text from a single protocol event."""
    if isinstance(event, ItemCompletedEvent):
        item = event.item
        if isinstance(item, UserMessageItem):
            return _render_input_items(item.content)
        if isinstance(item, AgentMessageItem):
            return item.text
        if isinstance(item, ReasoningItem):
            return item.summary
        if isinstance(item, ContextCompactionItem):
            return item.summary
        if isinstance(item, PlanItem):
            return item.markdown
        if isinstance(item, CommandExecutionItem):
            pieces = [item.command, item.stdout, item.stderr]
            return "\n".join(piece for piece in pieces if piece)
        if isinstance(item, FileChangeItem):
            return "\n".join(entry.path for entry in item.changes if entry.path)
        if isinstance(item, FunctionCallOutputItem):
            pieces = [item.tool_name, item.output]
            return "\n".join(piece for piece in pieces if piece)
        if isinstance(item, McpToolCallItem):
            pieces = [item.server, item.tool, item.result]
            return "\n".join(piece for piece in pieces if piece)
        if isinstance(item, CollabToolCallItem):
            pieces = [item.agent_role, item.prompt, item.result]
            return "\n".join(piece for piece in pieces if piece)
        if isinstance(item, WebSearchItem):
            pieces = [item.query, item.url or "", item.pattern or "", item.output]
            return "\n".join(piece for piece in pieces if piece)
    elif isinstance(event, TurnCompletedEvent) and event.final_response:
        return event.final_response
    return ""


def extract_body_text(events: list[ProtocolEvent]) -> str:
    """Extract concatenated redacted searchable body text from a thread's rollout events."""
    parts: list[str] = []
    seen_last: str | None = None
    for event in events:
        chunk = redact_text(extract_event_text(event).strip())
        if chunk and chunk != seen_last:
            parts.append(chunk)
            seen_last = chunk
    return "\n".join(parts)


def _build_fts5_match(query: str) -> str:
    tokens = [tok for tok in query.strip().split() if tok]
    quoted: list[str] = []
    for token in tokens:
        escaped = token.replace('"', '""')
        quoted.append(f'"{escaped}"*')
    return " ".join(quoted)


def _parse_reasoning_effort(raw: Any) -> ReasoningEffort | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return ReasoningEffort(text)
    except ValueError:
        return None


def _row_to_thread(row: Any) -> Thread:
    subagent_role = str(row[10]) if len(row) > 10 and row[10] is not None else None
    reasoning_effort = _parse_reasoning_effort(row[11]) if len(row) > 11 else None
    worktree_path = str(row[12]) if len(row) > 12 and row[12] is not None else None
    return Thread(
        id=str(row[0]),
        title=str(row[1]),
        cwd=str(row[2]),
        model=str(row[3]),
        provider=str(row[4]),
        reasoning_effort=reasoning_effort,
        worktree_path=worktree_path,
        parent_thread_id=str(row[5]) if row[5] is not None else None,
        subagent_role=subagent_role,
        last_seq=int(row[6]),
        archived=bool(row[7]),
        created_at=datetime.fromisoformat(str(row[8])),
        updated_at=datetime.fromisoformat(str(row[9])),
    )


class SqliteThreadIndex:
    """Rebuildable SQLite metadata and FTS5 full-text search index over JSONL rollouts.

    The JSONL rollout files remain the sole source of truth: this database may be
    deleted at any time and 100% reconstructed via ``rebuild_from_rollouts``.
    Connections are opened and closed per operation so the database file is never
    held locked across calls (critical for Windows file removal/rebuild).
    """

    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path: Path = (
            db_path.expanduser().resolve() if db_path is not None else get_state_db_path()
        )
        self._lock = asyncio.Lock()
        self._fts5_enabled: bool = True

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def fts5_enabled(self) -> bool:
        return self._fts5_enabled

    def _prepare_db_dir(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_restrictive(self._db_path.parent, 0o700)

    async def _ensure_schema(self, db: aiosqlite.Connection) -> None:
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS threads (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                cwd TEXT NOT NULL,
                model TEXT NOT NULL,
                provider TEXT NOT NULL,
                reasoning_effort TEXT,
                worktree_path TEXT,
                parent_thread_id TEXT,
                subagent_role TEXT,
                last_seq INTEGER NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                body_text TEXT NOT NULL DEFAULT ''
            )
            """
        )
        cursor = await db.execute("PRAGMA table_info(threads)")
        columns = {str(col[1]) for col in await cursor.fetchall()}
        await cursor.close()
        if "subagent_role" not in columns:
            await db.execute("ALTER TABLE threads ADD COLUMN subagent_role TEXT")
        if "reasoning_effort" not in columns:
            await db.execute("ALTER TABLE threads ADD COLUMN reasoning_effort TEXT")
        if "worktree_path" not in columns:
            await db.execute("ALTER TABLE threads ADD COLUMN worktree_path TEXT")
        try:
            await db.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS threads_fts USING fts5(
                    thread_id UNINDEXED,
                    title,
                    body_text
                )
                """
            )
            self._fts5_enabled = True
        except aiosqlite.OperationalError:
            self._fts5_enabled = False

    async def init(self) -> None:
        """Create the SQLite database directory and initialize tables (idempotent)."""
        async with self._lock:
            self._prepare_db_dir()
            async with aiosqlite.connect(self._db_path) as db:
                await self._ensure_schema(db)
                await db.commit()
            _chmod_restrictive(self._db_path, 0o600)

    async def _upsert_row(
        self,
        db: aiosqlite.Connection,
        thread: Thread,
        body_text: str,
    ) -> None:
        safe_title = redact_text(thread.title)
        safe_body = redact_text(body_text)
        reasoning_effort_val = (
            thread.reasoning_effort.value if thread.reasoning_effort is not None else None
        )
        await db.execute(
            """
            INSERT INTO threads (
                id, title, cwd, model, provider, reasoning_effort, worktree_path,
                parent_thread_id, subagent_role, last_seq, archived,
                created_at, updated_at, body_text
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                cwd = excluded.cwd,
                model = excluded.model,
                provider = excluded.provider,
                reasoning_effort = excluded.reasoning_effort,
                worktree_path = excluded.worktree_path,
                parent_thread_id = excluded.parent_thread_id,
                subagent_role = excluded.subagent_role,
                last_seq = excluded.last_seq,
                archived = excluded.archived,
                created_at = excluded.created_at,
                updated_at = excluded.updated_at,
                body_text = excluded.body_text
            """,
            (
                thread.id,
                safe_title,
                thread.cwd,
                thread.model,
                thread.provider,
                reasoning_effort_val,
                thread.worktree_path,
                thread.parent_thread_id,
                thread.subagent_role,
                thread.last_seq,
                1 if thread.archived else 0,
                thread.created_at.isoformat(),
                thread.updated_at.isoformat(),
                safe_body,
            ),
        )
        if self._fts5_enabled:
            await db.execute("DELETE FROM threads_fts WHERE thread_id = ?", (thread.id,))
            await db.execute(
                "INSERT INTO threads_fts (thread_id, title, body_text) VALUES (?, ?, ?)",
                (thread.id, safe_title, safe_body),
            )

    async def upsert_thread(self, thread: Thread, *, body_text: str = "") -> None:
        """Insert or update thread metadata and redacted full-text search entry."""
        async with self._lock:
            self._prepare_db_dir()
            async with aiosqlite.connect(self._db_path) as db:
                await self._ensure_schema(db)
                await self._upsert_row(db, thread, body_text)
                await db.commit()
            _chmod_restrictive(self._db_path, 0o600)

    async def get_thread(self, thread_id: str) -> Thread | None:
        """Fetch a single indexed ``Thread`` by ID, or ``None`` if absent."""
        async with self._lock:
            if not self._db_path.exists():
                return None
            async with aiosqlite.connect(self._db_path) as db:
                await self._ensure_schema(db)
                cursor = await db.execute(
                    f"""
                    SELECT {_THREAD_SELECT_COLUMNS}
                    FROM threads
                    WHERE id = ?
                    """,
                    (thread_id,),
                )
                row = await cursor.fetchone()
                await cursor.close()
                if row is None:
                    return None
                return _row_to_thread(row)

    async def _list_with_like(
        self,
        db: aiosqlite.Connection,
        *,
        include_archived: bool,
        query: str,
        limit: int,
    ) -> list[Thread]:
        pattern = f"%{query}%"
        if include_archived:
            sql = f"""
                SELECT {_THREAD_SELECT_COLUMNS}
                FROM threads
                WHERE title LIKE ? OR body_text LIKE ? OR cwd LIKE ?
                ORDER BY updated_at DESC
                LIMIT ?
            """
            params: tuple[Any, ...] = (pattern, pattern, pattern, limit)
        else:
            sql = f"""
                SELECT {_THREAD_SELECT_COLUMNS}
                FROM threads
                WHERE archived = 0 AND (title LIKE ? OR body_text LIKE ? OR cwd LIKE ?)
                ORDER BY updated_at DESC
                LIMIT ?
            """
            params = (pattern, pattern, pattern, limit)
        cursor = await db.execute(sql, params)
        rows = await cursor.fetchall()
        await cursor.close()
        return [_row_to_thread(row) for row in rows]

    async def list_threads(
        self,
        *,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 50,
    ) -> list[Thread]:
        """List indexed threads ordered by ``updated_at DESC`` with optional FTS5 search."""
        cleaned_query = query.strip() if query is not None else ""
        resolved_limit = max(1, limit)
        async with self._lock:
            self._prepare_db_dir()
            async with aiosqlite.connect(self._db_path) as db:
                await self._ensure_schema(db)
                if not cleaned_query:
                    if include_archived:
                        sql = f"""
                            SELECT {_THREAD_SELECT_COLUMNS}
                            FROM threads
                            ORDER BY updated_at DESC
                            LIMIT ?
                        """
                        params: tuple[Any, ...] = (resolved_limit,)
                    else:
                        sql = f"""
                            SELECT {_THREAD_SELECT_COLUMNS}
                            FROM threads
                            WHERE archived = 0
                            ORDER BY updated_at DESC
                            LIMIT ?
                        """
                        params = (resolved_limit,)
                    cursor = await db.execute(sql, params)
                    rows = await cursor.fetchall()
                    await cursor.close()
                    return [_row_to_thread(row) for row in rows]

                if self._fts5_enabled:
                    fts_expr = _build_fts5_match(cleaned_query)
                    if fts_expr:
                        try:
                            if include_archived:
                                sql = f"""
                                    SELECT {_THREAD_SELECT_COLUMNS}
                                    FROM threads
                                    WHERE id IN (
                                        SELECT thread_id FROM threads_fts WHERE threads_fts MATCH ?
                                    )
                                    ORDER BY updated_at DESC
                                    LIMIT ?
                                """
                                params = (fts_expr, resolved_limit)
                            else:
                                sql = f"""
                                    SELECT {_THREAD_SELECT_COLUMNS}
                                    FROM threads
                                    WHERE archived = 0 AND id IN (
                                        SELECT thread_id FROM threads_fts WHERE threads_fts MATCH ?
                                    )
                                    ORDER BY updated_at DESC
                                    LIMIT ?
                                """
                                params = (fts_expr, resolved_limit)
                            cursor = await db.execute(sql, params)
                            rows = await cursor.fetchall()
                            await cursor.close()
                            return [_row_to_thread(row) for row in rows]
                        except aiosqlite.OperationalError:
                            pass

                return await self._list_with_like(
                    db,
                    include_archived=include_archived,
                    query=cleaned_query,
                    limit=resolved_limit,
                )

    async def delete_thread(self, thread_id: str) -> bool:
        """Delete a thread from both metadata and FTS5 tables."""
        async with self._lock:
            if not self._db_path.exists():
                return False
            async with aiosqlite.connect(self._db_path) as db:
                await self._ensure_schema(db)
                cursor = await db.execute("DELETE FROM threads WHERE id = ?", (thread_id,))
                deleted = cursor.rowcount > 0
                await cursor.close()
                if self._fts5_enabled:
                    await db.execute(
                        "DELETE FROM threads_fts WHERE thread_id = ?",
                        (thread_id,),
                    )
                await db.commit()
                return deleted

    async def delete_threads(self, thread_ids: Sequence[str]) -> int:
        """Delete multiple threads from both metadata and FTS5 tables in one transaction."""
        unique_ids = list(dict.fromkeys(thread_ids))
        if not unique_ids:
            return 0
        async with self._lock:
            if not self._db_path.exists():
                return 0
            async with aiosqlite.connect(self._db_path) as db:
                await self._ensure_schema(db)
                deleted_count = 0
                chunk_size = 500
                for idx in range(0, len(unique_ids), chunk_size):
                    batch = unique_ids[idx : idx + chunk_size]
                    placeholders = ", ".join("?" for _ in batch)
                    cursor = await db.execute(
                        f"DELETE FROM threads WHERE id IN ({placeholders})",
                        tuple(batch),
                    )
                    if cursor.rowcount > 0:
                        deleted_count += cursor.rowcount
                    await cursor.close()
                    if self._fts5_enabled:
                        await db.execute(
                            f"DELETE FROM threads_fts WHERE thread_id IN ({placeholders})",
                            tuple(batch),
                        )
                await db.commit()
                return deleted_count

    def _list_rollout_files_sync(self, sessions_dir: Path) -> list[Path]:
        if not sessions_dir.exists():
            return []
        return sorted(path for path in sessions_dir.glob("*.jsonl") if path.is_file())

    async def rebuild_from_rollouts(self, store: JsonlRolloutStore) -> int:
        """Drop/clear index tables and rebuild 100% from every ``*.jsonl`` in ``store``."""
        rollout_files = await asyncio.to_thread(self._list_rollout_files_sync, store.sessions_dir)

        reconstructed_entries: list[tuple[Thread, str]] = []
        for path in rollout_files:
            thread_id = path.stem
            events = await store.read_events(thread_id, after_seq=0)
            if not events:
                continue
            thread = reconstruct_thread_from_events(events)
            if thread is None:
                continue
            body_text = extract_body_text(events)
            reconstructed_entries.append((thread, body_text))

        async with self._lock:
            self._prepare_db_dir()
            async with aiosqlite.connect(self._db_path) as db:
                await db.execute("DROP TABLE IF EXISTS threads_fts")
                await db.execute("DROP TABLE IF EXISTS threads")
                await self._ensure_schema(db)
                for thread, body_text in reconstructed_entries:
                    await self._upsert_row(db, thread, body_text)
                await db.commit()
            _chmod_restrictive(self._db_path, 0o600)

        return len(reconstructed_entries)
