"""Scheduled automations strictly gated by OS sandbox with a Triage Inbox."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pydantic import BaseModel, Field

from codex_core.paths import get_codex_home
from codex_core.process import subprocess_no_window_kwargs
from codex_core.sandbox import SandboxUnavailableError, select_sandbox_backend
from codex_core.worktrees import WorktreeManager
from codex_protocol import (
    AgentMessageItem,
    ApprovalPolicy,
    ExecutionTrustMode,
    TextInput,
    Turn,
)

if TYPE_CHECKING:
    from codex_core import CodexEngine

_VALID_RRULE_FREQS: frozenset[str] = frozenset({"MINUTELY", "HOURLY", "DAILY", "WEEKLY"})
_CRON_STEP_RE = re.compile(r"^\*/(\d+)$")
_CRON_INT_RE = re.compile(r"^\d+$")
_SUMMARY_MAX_CHARS = 500
_BACKOFF_BASE_SECONDS = 60
_BACKOFF_MAX_SECONDS = 3600


class AutomationSecurityError(PermissionError):
    """Raised fail-closed when unattended automation is attempted without an active OS sandbox."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _new_automation_id() -> str:
    return f"auto_{uuid4().hex[:12]}"


def _new_triage_id() -> str:
    return f"triage_{uuid4().hex[:12]}"


class AutomationTask(BaseModel):
    """Persisted definition of a recurring unattended automation task."""

    id: str = Field(default_factory=_new_automation_id)
    name: str
    prompt: str
    cwd: str
    schedule_rrule: str
    use_worktree: bool = True
    model: str | None = None
    provider: str | None = None
    enabled: bool = True
    created_at: datetime = Field(default_factory=_utcnow)
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    consecutive_failures: int = 0
    last_error: str | None = None


class TriageItem(BaseModel):
    """Result record placed in the Triage Inbox after an automation run."""

    id: str = Field(default_factory=_new_triage_id)
    task_id: str
    task_name: str
    thread_id: str
    status: str
    summary: str
    worktree_path: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    acknowledged: bool = False


def _parse_cron_field(field: str, *, minimum: int, maximum: int, name: str) -> set[int]:
    if field == "*":
        return set(range(minimum, maximum + 1))

    step_match = _CRON_STEP_RE.match(field)
    if step_match is not None:
        step = int(step_match.group(1))
        if step < 1 or step > maximum:
            raise ValueError(
                f"Invalid cron {name} step '{field}': step must be between 1 and {maximum}."
            )
        return set(range(minimum, maximum + 1, step))

    if _CRON_INT_RE.match(field):
        value = int(field)
        if value < minimum or value > maximum:
            raise ValueError(
                f"Invalid cron {name} value '{field}': must be between {minimum} and {maximum}."
            )
        return {value}

    raise ValueError(f"Unsupported cron {name} field: {field!r}")


def _compute_next_rrule(expr: str, base: datetime) -> datetime:
    cleaned = expr[6:] if expr.upper().startswith("RRULE:") else expr
    tokens = [part.strip() for part in cleaned.split(";")]
    if not tokens or any(not tok for tok in tokens):
        raise ValueError(f"Invalid RRULE schedule: {expr!r}")

    params: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            raise ValueError(f"Invalid RRULE segment {token!r} in {expr!r}")
        raw_key, raw_val = token.split("=", 1)
        key = raw_key.strip().upper()
        val = raw_val.strip().upper()
        if not key or not val or key in params:
            raise ValueError(f"Invalid or duplicate RRULE parameter {token!r} in {expr!r}")
        params[key] = val

    unknown_keys = set(params) - {"FREQ", "INTERVAL"}
    if unknown_keys:
        raise ValueError(f"Unsupported RRULE parameters {sorted(unknown_keys)!r} in {expr!r}")

    freq = params.get("FREQ")
    if freq not in _VALID_RRULE_FREQS:
        raise ValueError(
            f"Unsupported or missing RRULE FREQ in {expr!r}; "
            f"expected one of {sorted(_VALID_RRULE_FREQS)}."
        )

    interval = 1
    if "INTERVAL" in params:
        raw_interval = params["INTERVAL"]
        if not raw_interval.isdigit():
            raise ValueError(f"Invalid RRULE INTERVAL {raw_interval!r} in {expr!r}")
        interval = int(raw_interval)
        if interval < 1:
            raise ValueError(f"RRULE INTERVAL must be >= 1 in {expr!r}")

    if freq == "MINUTELY":
        return base + timedelta(minutes=interval)
    if freq == "HOURLY":
        return base + timedelta(hours=interval)
    if freq == "DAILY":
        return base + timedelta(days=interval)
    return base + timedelta(weeks=interval)


def _compute_next_cron(expr: str, base: datetime) -> datetime:
    fields = expr.split()
    if len(fields) != 5:
        raise ValueError(f"Invalid schedule expression {expr!r}: expected RRULE or 5-field cron.")

    minute_f, hour_f, dom_f, month_f, dow_f = fields
    if dom_f != "*" or month_f != "*" or dow_f != "*":
        raise ValueError(
            f"Unsupported cron schedule {expr!r}: day-of-month, month, and day-of-week must be '*'."
        )

    valid_minutes = _parse_cron_field(minute_f, minimum=0, maximum=59, name="minute")
    valid_hours = _parse_cron_field(hour_f, minimum=0, maximum=23, name="hour")

    sorted_hours = sorted(valid_hours)
    sorted_minutes = sorted(valid_minutes)

    start = base.replace(second=0, microsecond=0) + timedelta(minutes=1)

    if start.hour in valid_hours:
        for minute in sorted_minutes:
            if minute >= start.minute:
                return start.replace(minute=minute)

    for hour in sorted_hours:
        if hour > start.hour:
            return start.replace(hour=hour, minute=sorted_minutes[0])

    return (start + timedelta(days=1)).replace(
        hour=sorted_hours[0],
        minute=sorted_minutes[0],
        second=0,
        microsecond=0,
    )


def compute_next_run(schedule_rrule: str, *, after: datetime | None = None) -> datetime:
    """Compute the next UTC run timestamp for an RFC 5545 RRULE or simple 5-field cron.

    Supported formats:
    - RFC 5545 RRULE: ``FREQ=MINUTELY|HOURLY|DAILY|WEEKLY[;INTERVAL=N]``
    - 5-field cron: ``*/N * * * *`` or ``M H * * *`` (with wildcard dom/month/dow)
    """
    expr = schedule_rrule.strip()
    if not expr:
        raise ValueError("Schedule expression must not be empty.")

    base = _ensure_utc(after) if after is not None else _utcnow()

    upper = expr.upper()
    if upper.startswith("RRULE:") or "=" in expr:
        return _compute_next_rrule(expr, base)

    return _compute_next_cron(expr, base)


def _compute_backoff_next_run(
    schedule_rrule: str,
    *,
    after: datetime,
    consecutive_failures: int,
) -> datetime:
    """Compute a bounded exponential backoff timestamp strictly after ``after``."""
    normal_next = compute_next_run(schedule_rrule, after=after)
    exponent = max(0, min(consecutive_failures - 1, 10))
    backoff_seconds = min(_BACKOFF_BASE_SECONDS * (2**exponent), _BACKOFF_MAX_SECONDS)
    backoff_next = after + timedelta(seconds=backoff_seconds)
    return max(normal_next, backoff_next)


def _default_sandbox_checker() -> bool:
    try:
        backend = select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED)
    except SandboxUnavailableError:
        return False
    if backend is None:
        return False
    enforced, _reason = backend.enforces_isolation()
    return enforced


async def _is_inside_git_repo(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "rev-parse",
            "--is-inside-work-tree",
            cwd=str(path),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **subprocess_no_window_kwargs(),
        )
        stdout, _ = await proc.communicate()
    except OSError:
        return False
    return proc.returncode == 0 and stdout.decode("utf-8", errors="replace").strip() == "true"


def _extract_final_response(turn: Turn) -> str:
    for item in reversed(turn.items):
        if isinstance(item, AgentMessageItem) and item.text:
            return item.text
    if turn.error:
        return turn.error
    return ""


def _atomic_write_json(target: Path, payload: Any) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise


class AutomationScheduler:
    """Manages recurring unattended automations and their Triage Inbox.

    Unattended execution is strictly fail-closed and requires both
    ``ExecutionTrustMode.OS_SANDBOXED`` and a verified OS sandbox backend.
    """

    def __init__(
        self,
        engine: CodexEngine,
        *,
        storage_dir: Path | None = None,
        trust_mode: ExecutionTrustMode = ExecutionTrustMode.TRUSTED_LOCAL_DEV,
        worktree_manager: WorktreeManager | None = None,
        sandbox_checker: Callable[[], bool] | None = None,
    ) -> None:
        self._engine = engine
        self._storage_dir = (
            storage_dir if storage_dir is not None else get_codex_home() / "automations"
        ).resolve()
        self._trust_mode = trust_mode
        if worktree_manager is not None:
            self._worktree_manager = worktree_manager
        elif storage_dir is not None:
            self._worktree_manager = WorktreeManager(worktrees_dir=self._storage_dir / "worktrees")
        else:
            self._worktree_manager = WorktreeManager()
        self._sandbox_checker: Callable[[], bool] = (
            sandbox_checker if sandbox_checker is not None else _default_sandbox_checker
        )

        self._tasks_path = self._storage_dir / "tasks.json"
        self._triage_path = self._storage_dir / "triage.json"
        self._tasks: dict[str, AutomationTask] = {}
        self._triage: list[TriageItem] = []
        self._running_tasks: set[str] = set()
        self._task_locks: dict[str, asyncio.Lock] = {}

        self._load_state()

    @property
    def storage_dir(self) -> Path:
        return self._storage_dir

    @property
    def trust_mode(self) -> ExecutionTrustMode:
        return self._trust_mode

    @property
    def worktree_manager(self) -> WorktreeManager:
        return self._worktree_manager

    def _load_state(self) -> None:
        if self._tasks_path.is_file():
            raw_tasks = json.loads(self._tasks_path.read_text(encoding="utf-8"))
            if isinstance(raw_tasks, list):
                for entry in raw_tasks:
                    task = AutomationTask.model_validate(entry)
                    self._tasks[task.id] = task

        if self._triage_path.is_file():
            raw_triage = json.loads(self._triage_path.read_text(encoding="utf-8"))
            if isinstance(raw_triage, list):
                self._triage = [TriageItem.model_validate(entry) for entry in raw_triage]

    def _save_tasks(self) -> None:
        _atomic_write_json(
            self._tasks_path,
            [task.model_dump(mode="json") for task in self._tasks.values()],
        )

    def _save_triage(self) -> None:
        _atomic_write_json(
            self._triage_path,
            [item.model_dump(mode="json") for item in self._triage],
        )

    def assert_unattended_allowed(self) -> None:
        """Fail-closed security gate for unattended automation execution."""
        if self._trust_mode != ExecutionTrustMode.OS_SANDBOXED:
            raise AutomationSecurityError(
                "Unattended automations require ExecutionTrustMode.OS_SANDBOXED "
                f"(current trust_mode={self._trust_mode.value!r})."
            )

        engine_trust_mode = self._engine.config.execution_trust_mode
        if engine_trust_mode != ExecutionTrustMode.OS_SANDBOXED:
            raise AutomationSecurityError(
                "Unattended automations require the engine to execute with "
                "ExecutionTrustMode.OS_SANDBOXED "
                f"(engine trust_mode={engine_trust_mode.value!r})."
            )

        try:
            if self._sandbox_checker is _default_sandbox_checker:
                backend = select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED)
                if backend is None:
                    sandbox_available = False
                else:
                    enforced, reason = backend.enforces_isolation()
                    if not enforced:
                        raise SandboxUnavailableError(reason)
                    sandbox_available = True
            else:
                sandbox_available = bool(self._sandbox_checker())
        except SandboxUnavailableError as exc:
            raise AutomationSecurityError(
                f"Unattended automations require an active OS sandbox backend: {exc}"
            ) from exc
        except Exception as exc:
            raise AutomationSecurityError(
                f"OS sandbox availability check failed for unattended automation: {exc}"
            ) from exc

        if not sandbox_available:
            raise AutomationSecurityError(
                "Unattended automations require an available OS sandbox backend, "
                "but no OS sandbox is available on this host."
            )

    def create_task(
        self,
        name: str,
        prompt: str,
        cwd: str,
        schedule_rrule: str,
        *,
        use_worktree: bool = True,
        model: str | None = None,
        provider: str | None = None,
        enabled: bool = True,
    ) -> AutomationTask:
        """Create and persist a scheduled automation task."""
        now = _utcnow()
        next_run = compute_next_run(schedule_rrule, after=now)
        task = AutomationTask(
            name=name,
            prompt=prompt,
            cwd=cwd,
            schedule_rrule=schedule_rrule,
            use_worktree=use_worktree,
            model=model,
            provider=provider,
            enabled=enabled,
            created_at=now,
            last_run_at=None,
            next_run_at=next_run,
        )
        self._tasks[task.id] = task
        self._save_tasks()
        return task.model_copy(deep=True)

    def list_tasks(self) -> list[AutomationTask]:
        """Return all persisted automation tasks."""
        return [task.model_copy(deep=True) for task in self._tasks.values()]

    def set_enabled(self, task_id: str, enabled: bool) -> AutomationTask:
        """Enable or disable a scheduled automation task."""
        task = self._tasks.get(task_id)
        if task is None:
            raise KeyError(f"Automation task not found: {task_id}")
        task.enabled = enabled
        if enabled and task.next_run_at is None:
            task.next_run_at = compute_next_run(task.schedule_rrule)
        self._save_tasks()
        return task.model_copy(deep=True)

    def delete_task(self, task_id: str) -> bool:
        """Delete a scheduled automation task by ID."""
        if task_id not in self._tasks:
            return False
        del self._tasks[task_id]
        if task_id not in self._running_tasks:
            self._task_locks.pop(task_id, None)
        self._save_tasks()
        return True

    def list_triage(self, *, unacknowledged_only: bool = False) -> list[TriageItem]:
        """Return Triage Inbox items, optionally filtered to unacknowledged ones."""
        items = (
            [item for item in self._triage if not item.acknowledged]
            if unacknowledged_only
            else self._triage
        )
        return [item.model_copy(deep=True) for item in items]

    def acknowledge_triage(self, item_id: str) -> TriageItem:
        """Mark a Triage Inbox item as acknowledged and persist state."""
        for item in self._triage:
            if item.id == item_id:
                item.acknowledged = True
                self._save_triage()
                return item.model_copy(deep=True)
        raise KeyError(f"Triage item not found: {item_id}")

    def is_task_running(self, task_id: str) -> bool:
        """Return whether ``task_id`` currently has an active automation run in progress."""
        lock = self._task_locks.get(task_id)
        return task_id in self._running_tasks or (lock is not None and lock.locked())

    async def shutdown(self) -> None:
        """Clean up scheduler runtime state on server shutdown."""
        self._running_tasks.clear()
        self._task_locks.clear()

    async def _run_task(self, task_id: str, *, run_time: datetime | None) -> TriageItem:
        self.assert_unattended_allowed()

        task = self._tasks.get(task_id)
        if task is None:
            raise KeyError(f"Automation task not found: {task_id}")

        lock = self._task_locks.setdefault(task_id, asyncio.Lock())
        if task_id in self._running_tasks or lock.locked():
            raise RuntimeError(f"Automation task is already running: {task_id}")

        async with lock:
            self._running_tasks.add(task_id)
            exec_cwd = task.cwd
            worktree_path: str | None = None
            worktree_repo_root: Path | None = None
            thread_id = ""
            status = "failed"
            summary = ""
            failed = False

            try:
                if task.use_worktree:
                    cwd_path = Path(task.cwd)
                    if await _is_inside_git_repo(cwd_path):
                        wt_info = await self._worktree_manager.create_worktree(cwd_path)
                        worktree_path = str(wt_info.path)
                        worktree_repo_root = wt_info.repo_root
                        exec_cwd = worktree_path

                thread = await self._engine.start_thread(
                    cwd=exec_cwd,
                    model=task.model,
                    provider=task.provider,
                    title=f"[Automation] {task.name}",
                    approval_policy=ApprovalPolicy.NEVER,
                )
                thread_id = thread.id

                turn = await self._engine.run_turn(
                    thread_id=thread.id,
                    inputs=[TextInput(text=task.prompt)],
                )
                status = turn.status.value
                summary = _extract_final_response(turn)[:_SUMMARY_MAX_CHARS]
                if status != "completed":
                    failed = True
            except BaseException as exc:
                if worktree_path is not None and worktree_repo_root is not None:
                    with contextlib.suppress(Exception):
                        await self._worktree_manager.remove_worktree(
                            worktree_repo_root,
                            Path(worktree_path),
                            force=True,
                        )
                    worktree_path = None
                if not isinstance(exc, Exception):
                    raise
                failed = True
                status = "failed"
                summary = str(exc)[:_SUMMARY_MAX_CHARS]
            finally:
                self._running_tasks.discard(task_id)

            completed_at = _ensure_utc(run_time) if run_time is not None else _utcnow()
            task.last_run_at = completed_at
            if failed:
                task.consecutive_failures += 1
                task.last_error = summary or "Automation run failed"
                task.next_run_at = _compute_backoff_next_run(
                    task.schedule_rrule,
                    after=completed_at,
                    consecutive_failures=task.consecutive_failures,
                )
            else:
                task.consecutive_failures = 0
                task.last_error = None
                task.next_run_at = compute_next_run(task.schedule_rrule, after=completed_at)

            triage_item = TriageItem(
                task_id=task.id,
                task_name=task.name,
                thread_id=thread_id,
                status=status,
                summary=summary,
                worktree_path=worktree_path,
                created_at=completed_at,
                acknowledged=False,
            )
            self._triage.append(triage_item)
            if task_id in self._tasks:
                self._save_tasks()
            self._save_triage()
            return triage_item.model_copy(deep=True)

    async def run_task_now(self, task_id: str) -> TriageItem:
        """Execute a scheduled automation immediately (strictly gated by OS sandbox)."""
        self.assert_unattended_allowed()
        return await self._run_task(task_id, run_time=None)

    async def tick(self, *, now: datetime | None = None) -> list[TriageItem]:
        """Run all enabled tasks whose ``next_run_at <= now`` without overlapping active runs."""
        current = _ensure_utc(now) if now is not None else _utcnow()
        due_tasks = [
            task
            for task in self._tasks.values()
            if task.enabled
            and not self.is_task_running(task.id)
            and task.next_run_at is not None
            and _ensure_utc(task.next_run_at) <= current
        ]
        due_tasks.sort(
            key=lambda task: (
                _ensure_utc(task.next_run_at) if task.next_run_at is not None else current,
                task.id,
            )
        )

        results: list[TriageItem] = []
        for task in due_tasks:
            live_task = self._tasks.get(task.id)
            if (
                live_task is None
                or not live_task.enabled
                or self.is_task_running(task.id)
                or live_task.next_run_at is None
                or _ensure_utc(live_task.next_run_at) > current
            ):
                continue
            item = await self._run_task(task.id, run_time=current)
            results.append(item)
        return results
