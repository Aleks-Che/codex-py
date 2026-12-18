"""Cross-platform safe PTY terminal session backend for codex-server."""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import ctypes
import errno
import importlib
import os
import sys
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from codex_core.process import subprocess_no_window_kwargs
from codex_core.security import build_sanitized_env
from codex_protocol import ShellEnvironmentPolicy

if sys.platform == "win32":
    from ctypes import wintypes

    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _PROCESS_ALL_ACCESS = 0x001F0FFF

    class _JobObjectBasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JobObjectExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JobObjectBasicLimitInformation),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _CreateJobObjectW = _kernel32.CreateJobObjectW
    _CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _CreateJobObjectW.restype = wintypes.HANDLE

    _SetInformationJobObject = _kernel32.SetInformationJobObject
    _SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _SetInformationJobObject.restype = wintypes.BOOL

    _OpenProcess = _kernel32.OpenProcess
    _OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _OpenProcess.restype = wintypes.HANDLE

    _AssignProcessToJobObject = _kernel32.AssignProcessToJobObject
    _AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _AssignProcessToJobObject.restype = wintypes.BOOL

    _TerminateJobObject = _kernel32.TerminateJobObject
    _TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _TerminateJobObject.restype = wintypes.BOOL

    _CloseHandle = _kernel32.CloseHandle
    _CloseHandle.argtypes = [wintypes.HANDLE]
    _CloseHandle.restype = wintypes.BOOL

    class _Win32ProcessJob:
        """Win32 Job Object configured with KILL_ON_JOB_CLOSE for process-tree teardown."""

        def __init__(self) -> None:
            self._job_handle: int | None = None
            self._proc_handle: int | None = None
            self._assigned: bool = False

            job_handle = _CreateJobObjectW(None, None)
            if not job_handle:
                return

            info = _JobObjectExtendedLimitInformation()
            info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = _SetInformationJobObject(
                job_handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                _CloseHandle(job_handle)
                return

            self._job_handle = int(job_handle)

        def assign_pid(self, pid: int) -> bool:
            """Attach ``pid`` (and all future descendants) to this Job Object."""
            if not self._job_handle:
                return False
            proc_handle = _OpenProcess(_PROCESS_ALL_ACCESS, False, pid)
            if not proc_handle:
                return False
            self._proc_handle = int(proc_handle)
            assigned = bool(_AssignProcessToJobObject(self._job_handle, self._proc_handle))
            self._assigned = assigned
            return assigned

        def terminate(self, exit_code: int = 1) -> bool:
            """Terminate every process currently assigned to the Job Object."""
            if not self._job_handle or not self._assigned:
                return False
            return bool(_TerminateJobObject(self._job_handle, exit_code))

        def close(self) -> None:
            """Close process and job handles (also killing any remaining job members)."""
            if self._proc_handle:
                _CloseHandle(self._proc_handle)
                self._proc_handle = None
            if self._job_handle:
                _CloseHandle(self._job_handle)
                self._job_handle = None
            self._assigned = False
else:
    import fcntl
    import pty
    import signal
    import struct
    import termios

    def _set_posix_winsize(fd: int, rows: int, cols: int) -> None:
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


_READ_CHUNK_SIZE = 4096
DEFAULT_MAX_BUFFER_BYTES = 262_144

OutputCallback = Callable[[str, str], Awaitable[None]]


def _tail_utf8(text: str, max_bytes: int) -> tuple[str, int]:
    """Return the largest valid UTF-8 suffix of ``text`` fitting within ``max_bytes``."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, len(encoded)
    sliced = encoded[-max_bytes:]
    offset = 0
    while offset < len(sliced) and (sliced[offset] & 0xC0) == 0x80:
        offset += 1
    trimmed = sliced[offset:]
    return trimmed.decode("utf-8", errors="ignore"), len(trimmed)


class _BoundedRingBuffer:
    """Memory-bounded UTF-8 text ring buffer keeping at most ``max_bytes`` of trailing output."""

    def __init__(self, max_bytes: int = DEFAULT_MAX_BUFFER_BYTES) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be >= 1")
        self._max_bytes = max_bytes
        self._chunks: deque[tuple[str, int]] = deque()
        self._total_bytes = 0

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def byte_size(self) -> int:
        return self._total_bytes

    def append(self, text: str) -> None:
        if not text:
            return
        encoded_len = len(text.encode("utf-8"))
        if encoded_len >= self._max_bytes:
            tail_text, tail_bytes = _tail_utf8(text, self._max_bytes)
            self._chunks.clear()
            self._total_bytes = 0
            if tail_text:
                self._chunks.append((tail_text, tail_bytes))
                self._total_bytes = tail_bytes
            return

        self._chunks.append((text, encoded_len))
        self._total_bytes += encoded_len

        while self._total_bytes > self._max_bytes and self._chunks:
            overflow = self._total_bytes - self._max_bytes
            oldest_text, oldest_bytes = self._chunks.popleft()
            self._total_bytes -= oldest_bytes
            if oldest_bytes > overflow:
                keep_bytes = oldest_bytes - overflow
                trimmed_text, trimmed_bytes = _tail_utf8(oldest_text, keep_bytes)
                if trimmed_text:
                    self._chunks.appendleft((trimmed_text, trimmed_bytes))
                    self._total_bytes += trimmed_bytes
                break

    def read(self) -> str:
        return "".join(chunk for chunk, _ in self._chunks)

    def clear(self) -> None:
        self._chunks.clear()
        self._total_bytes = 0


def _resolve_default_command(env: Mapping[str, str]) -> list[str]:
    if sys.platform == "win32":
        comspec = env.get("COMSPEC") or os.environ.get("COMSPEC") or "cmd.exe"
        return [comspec]
    shell = env.get("SHELL") or os.environ.get("SHELL") or "/bin/sh"
    if not os.path.exists(shell):
        shell = "/bin/sh"
    return [shell]


def _try_spawn_winpty(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    cols: int,
    rows: int,
) -> Any | None:
    """Attempt to spawn a Windows ConPTY process via optional ``winpty`` package."""
    try:
        winpty_mod = importlib.import_module("winpty")
    except ImportError:
        return None
    pty_cls = getattr(winpty_mod, "PtyProcess", None)
    if pty_cls is None:
        return None
    try:
        return pty_cls.spawn(argv, cwd=str(cwd), env=env, dimensions=(rows, cols))
    except Exception:
        return None


class PtySession:
    """Interactive cross-platform PTY terminal session with sanitized env and bounded buffer."""

    def __init__(
        self,
        *,
        session_id: str,
        cwd: str | Path,
        command: list[str] | None = None,
        cols: int = 80,
        rows: int = 24,
        max_buffer_bytes: int = DEFAULT_MAX_BUFFER_BYTES,
        on_output: OutputCallback | None = None,
        env_policy: ShellEnvironmentPolicy | None = None,
    ) -> None:
        if cols < 1 or rows < 1:
            raise ValueError("cols and rows must be >= 1")
        if max_buffer_bytes < 1:
            raise ValueError("max_buffer_bytes must be >= 1")
        if command is not None and len(command) == 0:
            raise ValueError("command must be a non-empty list of arguments")

        cwd_path = Path(cwd)
        if not cwd_path.exists() or not cwd_path.is_dir():
            raise ValueError(f"cwd does not exist or is not a directory: {cwd_path}")

        self._session_id = session_id
        self._cwd = cwd_path
        self._requested_command: list[str] | None = (
            [str(arg) for arg in command] if command is not None else None
        )
        self._resolved_command: list[str] = list(self._requested_command or [])
        self._cols = cols
        self._rows = rows
        self._buffer = _BoundedRingBuffer(max_bytes=max_buffer_bytes)
        self._on_output = on_output
        self._env_policy = (
            env_policy.model_copy(deep=True)
            if env_policy is not None
            else ShellEnvironmentPolicy()
        )

        self._proc: asyncio.subprocess.Process | None = None
        self._winpty_proc: Any = None
        self._win_job: object | None = None
        self._master_fd: int | None = None
        self._reader_tasks: list[asyncio.Task[None]] = []
        self._emit_lock = asyncio.Lock()
        self._started = False
        self._closed = False
        self._backend = "uninitialized"

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def cwd(self) -> Path:
        return self._cwd

    @property
    def command(self) -> list[str]:
        return list(self._resolved_command)

    @property
    def cols(self) -> int:
        return self._cols

    @property
    def rows(self) -> int:
        return self._rows

    @property
    def max_buffer_bytes(self) -> int:
        return self._buffer.max_bytes

    @property
    def backend(self) -> str:
        return self._backend

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def pid(self) -> int | None:
        if self._winpty_proc is not None:
            raw_pid = getattr(self._winpty_proc, "pid", None)
            return int(raw_pid) if isinstance(raw_pid, int) else None
        if self._proc is not None:
            return self._proc.pid
        return None

    @property
    def is_alive(self) -> bool:
        if self._closed or not self._started:
            return False
        if self._winpty_proc is not None:
            try:
                return bool(self._winpty_proc.isalive())
            except Exception:
                return False
        if self._proc is not None:
            return self._proc.returncode is None
        return False

    def _build_child_env(self) -> dict[str, str]:
        """Build a strictly sanitized environment using ``ShellEnvironmentPolicy``."""
        env = build_sanitized_env(self._env_policy)
        env["COLUMNS"] = str(self._cols)
        env["LINES"] = str(self._rows)
        if sys.platform != "win32":
            env.setdefault("TERM", "xterm-256color")
        return env

    async def start(self) -> None:
        """Spawn the terminal child process and start non-blocking output readers."""
        if self._started:
            return
        if self._closed:
            raise RuntimeError("Cannot start a closed PTY session")

        env = self._build_child_env()
        argv = (
            list(self._requested_command)
            if self._requested_command is not None
            else _resolve_default_command(env)
        )
        self._resolved_command = argv

        if sys.platform == "win32":
            await self._start_windows(argv, env)
        else:
            await self._start_posix(argv, env)

        self._started = True

    async def _start_windows(self, argv: list[str], env: dict[str, str]) -> None:
        if sys.platform == "win32":
            winpty_proc = _try_spawn_winpty(
                argv,
                cwd=self._cwd,
                env=env,
                cols=self._cols,
                rows=self._rows,
            )
            if winpty_proc is not None:
                self._winpty_proc = winpty_proc
                self._backend = "winpty"
                job = _Win32ProcessJob()
                raw_pid = getattr(winpty_proc, "pid", None)
                if isinstance(raw_pid, int):
                    job.assign_pid(raw_pid)
                self._win_job = job
                self._reader_tasks.append(
                    asyncio.create_task(
                        self._read_winpty_loop(),
                        name=f"codex-pty-winpty-{self._session_id}",
                    )
                )
                return

            job = _Win32ProcessJob()
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(self._cwd),
                env=env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **subprocess_no_window_kwargs(),
            )
            job.assign_pid(proc.pid)
            self._win_job = job
            self._proc = proc
            self._backend = "win32-pipe"

            if proc.stdout is not None:
                self._reader_tasks.append(
                    asyncio.create_task(
                        self._read_pipe_loop(proc.stdout),
                        name=f"codex-pty-stdout-{self._session_id}",
                    )
                )
            if proc.stderr is not None:
                self._reader_tasks.append(
                    asyncio.create_task(
                        self._read_pipe_loop(proc.stderr),
                        name=f"codex-pty-stderr-{self._session_id}",
                    )
                )

    async def _start_posix(self, argv: list[str], env: dict[str, str]) -> None:
        if sys.platform != "win32":
            master_fd, slave_fd = pty.openpty()
            try:
                _set_posix_winsize(slave_fd, self._rows, self._cols)
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    cwd=str(self._cwd),
                    env=env,
                    start_new_session=True,
                    close_fds=True,
                )
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(master_fd)
                raise
            finally:
                with contextlib.suppress(OSError):
                    os.close(slave_fd)

            os.set_blocking(master_fd, False)
            self._master_fd = master_fd
            self._proc = proc
            self._backend = "posix-pty"
            self._reader_tasks.append(
                asyncio.create_task(
                    self._read_posix_loop(),
                    name=f"codex-pty-posix-{self._session_id}",
                )
            )

    async def _emit_output(self, text: str) -> None:
        if not text:
            return
        async with self._emit_lock:
            self._buffer.append(text)
            callback = self._on_output
            if callback is not None and not self._closed:
                with contextlib.suppress(Exception):
                    await callback(self._session_id, text)

    async def _read_pipe_loop(self, stream: asyncio.StreamReader) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        try:
            while not self._closed:
                chunk = await stream.read(_READ_CHUNK_SIZE)
                if not chunk:
                    break
                decoded = decoder.decode(chunk, final=False)
                if decoded:
                    await self._emit_output(decoded)
            tail = decoder.decode(b"", final=True)
            if tail:
                await self._emit_output(tail)
        except (asyncio.CancelledError, OSError):
            return

    async def _read_winpty_loop(self) -> None:
        proc = self._winpty_proc
        if proc is None:
            return
        try:
            while not self._closed:
                chunk = await asyncio.to_thread(proc.read, _READ_CHUNK_SIZE)
                if not chunk:
                    break
                await self._emit_output(str(chunk))
        except (asyncio.CancelledError, EOFError, OSError):
            return

    async def _read_posix_chunk(self) -> bytes:
        if sys.platform == "win32":  # pragma: no cover - platform guard
            return b""
        loop = asyncio.get_running_loop()
        while not self._closed:
            fd = self._master_fd
            if fd is None:
                return b""
            try:
                return os.read(fd, _READ_CHUNK_SIZE)
            except BlockingIOError:
                fut: asyncio.Future[None] = loop.create_future()

                def _on_readable(target: asyncio.Future[None] = fut) -> None:
                    if not target.done():
                        target.set_result(None)

                loop.add_reader(fd, _on_readable)
                try:
                    await fut
                finally:
                    with contextlib.suppress(Exception):
                        loop.remove_reader(fd)
            except OSError as exc:
                if exc.errno in (errno.EIO, errno.EBADF):
                    return b""
                raise
        return b""

    async def _read_posix_loop(self) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        try:
            while not self._closed:
                chunk = await self._read_posix_chunk()
                if not chunk:
                    break
                decoded = decoder.decode(chunk, final=False)
                if decoded:
                    await self._emit_output(decoded)
            tail = decoder.decode(b"", final=True)
            if tail:
                await self._emit_output(tail)
        except (asyncio.CancelledError, OSError):
            return

    async def write(self, data: str) -> None:
        """Write UTF-8 input text to the interactive terminal."""
        if self._closed or not self._started:
            raise RuntimeError("PTY session is not open")
        if not data:
            return

        if sys.platform == "win32":
            if self._winpty_proc is not None:
                await asyncio.to_thread(self._winpty_proc.write, data)
                return
            if self._proc is None or self._proc.stdin is None:
                raise RuntimeError("PTY stdin is not available")
            self._proc.stdin.write(data.encode("utf-8"))
            await self._proc.stdin.drain()
            return

        fd = self._master_fd
        if fd is None:
            raise RuntimeError("PTY master descriptor is closed")
        payload = data.encode("utf-8")
        loop = asyncio.get_running_loop()
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            try:
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError("Short write to PTY master")
                written += count
            except BlockingIOError:
                fut: asyncio.Future[None] = loop.create_future()

                def _on_writable(target: asyncio.Future[None] = fut) -> None:
                    if not target.done():
                        target.set_result(None)

                loop.add_writer(fd, _on_writable)
                try:
                    await fut
                finally:
                    with contextlib.suppress(Exception):
                        loop.remove_writer(fd)

    def read_output(self) -> str:
        """Return the current bounded output buffer text."""
        return self._buffer.read()

    async def resize(self, cols: int, rows: int) -> bool:
        """Resize the terminal dimensions (applies TIOCSWINSZ on POSIX, setwinsize on winpty)."""
        if cols < 1 or rows < 1:
            raise ValueError("cols and rows must be >= 1")
        if self._closed or not self._started:
            return False

        self._cols = cols
        self._rows = rows

        if sys.platform == "win32":
            if self._winpty_proc is not None:
                try:
                    self._winpty_proc.setwinsize(rows, cols)
                    return True
                except Exception:
                    return False
            # Subprocess pipe fallback stores dimensions cleanly.
            return True
        else:
            fd = self._master_fd
            if fd is None:
                return False
            try:
                _set_posix_winsize(fd, rows, cols)
                return True
            except OSError:
                return False

    async def close(self) -> None:
        """Terminate the child process tree and release all OS handles/tasks cleanly."""
        if self._closed:
            return
        self._closed = True

        # Terminate process / process group before awaiting readers so pipes unblock promptly.
        if sys.platform == "win32":
            if self._winpty_proc is not None:
                with contextlib.suppress(Exception):
                    self._winpty_proc.terminate(force=True)
                with contextlib.suppress(Exception):
                    self._winpty_proc.close(force=True)

            if isinstance(self._win_job, _Win32ProcessJob):
                self._win_job.terminate(1)
                self._win_job.close()
                self._win_job = None

            if self._proc is not None:
                if self._proc.stdin is not None:
                    with contextlib.suppress(Exception):
                        self._proc.stdin.close()
                if self._proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        self._proc.kill()
                with contextlib.suppress(TimeoutError, OSError):
                    await asyncio.wait_for(self._proc.wait(), timeout=2.0)
        else:
            fd = self._master_fd
            self._master_fd = None
            if fd is not None:
                with contextlib.suppress(Exception):
                    asyncio.get_running_loop().remove_reader(fd)
                with contextlib.suppress(Exception):
                    asyncio.get_running_loop().remove_writer(fd)
                with contextlib.suppress(OSError):
                    os.close(fd)

            if self._proc is not None:
                pgid = self._proc.pid
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.kill(-pgid, signal.SIGTERM)
                if self._proc.returncode is None:
                    with contextlib.suppress(TimeoutError, OSError):
                        await asyncio.wait_for(self._proc.wait(), timeout=0.5)
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.kill(-pgid, signal.SIGKILL)
                if self._proc.returncode is None:
                    with contextlib.suppress(TimeoutError, OSError):
                        await asyncio.wait_for(self._proc.wait(), timeout=1.0)

        tasks = list(self._reader_tasks)
        self._reader_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        self._winpty_proc = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize session metadata for JSON-RPC ``terminal/list``."""
        return {
            "session_id": self._session_id,
            "cwd": str(self._cwd),
            "command": list(self._resolved_command),
            "cols": self._cols,
            "rows": self._rows,
            "alive": self.is_alive,
            "pid": self.pid,
            "backend": self._backend,
        }


class PtyManager:
    """Manages multiple concurrent ``PtySession`` instances with clean lifecycle teardown."""

    def __init__(
        self,
        *,
        max_buffer_bytes: int = DEFAULT_MAX_BUFFER_BYTES,
        env_policy: ShellEnvironmentPolicy | None = None,
    ) -> None:
        if max_buffer_bytes < 1:
            raise ValueError("max_buffer_bytes must be >= 1")
        self._max_buffer_bytes = max_buffer_bytes
        self._env_policy = (
            env_policy.model_copy(deep=True)
            if env_policy is not None
            else ShellEnvironmentPolicy()
        )
        self._sessions: dict[str, PtySession] = {}

    @property
    def environment_policy(self) -> ShellEnvironmentPolicy:
        """Return a copy of the active ``ShellEnvironmentPolicy`` for new PTY sessions."""
        return self._env_policy.model_copy(deep=True)

    def update_environment_policy(self, policy: ShellEnvironmentPolicy) -> None:
        """Update the ``ShellEnvironmentPolicy`` applied to all newly spawned PTY sessions."""
        self._env_policy = policy.model_copy(deep=True)

    def _get_session(self, session_id: str) -> PtySession:
        session = self._sessions.get(session_id)
        if session is None:
            raise KeyError(f"Unknown terminal session: {session_id}")
        return session

    async def start(
        self,
        *,
        cwd: str | Path,
        command: list[str] | None = None,
        cols: int = 80,
        rows: int = 24,
        on_output: OutputCallback | None = None,
    ) -> str:
        """Start a new interactive PTY session and return its unique ``session_id``."""
        session_id = f"pty_{uuid.uuid4().hex[:12]}"
        session = PtySession(
            session_id=session_id,
            cwd=cwd,
            command=command,
            cols=cols,
            rows=rows,
            max_buffer_bytes=self._max_buffer_bytes,
            on_output=on_output,
            env_policy=self._env_policy,
        )
        await session.start()
        self._sessions[session_id] = session
        return session_id

    async def write(self, session_id: str, data: str) -> None:
        """Send input data to the specified PTY session."""
        session = self._get_session(session_id)
        await session.write(data)

    async def resize(self, session_id: str, cols: int, rows: int) -> bool:
        """Resize the specified PTY session; returns False if unknown or closed."""
        session = self._sessions.get(session_id)
        if session is None:
            return False
        return await session.resize(cols, rows)

    async def read_buffer(self, session_id: str) -> str:
        """Read the current bounded output ring buffer for ``session_id``."""
        session = self._get_session(session_id)
        return session.read_output()

    async def close(self, session_id: str) -> bool:
        """Close and remove ``session_id``; returns False if not found."""
        session = self._sessions.pop(session_id, None)
        if session is None:
            return False
        await session.close()
        return True

    async def close_all(self) -> None:
        """Close every active PTY session and clear the registry."""
        sessions = list(self._sessions.values())
        self._sessions.clear()
        if sessions:
            await asyncio.gather(*(s.close() for s in sessions), return_exceptions=True)

    def list_sessions(self) -> list[dict[str, Any]]:
        """Return metadata dictionaries for all tracked PTY sessions."""
        return [session.to_dict() for session in self._sessions.values()]
