"""Cross-platform bounded subprocess runner with deterministic process-tree cleanup."""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import ctypes
import os
import signal
import subprocess
import sys
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_READ_CHUNK_SIZE = 8192
_TRUNCATED_SUFFIX = "\n...[output truncated]"


def subprocess_no_window_kwargs() -> dict[str, Any]:
    """Return Windows ``CREATE_NO_WINDOW`` kwargs so subprocesses never flash console windows."""
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


@dataclass(slots=True)
class CommandResult:
    """Structured result from executing a shell command with bounded output."""

    exit_code: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False


class _StreamCapture:
    """Memory-bounded UTF-8 incremental stream accumulator."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.kept_bytes: int = 0
        self.truncated: bool = False
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.finalized: bool = False

    def finalize_text(self) -> str:
        """Flush any remaining decoder state and return the accumulated text."""
        if not self.finalized:
            tail = self.decoder.decode(b"", final=True)
            if tail:
                self.parts.append(tail)
            self.finalized = True
        text = "".join(self.parts)
        if self.truncated:
            text += _TRUNCATED_SUFFIX
        return text


async def _drain_stream(
    stream: asyncio.StreamReader | None,
    capture: _StreamCapture,
    max_output_bytes: int,
    callback: Callable[[str], Awaitable[None]] | None,
) -> None:
    """Read ``stream`` until EOF, retaining at most ``max_output_bytes`` in memory."""
    if stream is None:
        capture.finalized = True
        return

    while True:
        chunk = await stream.read(_READ_CHUNK_SIZE)
        if not chunk:
            break

        if capture.truncated:
            # Drain without retaining bytes in memory so the child cannot deadlock on full pipes.
            continue

        if capture.kept_bytes + len(chunk) <= max_output_bytes:
            capture.kept_bytes += len(chunk)
            decoded = capture.decoder.decode(chunk, final=False)
            if decoded:
                capture.parts.append(decoded)
                if callback is not None:
                    await callback(decoded)
        else:
            remaining = max_output_bytes - capture.kept_bytes
            head = chunk[:remaining] if remaining > 0 else b""
            capture.kept_bytes += len(head)
            decoded = capture.decoder.decode(head, final=True)
            capture.finalized = True
            capture.truncated = True
            if decoded:
                capture.parts.append(decoded)
                if callback is not None:
                    await callback(decoded)

    if not capture.finalized:
        tail = capture.decoder.decode(b"", final=True)
        capture.finalized = True
        if tail:
            capture.parts.append(tail)
            if callback is not None:
                await callback(tail)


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
        """Win32 Job Object configured with KILL_ON_JOB_CLOSE for deterministic tree teardown."""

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


async def _terminate_tree(
    proc: asyncio.subprocess.Process,
    *,
    win_job: object | None,
) -> None:
    """Kill the spawned process and all child/grandchild processes cross-platform."""
    if sys.platform == "win32":
        if win_job is not None and isinstance(win_job, _Win32ProcessJob):
            terminated = win_job.terminate(1)
            win_job.close()
            if terminated:
                return
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.kill()
        return

    # POSIX: process was launched with start_new_session=True, so PGID == proc.pid.
    pgid = proc.pid
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(pgid, signal.SIGTERM)

    if proc.returncode is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=0.5)
        except TimeoutError:
            pass
        except asyncio.CancelledError:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, signal.SIGKILL)
            raise

    # Always issue SIGKILL to the process group to catch detached or lingering grandchildren.
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(pgid, signal.SIGKILL)


async def run_command_bounded(
    command: str,
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout_seconds: float = 60.0,
    max_output_bytes: int = 1_048_576,
    on_stdout: Callable[[str], Awaitable[None]] | None = None,
    on_stderr: Callable[[str], Awaitable[None]] | None = None,
) -> CommandResult:
    """Run ``command`` in ``cwd`` with strict output limits and process-tree cleanup."""
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive.")
    if max_output_bytes <= 0:
        raise ValueError("max_output_bytes must be positive.")

    env_dict = dict(env) if env is not None else None
    win_job: object | None = None

    if sys.platform == "win32":
        job = _Win32ProcessJob()
        win_job = job
        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=str(cwd),
            env=env_dict,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **subprocess_no_window_kwargs(),
        )
        job.assign_pid(proc.pid)
    else:
        proc = await asyncio.create_subprocess_exec(
            "/bin/sh",
            "-c",
            command,
            cwd=str(cwd),
            env=env_dict,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )

    stdout_capture = _StreamCapture()
    stderr_capture = _StreamCapture()

    stdout_task = asyncio.create_task(
        _drain_stream(proc.stdout, stdout_capture, max_output_bytes, on_stdout),
        name=f"codex-proc-stdout-{proc.pid}",
    )
    stderr_task = asyncio.create_task(
        _drain_stream(proc.stderr, stderr_capture, max_output_bytes, on_stderr),
        name=f"codex-proc-stderr-{proc.pid}",
    )
    wait_task = asyncio.create_task(proc.wait(), name=f"codex-proc-wait-{proc.pid}")
    all_tasks: set[asyncio.Task[object]] = {stdout_task, stderr_task, wait_task}

    timed_out = False

    try:
        _done, pending = await asyncio.wait(all_tasks, timeout=timeout_seconds)
        if pending:
            timed_out = True
            await _terminate_tree(proc, win_job=win_job)
            _done_after, still_pending = await asyncio.wait(pending, timeout=2.0)
            for task in still_pending:
                task.cancel()
            if still_pending:
                await asyncio.gather(*still_pending, return_exceptions=True)
    except asyncio.CancelledError:
        try:
            await _terminate_tree(proc, win_job=win_job)
        finally:
            for task in all_tasks:
                if not task.done():
                    task.cancel()
            with contextlib.suppress(BaseException):
                await asyncio.gather(*all_tasks, return_exceptions=True)
            if proc.returncode is None:
                with contextlib.suppress(BaseException):
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
        raise
    finally:
        if sys.platform == "win32" and isinstance(win_job, _Win32ProcessJob):
            win_job.close()

    return CommandResult(
        exit_code=proc.returncode,
        stdout=stdout_capture.finalize_text(),
        stderr=stderr_capture.finalize_text(),
        stdout_truncated=stdout_capture.truncated,
        stderr_truncated=stderr_capture.truncated,
        timed_out=timed_out,
        cancelled=False,
    )
