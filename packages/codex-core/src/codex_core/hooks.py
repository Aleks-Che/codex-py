"""Lifecycle hooks engine with SHA-256 trust pinning and fail-closed enforcement."""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import hashlib
import hmac
import json
import os
import shlex
import shutil
import signal
import stat
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, Field

from codex_core.paths import get_codex_home
from codex_core.process import (
    CommandResult,
    run_command_bounded,
    subprocess_no_window_kwargs,
)
from codex_core.security import build_sanitized_env
from codex_protocol import ShellEnvironmentPolicy


class HookEvent(StrEnum):
    """Lifecycle events that can trigger user or managed hooks."""

    SESSION_START = "SessionStart"
    USER_PROMPT_SUBMIT = "UserPromptSubmit"
    PRE_TOOL_USE = "PreToolUse"
    PERMISSION_REQUEST = "PermissionRequest"
    POST_TOOL_USE = "PostToolUse"
    PRE_COMPACT = "PreCompact"
    STOP = "Stop"


class HookAction(StrEnum):
    """Decision returned by a lifecycle hook."""

    ALLOW = "allow"
    BLOCK = "block"
    MODIFY = "modify"


_FAIL_CLOSED_EVENTS: frozenset[HookEvent] = frozenset(
    {HookEvent.PRE_TOOL_USE, HookEvent.PERMISSION_REQUEST}
)


class HookDefinition(BaseModel):
    """Declarative specification of a single lifecycle hook."""

    name: str
    event: HookEvent
    command: str
    matcher: str = "*"
    timeout_seconds: float = Field(default=15.0, gt=0.0)
    source_file: str | None = None
    script_path: str | None = None
    managed: bool = False


@dataclass(slots=True)
class HookDecision:
    """Aggregated outcome of running hooks for an event."""

    action: HookAction
    reason: str = ""
    modified_arguments: dict[str, Any] | None = None
    stdout: str = ""


class HookTrustError(PermissionError):
    """Raised when a hook is untrusted or its pinned SHA-256 digest no longer matches."""

    def __init__(
        self,
        hook_name: str,
        expected_hash: str | None,
        actual_hash: str,
        message: str | None = None,
    ) -> None:
        self.hook_name = hook_name
        self.expected_hash = expected_hash
        self.actual_hash = actual_hash
        if message is None:
            if expected_hash is None:
                message = (
                    f"Hook '{hook_name}' is not trusted (actual SHA-256: {actual_hash})."
                )
            else:
                message = (
                    f"Hook '{hook_name}' failed SHA-256 trust verification "
                    f"(expected: {expected_hash}, actual: {actual_hash})."
                )
        super().__init__(message)


def _resolve_script_path(defn: HookDefinition) -> Path | None:
    """Resolve ``defn.script_path`` canonically relative to ``defn.source_file``.

    Never falls back to the ambient process working directory when ``source_file``
    is absent for a relative ``script_path``.
    """
    if not defn.script_path:
        return None
    script = Path(defn.script_path)
    if script.is_absolute():
        return script.resolve()
    if defn.source_file:
        return (Path(defn.source_file).resolve().parent / script).resolve()
    return None


class _HashUpdater(Protocol):
    def update(self, data: bytes, /) -> None: ...


def _hash_bytes_payload(
    hasher: _HashUpdater,
    label: bytes,
    data: bytes | None,
    *,
    present: bool,
) -> None:
    """Feed a domain-separated, length-prefixed payload into ``hasher``."""
    hasher.update(label)
    if not present:
        hasher.update(b":none\x00")
        return
    if data is not None:
        hasher.update(f":file:{len(data)}:".encode("ascii"))
        hasher.update(data)
        hasher.update(b"\x00")
    else:
        hasher.update(b":missing\x00")


def _read_regular_file_bytes(file_path: Path | None) -> bytes | None:
    """Read raw bytes if ``file_path`` exists as a file, else return ``None``."""
    if file_path is None:
        return None
    try:
        if not file_path.is_file():
            return None
        return file_path.read_bytes()
    except OSError:
        return None


def _compute_hook_hash_and_script_bytes(
    defn: HookDefinition,
) -> tuple[str, Path | None, bytes | None]:
    """Compute hook SHA-256 while capturing the exact script bytes read once."""
    canonical = json.dumps(
        {
            "name": defn.name,
            "event": str(defn.event),
            "command": defn.command,
            "matcher": defn.matcher,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    hasher = hashlib.sha256()
    hasher.update(f"def:{len(canonical)}:".encode("ascii"))
    hasher.update(canonical)
    hasher.update(b"\x00")

    resolved_script = _resolve_script_path(defn)
    script_bytes = _read_regular_file_bytes(resolved_script)
    _hash_bytes_payload(
        hasher,
        b"script",
        script_bytes,
        present=defn.script_path is not None,
    )

    source_path = Path(defn.source_file).resolve() if defn.source_file else None
    source_bytes = _read_regular_file_bytes(source_path)
    _hash_bytes_payload(
        hasher,
        b"source",
        source_bytes,
        present=source_path is not None,
    )

    return hasher.hexdigest(), resolved_script, script_bytes


def compute_hook_hash(defn: HookDefinition) -> str:
    """Compute a deterministic SHA-256 hex digest covering hook metadata and backing files.

    Covers canonical JSON of ``(name, event, command, matcher)``, plus the raw bytes of
    ``script_path`` (if provided and existing), plus the raw bytes of ``source_file``
    (if provided and existing).
    """
    digest, _, _ = _compute_hook_hash_and_script_bytes(defn)
    return digest


_FORBIDDEN_PRE_SCRIPT_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "-m",
        "-e",
        "--eval",
        "-p",
        "--print",
        "-r",
        "--require",
        "-command",
        "-encodedcommand",
        "-enc",
        "-file",
        "-f",
        "/c",
        "/k",
    }
)

_PYTHON_INTERPRETER_NAMES: frozenset[str] = frozenset(
    {"python", "python3", "python.exe", "python3.exe", "py", "py.exe"}
)

_NODE_INTERPRETER_NAMES: frozenset[str] = frozenset({"node", "node.exe"})

_SAFE_INLINE_PYTHON_FLAGS: frozenset[str] = frozenset(
    {"-u", "-b", "-e", "-i", "-o", "-oo", "-s", "-q", "-v"}
)


def _parse_hook_command_win32(command: str) -> list[str]:
    """Parse a single Windows hook command into argv, rejecting shell metacharacters."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    token_started = False
    n = len(command)
    i = 0

    while i < n:
        ch = command[i]
        if in_quotes:
            if ch == "\\":
                bs_count = 0
                while i < n and command[i] == "\\":
                    bs_count += 1
                    i += 1
                if i < n and command[i] == '"':
                    buf.append("\\" * (bs_count // 2))
                    if bs_count % 2 == 1:
                        buf.append('"')
                    else:
                        in_quotes = False
                    i += 1
                else:
                    buf.append("\\" * bs_count)
                continue
            if ch == '"':
                in_quotes = False
                i += 1
                continue
            if ch in ("`", "\n", "\r") or (ch == "$" and i + 1 < n and command[i + 1] == "("):
                raise ValueError("Unsafe shell expansion or newline inside quoted hook command.")
            buf.append(ch)
            i += 1
            continue

        if ch in (" ", "\t"):
            if token_started:
                tokens.append("".join(buf))
                buf.clear()
                token_started = False
            i += 1
            continue

        if ch in (";", "|", "&", "<", ">", "`", "\n", "\r", "(", ")"):
            raise ValueError(
                f"Shell operator or metacharacter {ch!r} is not allowed in hook command."
            )
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            raise ValueError("Command substitution '$(' is not allowed in hook command.")

        if ch == '"':
            in_quotes = True
            token_started = True
            i += 1
            continue

        token_started = True
        buf.append(ch)
        i += 1

    if in_quotes:
        raise ValueError("Unbalanced quotes in hook command.")
    if token_started:
        tokens.append("".join(buf))

    if tokens and tokens[0].lower() == "call" and len(tokens) > 1:
        tokens = tokens[1:]
    return tokens


def _parse_hook_command_posix(command: str) -> list[str]:
    """Parse a single POSIX hook command into argv, rejecting shell metacharacters."""
    in_single = False
    in_double = False
    escaped = False
    n = len(command)

    for i, ch in enumerate(command):
        if escaped:
            escaped = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
                continue
            if ch == '"':
                in_double = False
                continue
            if ch in ("`", "\n", "\r") or (ch == "$" and i + 1 < n and command[i + 1] == "("):
                raise ValueError("Unsafe shell expansion or newline inside quoted hook command.")
            continue

        if ch == "\\":
            escaped = True
            continue
        if ch == "'":
            in_single = True
            continue
        if ch == '"':
            in_double = True
            continue
        if ch in (";", "|", "&", "<", ">", "`", "\n", "\r", "(", ")"):
            raise ValueError(
                f"Shell operator or metacharacter {ch!r} is not allowed in hook command."
            )
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            raise ValueError("Command substitution '$(' is not allowed in hook command.")

    if in_single or in_double or escaped:
        raise ValueError("Unbalanced quotes or trailing escape in hook command.")

    try:
        return shlex.split(command, posix=True)
    except ValueError as exc:
        raise ValueError(f"Failed to parse hook command: {exc}") from exc


def _parse_hook_command_argv(command: str) -> list[str]:
    """Parse a non-managed hook command into a single direct-execution ``argv``."""
    stripped = command.strip()
    if not stripped:
        raise ValueError("Hook command must not be empty.")
    argv = (
        _parse_hook_command_win32(stripped)
        if sys.platform == "win32"
        else _parse_hook_command_posix(stripped)
    )
    if not argv:
        raise ValueError("Hook command must not be empty.")
    return argv


def _same_canonical_path(first: Path, second: Path) -> bool:
    return os.path.normcase(str(first.resolve())) == os.path.normcase(str(second.resolve()))


def _token_matches_script(
    token: str,
    *,
    raw_script_path: str,
    resolved_script: Path,
    source_file: str | None,
) -> bool:
    """Return True if ``token`` refers to the pinned ``resolved_script``."""
    if not token:
        return False
    if token == raw_script_path:
        return True
    tok_path = Path(token)
    if tok_path.is_absolute():
        return _same_canonical_path(tok_path, resolved_script)
    if source_file:
        candidate = Path(source_file).resolve().parent / tok_path
        if _same_canonical_path(candidate, resolved_script):
            return True
    return False


def _is_python_interpreter(exe: str) -> bool:
    name = Path(exe).name.lower()
    if name in _PYTHON_INTERPRETER_NAMES:
        return True
    return name.startswith("python3.") and (
        name.endswith(".exe") or name.replace(".", "").isalnum()
    )


def _is_verified_inline_command(argv: Sequence[str]) -> bool:
    """Return True only when ``argv`` executes inline code completely contained in ``argv``."""
    if len(argv) < 3:
        return False
    exe_name = Path(argv[0]).name.lower()
    if _is_python_interpreter(argv[0]):
        idx = 1
        while idx < len(argv) and argv[idx].startswith("-") and argv[idx] != "-c":
            if argv[idx].lower() not in _SAFE_INLINE_PYTHON_FLAGS:
                return False
            idx += 1
        return idx + 1 < len(argv) and argv[idx] == "-c"
    if exe_name in _NODE_INTERPRETER_NAMES:
        idx = 1
        while idx < len(argv) and argv[idx].startswith("-") and argv[idx] not in ("-e", "--eval"):
            idx += 1
        return idx + 1 < len(argv) and argv[idx] in ("-e", "--eval")
    return False


@dataclass(slots=True)
class _VerifiedHookArtifact:
    """Validated hook execution plan backed by verified in-memory script bytes."""

    digest: str
    argv: list[str]
    script_arg_index: int | None
    resolved_script: Path | None
    script_bytes: bytes | None


def _resolve_executable(
    exe: str,
    *,
    env: dict[str, str],
    cwd: Path,
    hook_name: str,
    digest: str,
) -> str:
    """Resolve an executable without allowing workspace ``cwd`` shadowing."""
    exe_path = Path(exe)
    if exe_path.is_absolute():
        return str(exe_path)
    if "/" in exe or "\\" in exe:
        raise HookTrustError(
            hook_name=hook_name,
            expected_hash=digest,
            actual_hash=digest,
            message=(
                f"Hook '{hook_name}' uses relative executable path {exe!r}; "
                "use an absolute path, pinned script_path, or PATH executable."
            ),
        )

    cwd_norm = os.path.normcase(str(cwd.resolve()))
    path_entries: list[str] = []
    for entry in env.get("PATH", "").split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned or cleaned in (".", "./", ".\\"):
            continue
        try:
            resolved_entry = os.path.normcase(str(Path(cleaned).resolve()))
        except OSError:
            continue
        if resolved_entry == cwd_norm:
            continue
        path_entries.append(cleaned)

    safe_path = os.pathsep.join(path_entries)
    found = shutil.which(exe, path=safe_path) if safe_path else None
    if found:
        return found
    if _is_python_interpreter(exe):
        return sys.executable
    raise HookTrustError(
        hook_name=hook_name,
        expected_hash=digest,
        actual_hash=digest,
        message=f"Hook '{hook_name}' executable {exe!r} was not found on sanitized PATH.",
    )


async def _drain_pipe(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> tuple[str, bool]:
    if stream is None:
        return "", False
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await stream.read(16_384)
        if not chunk:
            break
        remaining = max_bytes - total
        if remaining > 0:
            chunks.append(chunk[:remaining])
            total += min(len(chunk), remaining)
            if len(chunk) > remaining:
                truncated = True
        else:
            truncated = True
    return b"".join(chunks).decode("utf-8", errors="replace"), truncated


async def _run_argv_bounded(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
    max_output_bytes: int = 1_048_576,
) -> CommandResult:
    """Execute ``argv`` directly (no shell) with bounded output and timeout cleanup."""
    popen_kwargs: dict[str, Any] = dict(subprocess_no_window_kwargs())
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True

    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
        env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **popen_kwargs,
    )

    stdout_task = asyncio.create_task(_drain_pipe(proc.stdout, max_output_bytes))
    stderr_task = asyncio.create_task(_drain_pipe(proc.stderr, max_output_bytes))

    timed_out = False
    try:
        await asyncio.wait_for(proc.wait(), timeout=timeout_seconds)
    except TimeoutError:
        timed_out = True
        if sys.platform == "win32":
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.kill()
        else:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(proc.pid, signal.SIGKILL)
        with contextlib.suppress(TimeoutError, OSError):
            await asyncio.wait_for(proc.wait(), timeout=2.0)

    stdout_text, stdout_trunc = await stdout_task
    stderr_text, stderr_trunc = await stderr_task
    exit_code = -1 if timed_out else (proc.returncode if proc.returncode is not None else -1)
    return CommandResult(
        exit_code=exit_code,
        stdout=stdout_text,
        stderr=stderr_text,
        timed_out=timed_out,
        stdout_truncated=stdout_trunc,
        stderr_truncated=stderr_trunc,
    )


class HookTrustStore:
    """Persistent SHA-256 trust pin store for lifecycle hooks."""

    def __init__(self, trust_file: Path | None = None) -> None:
        self._trust_file = (
            trust_file.resolve()
            if trust_file is not None
            else (get_codex_home() / "hooks_trust.json")
        )

    @property
    def trust_file(self) -> Path:
        """Return the path to the backing JSON trust store file."""
        return self._trust_file

    def _read_records(self) -> dict[str, str]:
        """Load pinned ``{hook_name: sha256_hex}`` records from disk."""
        if not self._trust_file.is_file():
            return {}
        try:
            raw = json.loads(self._trust_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        hooks_map = raw.get("hooks", raw)
        if not isinstance(hooks_map, dict):
            return {}
        return {
            str(key): str(val)
            for key, val in hooks_map.items()
            if isinstance(key, str) and isinstance(val, str)
        }

    def _write_records_atomic(self, records: dict[str, str]) -> None:
        """Persist ``records`` atomically across Windows, macOS, and Linux."""
        self._trust_file.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"hooks": records}, indent=2, sort_keys=True) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            dir=str(self._trust_file.parent),
            prefix=".hooks_trust_",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self._trust_file)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
            raise

    def trust_hook(self, defn: HookDefinition) -> str:
        """Compute and atomically persist the SHA-256 trust pin for ``defn``."""
        digest = compute_hook_hash(defn)
        records = self._read_records()
        records[defn.name] = digest
        self._write_records_atomic(records)
        return digest

    def revoke_hook(self, name: str) -> bool:
        """Remove a hook trust pin by name; return True if a pin was removed."""
        records = self._read_records()
        if name not in records:
            return False
        del records[name]
        self._write_records_atomic(records)
        return True

    def _verify_trusted_artifact(self, defn: HookDefinition) -> _VerifiedHookArtifact:
        """Verify trust pin AND ensure ``defn.command`` only runs pinned code."""
        actual_hash, resolved_script, script_bytes = _compute_hook_hash_and_script_bytes(defn)
        records = self._read_records()
        expected_hash = records.get(defn.name)
        if expected_hash is None or not hmac.compare_digest(expected_hash, actual_hash):
            raise HookTrustError(
                hook_name=defn.name,
                expected_hash=expected_hash,
                actual_hash=actual_hash,
            )

        try:
            argv = _parse_hook_command_argv(defn.command)
        except ValueError as exc:
            raise HookTrustError(
                hook_name=defn.name,
                expected_hash=expected_hash,
                actual_hash=actual_hash,
                message=f"Hook '{defn.name}' command rejected: {exc}",
            ) from exc

        if defn.script_path is not None:
            if resolved_script is None or script_bytes is None:
                raise HookTrustError(
                    hook_name=defn.name,
                    expected_hash=expected_hash,
                    actual_hash=actual_hash,
                    message=(
                        f"Hook '{defn.name}' pinned script_path {defn.script_path!r} "
                        "could not be canonically resolved to an existing file."
                    ),
                )

            script_idx: int | None = None
            for idx, token in enumerate(argv):
                if _token_matches_script(
                    token,
                    raw_script_path=defn.script_path,
                    resolved_script=resolved_script,
                    source_file=defn.source_file,
                ):
                    script_idx = idx
                    break

            if script_idx is None:
                raise HookTrustError(
                    hook_name=defn.name,
                    expected_hash=expected_hash,
                    actual_hash=actual_hash,
                    message=(
                        f"Hook '{defn.name}' command does not invoke its pinned "
                        f"script_path {defn.script_path!r}."
                    ),
                )

            if script_idx > 0:
                for pre_tok in argv[1:script_idx]:
                    lower_tok = pre_tok.lower()
                    if (
                        not pre_tok.startswith("-")
                        or lower_tok in _FORBIDDEN_PRE_SCRIPT_FLAGS
                        or lower_tok.startswith(("-c", "-m", "-e"))
                    ):
                        raise HookTrustError(
                            hook_name=defn.name,
                            expected_hash=expected_hash,
                            actual_hash=actual_hash,
                            message=(
                                f"Hook '{defn.name}' contains unsupported pre-script argument "
                                f"{pre_tok!r} before pinned script_path."
                            ),
                        )

            return _VerifiedHookArtifact(
                digest=actual_hash,
                argv=argv,
                script_arg_index=script_idx,
                resolved_script=resolved_script,
                script_bytes=script_bytes,
            )

        # No script_path: only self-contained inline commands covered by the pin are permitted.
        if not _is_verified_inline_command(argv):
            raise HookTrustError(
                hook_name=defn.name,
                expected_hash=expected_hash,
                actual_hash=actual_hash,
                message=(
                    f"Hook '{defn.name}' has no pinned script_path and uses an opaque or "
                    "external executable input not covered by the trust pin."
                ),
            )

        return _VerifiedHookArtifact(
            digest=actual_hash,
            argv=argv,
            script_arg_index=None,
            resolved_script=None,
            script_bytes=None,
        )

    def verify_trusted(self, defn: HookDefinition) -> None:
        """Verify ``defn`` matches its pinned SHA-256 digest, or raise ``HookTrustError``."""
        if defn.managed:
            return
        self._verify_trusted_artifact(defn)


def load_hooks_file(path: Path, *, managed: bool = False) -> list[HookDefinition]:
    """Load hook definitions from a JSON file with schema ``{"hooks": [...]}``."""
    resolved = path.resolve()
    raw = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Hooks file '{resolved}' must contain a JSON object.")
    entries = raw.get("hooks")
    if not isinstance(entries, list):
        raise ValueError(f"Hooks file '{resolved}' must contain a 'hooks' list.")

    definitions: list[HookDefinition] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"Each entry in '{resolved}' must be a JSON object.")
        merged = dict(entry)
        merged["source_file"] = str(resolved)
        # Never allow an untrusted hooks JSON file to self-elevate to managed=True.
        merged["managed"] = managed
        definitions.append(HookDefinition.model_validate(merged))
    return definitions


def _parse_stdout_decision(stdout: str) -> tuple[HookAction, str, dict[str, Any] | None] | None:
    """Parse an optional JSON decision object from the last non-empty stdout line."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        parsed = json.loads(lines[-1])
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    raw_action = parsed.get("action")
    if not isinstance(raw_action, str):
        return None
    try:
        action = HookAction(raw_action)
    except ValueError:
        return None

    raw_reason = parsed.get("reason")
    reason = str(raw_reason) if raw_reason is not None else ""
    raw_modified = parsed.get("modified_arguments")
    modified_arguments = dict(raw_modified) if isinstance(raw_modified, dict) else None
    return action, reason, modified_arguments


class HookRunner:
    """Executes matched lifecycle hooks after fail-closed SHA-256 trust verification."""

    def __init__(
        self,
        hooks: Sequence[HookDefinition],
        trust_store: HookTrustStore,
        *,
        env_policy: ShellEnvironmentPolicy | None = None,
    ) -> None:
        self._hooks: tuple[HookDefinition, ...] = tuple(hooks)
        self._trust_store = trust_store
        self._env_policy = env_policy if env_policy is not None else ShellEnvironmentPolicy()

    async def run_event(
        self,
        event: HookEvent,
        *,
        target: str = "",
        payload: dict[str, Any] | None = None,
        cwd: Path,
    ) -> HookDecision:
        """Run all matching hooks for ``event`` and return the aggregated ``HookDecision``."""
        matched = [
            hook
            for hook in self._hooks
            if hook.event == event and fnmatch.fnmatchcase(target, hook.matcher)
        ]
        if not matched:
            return HookDecision(action=HookAction.ALLOW)

        current_payload: dict[str, Any] = dict(payload) if payload is not None else {}
        if isinstance(current_payload.get("arguments"), dict):
            current_payload["arguments"] = dict(current_payload["arguments"])

        modified_arguments: dict[str, Any] | None = None
        was_modified = False
        last_reason = ""
        stdout_parts: list[str] = []

        for hook in matched:
            env = build_sanitized_env(self._env_policy)
            env["CODEX_HOOK_EVENT"] = str(event)
            env["CODEX_HOOK_PAYLOAD"] = json.dumps(current_payload, ensure_ascii=False)

            if hook.managed:
                result = await run_command_bounded(
                    hook.command,
                    cwd=cwd,
                    env=env,
                    timeout_seconds=hook.timeout_seconds,
                )
            else:
                # Fail-closed trust verification + artifact pinning BEFORE execution.
                verified = self._trust_store._verify_trusted_artifact(hook)
                exec_argv = list(verified.argv)
                tmp_dir: Path | None = None
                tmp_script: Path | None = None
                try:
                    if (
                        verified.script_arg_index is not None
                        and verified.resolved_script is not None
                        and verified.script_bytes is not None
                    ):
                        tmp_dir = Path(tempfile.mkdtemp(prefix="codex-hook-verified-"))
                        if sys.platform != "win32":
                            os.chmod(tmp_dir, 0o700)
                        tmp_script = tmp_dir / verified.resolved_script.name
                        tmp_script.write_bytes(verified.script_bytes)
                        if sys.platform == "win32":
                            with contextlib.suppress(OSError):
                                os.chmod(tmp_script, 0o444)
                        else:
                            orig_exec = False
                            with contextlib.suppress(OSError):
                                orig_exec = bool(
                                    verified.resolved_script.stat().st_mode & stat.S_IXUSR
                                )
                            mode = (
                                0o500
                                if (verified.script_arg_index == 0 or orig_exec)
                                else 0o400
                            )
                            os.chmod(tmp_script, mode)
                        exec_argv[verified.script_arg_index] = str(tmp_script)
                        env["CODEX_HOOK_SCRIPT_PATH"] = str(verified.resolved_script)

                    if verified.script_arg_index != 0:
                        exec_argv[0] = _resolve_executable(
                            exec_argv[0],
                            env=env,
                            cwd=cwd,
                            hook_name=hook.name,
                            digest=verified.digest,
                        )

                    result = await _run_argv_bounded(
                        exec_argv,
                        cwd=cwd,
                        env=env,
                        timeout_seconds=hook.timeout_seconds,
                    )
                finally:
                    if tmp_script is not None:
                        with contextlib.suppress(OSError):
                            os.chmod(tmp_script, 0o600)
                        with contextlib.suppress(OSError):
                            tmp_script.unlink()
                    if tmp_dir is not None:
                        with contextlib.suppress(OSError):
                            tmp_dir.rmdir()

            if result.stdout:
                if stdout_parts and not stdout_parts[-1].endswith("\n"):
                    stdout_parts.append("\n")
                stdout_parts.append(result.stdout)

            parsed = _parse_stdout_decision(result.stdout)

            if event in _FAIL_CLOSED_EVENTS and (result.timed_out or result.exit_code != 0):
                if parsed is not None and parsed[1]:
                    fail_reason = parsed[1]
                elif result.timed_out:
                    fail_reason = f"Hook '{hook.name}' timed out after {hook.timeout_seconds}s."
                else:
                    stderr_text = result.stderr.strip()
                    fail_reason = (
                        stderr_text
                        if stderr_text
                        else f"Hook '{hook.name}' exited with code {result.exit_code}."
                    )
                return HookDecision(
                    action=HookAction.BLOCK,
                    reason=fail_reason,
                    stdout="".join(stdout_parts),
                )

            if parsed is None:
                continue

            action, reason, hook_modified = parsed
            if action == HookAction.BLOCK:
                return HookDecision(
                    action=HookAction.BLOCK,
                    reason=reason or f"Blocked by hook '{hook.name}'.",
                    stdout="".join(stdout_parts),
                )

            if reason:
                last_reason = reason

            if action == HookAction.MODIFY:
                was_modified = True
                if hook_modified is not None:
                    if modified_arguments is None:
                        modified_arguments = dict(hook_modified)
                    else:
                        modified_arguments.update(hook_modified)

                    if isinstance(current_payload.get("arguments"), dict):
                        current_payload["arguments"] = {
                            **current_payload["arguments"],
                            **hook_modified,
                        }
                    else:
                        current_payload.update(hook_modified)

        if was_modified:
            return HookDecision(
                action=HookAction.MODIFY,
                reason=last_reason,
                modified_arguments=modified_arguments,
                stdout="".join(stdout_parts),
            )
        return HookDecision(
            action=HookAction.ALLOW,
            reason=last_reason,
            stdout="".join(stdout_parts),
        )
