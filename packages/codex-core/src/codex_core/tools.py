"""Built-in agent tools and tool registry for codex-core."""

from __future__ import annotations

import asyncio
import difflib
import os
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from codex_core.compaction import APPROX_BYTES_PER_TOKEN, truncate_middle_out
from codex_core.interfaces import Tool, ToolResult
from codex_core.permissions import resolve_permission_profile
from codex_core.sandbox import SandboxUnavailableError, execute_sandboxed_command
from codex_core.security import PathGuard, PathSecurityError, build_sanitized_env
from codex_protocol import CodexConfig

ConfigProvider = Callable[[], CodexConfig]

_DEFAULT_MAX_BYTES = 65_536
_DEFAULT_MAX_DIR_ENTRIES = 200
_DEFAULT_MAX_GREP_MATCHES = 100
_DEFAULT_COMMAND_TIMEOUT_SECONDS = 60.0
_BINARY_PROBE_BYTES = 8192
_LINE_COUNT_MAX_FILE_BYTES = 1_048_576
_STREAM_CHUNK_BYTES = 65_536


class _ConfigAwareTool:
    """Mixin providing live ``CodexConfig`` resolution via provider or updateable fallback."""

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        self._config: CodexConfig | None = config
        self._config_provider: ConfigProvider | None = config_provider

    def update_config(self, config: CodexConfig | None) -> None:
        """Update the fallback ``CodexConfig`` used when no live provider is attached."""
        self._config = config

    def _get_config(self) -> CodexConfig:
        if self._config_provider is not None:
            return self._config_provider()
        if self._config is not None:
            return self._config
        return CodexConfig()


def _build_path_guard(cwd: Path, config: CodexConfig | None = None) -> PathGuard:
    """Create a ``PathGuard`` derived from the full resolved ``PermissionProfile``."""
    effective_config = config if config is not None else CodexConfig()
    try:
        profile = resolve_permission_profile(effective_config, workspace_root=cwd)
    except ValueError as exc:
        raise PathSecurityError(f"Invalid permission configuration: {exc}") from exc
    return PathGuard(
        cwd,
        read_only_paths=profile.read_only_paths,
        denied_globs=profile.denied_globs,
        writable_roots=profile.writable_roots,
        readable_roots=profile.readable_roots,
    )


def _relative_posix(target: Path, workspace_root: Path) -> str:
    """Compute a normalized POSIX path relative to ``workspace_root``, or absolute if outside."""
    try:
        rel = target.relative_to(workspace_root)
        return "." if not rel.parts else PurePosixPath(*rel.parts).as_posix()
    except ValueError:
        pass
    ws_norm = os.path.normcase(os.path.normpath(str(workspace_root)))
    tgt_norm = os.path.normcase(os.path.normpath(str(target)))
    try:
        if os.path.commonpath([ws_norm, tgt_norm]) == ws_norm:
            rel_parts = target.parts[len(workspace_root.parts) :]
            return "." if not rel_parts else PurePosixPath(*rel_parts).as_posix()
    except ValueError:
        pass
    return target.as_posix()


def _count_remaining_lines_bounded(handle: Any) -> int:
    """Count remaining lines in an open binary file using fixed-size chunks."""
    newlines = 0
    saw_any = False
    last_byte_was_nl = True
    while True:
        chunk = handle.read(_STREAM_CHUNK_BYTES)
        if not chunk:
            break
        saw_any = True
        newlines += chunk.count(b"\n")
        last_byte_was_nl = chunk.endswith(b"\n")
    if saw_any and not last_byte_was_nl:
        return newlines + 1
    return newlines


def _read_file_lines_sync(
    target: Path,
    *,
    start_line: int | None,
    end_line: int | None,
    max_bytes: int,
) -> tuple[str, bool, int, int]:
    file_size = target.stat().st_size

    if start_line is None and end_line is None:
        with target.open("rb") as handle:
            if file_size <= max_bytes:
                raw = handle.read(max_bytes + 1)
                if len(raw) <= max_bytes:
                    text = raw.decode("utf-8", errors="replace")
                    return text, False, len(raw), len(text.splitlines())

                head_len = max(1, max_bytes // 2)
                tail_len = max(0, max_bytes - head_len)
                head_bytes = raw[:head_len]
                tail_bytes = raw[head_len:max_bytes] if tail_len > 0 else b""
                head_text = head_bytes.decode("utf-8", errors="replace")
                tail_text = tail_bytes.decode("utf-8", errors="replace")
                if tail_text:
                    truncated_text = (
                        f"{head_text}"
                        "\n... [Warning: truncated output; ~1 tokens truncated] ...\n"
                        f"{tail_text}"
                        f"\n...[truncated at {max_bytes} bytes]"
                    )
                else:
                    truncated_text = f"{head_text}\n...[truncated at {max_bytes} bytes]"
                approx_lines = len(head_text.splitlines()) + len(tail_text.splitlines())
                return truncated_text, True, max_bytes, approx_lines

            head_len = max(1, max_bytes // 2)
            tail_len = max(0, max_bytes - head_len)
            head_bytes = handle.read(head_len)
            tail_bytes = b""
            if tail_len > 0:
                seek_pos = max(len(head_bytes), file_size - tail_len)
                try:
                    handle.seek(seek_pos)
                    tail_bytes = handle.read(tail_len)
                except OSError:
                    tail_bytes = b""

        bytes_read = min(max_bytes, len(head_bytes) + len(tail_bytes))
        omitted_bytes = max(1, file_size - bytes_read)
        omitted_tokens = max(1, omitted_bytes // APPROX_BYTES_PER_TOKEN)
        head_text = head_bytes.decode("utf-8", errors="replace")
        tail_text = tail_bytes.decode("utf-8", errors="replace")
        if tail_text:
            truncated_text = (
                f"{head_text}"
                f"\n... [Warning: truncated output; ~{omitted_tokens} tokens truncated] ...\n"
                f"{tail_text}"
                f"\n...[truncated at {max_bytes} bytes]"
            )
        else:
            truncated_text = f"{head_text}\n...[truncated at {max_bytes} bytes]"
        approx_lines = len(head_text.splitlines()) + len(tail_text.splitlines())
        return truncated_text, True, bytes_read, approx_lines

    lo = max(1, start_line or 1)
    requested_hi = end_line
    selected_lines: list[str] = []
    collected_bytes = 0
    truncated = False
    current_line_no = 1
    last_line_no = 0
    reached_eof = False

    with target.open("rb") as handle:
        # Stream past lines preceding `lo` with constant memory even on multi-GB lines.
        while current_line_no < lo:
            chunk = handle.readline(_STREAM_CHUNK_BYTES)
            if not chunk:
                reached_eof = True
                break
            if chunk.endswith(b"\n"):
                current_line_no += 1
            else:
                # Finish skipping an ultra-long line without buffering it in memory.
                while True:
                    cont = handle.readline(_STREAM_CHUNK_BYTES)
                    if not cont:
                        reached_eof = True
                        current_line_no += 1
                        break
                    if cont.endswith(b"\n"):
                        current_line_no += 1
                        break

        if not reached_eof:
            while requested_hi is None or current_line_no <= requested_hi:
                remaining = max_bytes - collected_bytes
                if remaining <= 0:
                    if handle.read(1):
                        truncated = True
                    break

                raw_line = handle.readline(remaining + 1)
                if not raw_line:
                    reached_eof = True
                    break

                line_exceeded_budget = (
                    not raw_line.endswith(b"\n") and len(raw_line) > remaining
                )
                line_bytes = raw_line.rstrip(b"\r\n")
                line_text = line_bytes.decode("utf-8", errors="replace")
                numbered_line = f"{current_line_no}: {line_text}"
                entry_bytes = len(numbered_line.encode("utf-8")) + (1 if selected_lines else 0)

                if line_exceeded_budget or (collected_bytes + entry_bytes > max_bytes):
                    if not selected_lines:
                        clipped = numbered_line.encode("utf-8")[:max_bytes].decode(
                            "utf-8", errors="ignore"
                        )
                        selected_lines.append(clipped)
                        last_line_no = current_line_no
                    truncated = True
                    break

                selected_lines.append(numbered_line)
                collected_bytes += entry_bytes
                last_line_no = current_line_no
                current_line_no += 1

        if not selected_lines:
            total_lines = current_line_no - 1
            hi = min(total_lines, requested_hi if requested_hi is not None else total_lines)
            msg = f"(file has {total_lines} lines; requested range {lo}-{hi} is empty)"
            return msg, False, 0, total_lines

        if not truncated and file_size <= _LINE_COUNT_MAX_FILE_BYTES:
            remaining_lines = 0 if reached_eof else _count_remaining_lines_bounded(handle)
            total_lines = last_line_no + remaining_lines
            header = f"[Lines {lo}-{last_line_no} of {total_lines}]\n"
        else:
            total_lines = last_line_no
            suffix = " (truncated)" if truncated else ""
            header = f"[Lines {lo}-{last_line_no}{suffix}]\n"

    combined = header + "\n".join(selected_lines)
    if truncated:
        combined += f"\n...[truncated at {max_bytes} bytes]"
        return combined, True, max_bytes, total_lines

    encoded = combined.encode("utf-8")
    if len(encoded) > max_bytes:
        max_tokens = max(1, max_bytes // APPROX_BYTES_PER_TOKEN)
        combined, _ = truncate_middle_out(combined, max_tokens=max_tokens)
        return combined, True, max_bytes, total_lines
    return combined, False, len(encoded), total_lines


def _list_dir_sync(target: Path, max_entries: int) -> tuple[list[str], bool]:
    raw_entries: list[tuple[bool, str, str]] = []
    with os.scandir(target) as it:
        for entry in it:
            if entry.name.lower() == ".git":
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            display = f"{entry.name}/" if is_dir else entry.name
            raw_entries.append((not is_dir, entry.name.lower(), display))

    raw_entries.sort(key=lambda item: (item[0], item[1]))
    truncated = len(raw_entries) > max_entries
    entries = [item[2] for item in raw_entries[:max_entries]]
    return entries, truncated


def _is_binary_file(path: Path) -> bool:
    with path.open("rb") as handle:
        sample = handle.read(_BINARY_PROBE_BYTES)
    return b"\x00" in sample


def _grep_search_sync(
    *,
    guard: PathGuard,
    target: Path,
    pattern: str,
    use_regex: bool,
    case_sensitive: bool,
    max_matches: int,
) -> tuple[list[str], bool, int]:
    flags = 0 if case_sensitive else re.IGNORECASE
    compiled = re.compile(pattern, flags) if use_regex else None
    needle = pattern if case_sensitive else pattern.lower()

    files_to_scan: list[Path] = []
    if target.is_file():
        files_to_scan.append(target)
    else:
        for root_str, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d.lower() != ".git")
            root_path = Path(root_str)
            for filename in sorted(files):
                candidate = root_path / filename
                try:
                    checked = guard.resolve_checked(candidate, write=False)
                except PathSecurityError:
                    continue
                if checked.is_file():
                    files_to_scan.append(checked)

    matches: list[str] = []
    truncated = False
    files_searched = 0

    for file_path in files_to_scan:
        try:
            if _is_binary_file(file_path):
                continue
        except OSError:
            continue

        files_searched += 1
        rel_posix = _relative_posix(file_path, guard.workspace_root)
        try:
            with file_path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_no, raw_line in enumerate(handle, start=1):
                    line = raw_line.rstrip("\r\n")
                    if compiled is not None:
                        matched = compiled.search(line) is not None
                    else:
                        haystack = line if case_sensitive else line.lower()
                        matched = needle in haystack

                    if matched:
                        if len(matches) >= max_matches:
                            truncated = True
                            return matches, truncated, files_searched
                        matches.append(f"{rel_posix}:{line_no}:{line}")
        except OSError:
            continue

    return matches, truncated, files_searched


def _write_file_sync(target: Path, content: str, rel_posix: str) -> tuple[str, str]:
    existed = target.exists()
    old_text = target.read_text(encoding="utf-8", errors="replace") if existed else ""
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

    kind = "update" if existed else "create"
    old_lines = old_text.splitlines(keepends=True) if existed else []
    new_lines = content.splitlines(keepends=True)
    diff = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel_posix}" if existed else "/dev/null",
            tofile=f"b/{rel_posix}",
        )
    )
    return kind, diff


_UNICODE_PUNCT_TRANS = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201a": "'",
        "\u201b": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u201e": '"',
        "\u201f": '"',
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2015": "-",
        "\u2212": "-",
        "\u00a0": " ",
        "\u2002": " ",
        "\u2003": " ",
        "\u2009": " ",
        "\u202f": " ",
    }
)


def _normalize_line_unicode(line: str) -> str:
    return line.strip().translate(_UNICODE_PUNCT_TRANS)


def _find_line_span_matches(
    file_lines: list[str],
    pattern_lines: list[str],
    normalizer: Any,
) -> list[tuple[int, int]]:
    """Find all non-overlapping ``(start_idx, end_idx)`` line spans matching ``pattern_lines``."""
    p_len = len(pattern_lines)
    if p_len == 0 or p_len > len(file_lines):
        return []
    norm_pat = [normalizer(line) for line in pattern_lines]
    norm_file = [normalizer(line) for line in file_lines]
    matches: list[tuple[int, int]] = []
    idx = 0
    limit = len(file_lines) - p_len
    while idx <= limit:
        if norm_file[idx : idx + p_len] == norm_pat:
            matches.append((idx, idx + p_len))
            idx += p_len
        else:
            idx += 1
    return matches


def _apply_patch_sync(
    target: Path,
    old_text: str,
    new_text: str,
    replace_all: bool,
    rel_posix: str,
) -> tuple[str | None, int, str]:
    original = target.read_text(encoding="utf-8")

    # Tier 1: Exact substring match (fast path)
    occurrences = original.count(old_text)
    if occurrences > 0:
        if occurrences > 1 and not replace_all:
            return (
                f"Patch failed: 'old_text' matched {occurrences} times in '{rel_posix}' "
                "(set replace_all=true to replace all occurrences).",
                0,
                "",
            )
        updated = (
            original.replace(old_text, new_text)
            if replace_all
            else original.replace(old_text, new_text, 1)
        )
        replacements = occurrences if replace_all else 1
    else:
        # Tiers 2-4 (official Codex seek_sequence fallback):
        # rstrip whitespace -> strip whitespace -> Unicode punctuation normalization
        file_lines = original.splitlines(keepends=True)
        old_lines = old_text.splitlines()
        new_lines = new_text.splitlines()
        eol = "\r\n" if "\r\n" in original else "\n"
        had_trailing_nl = original.endswith(("\n", "\r\n"))

        spans: list[tuple[int, int]] = []
        for normalizer in (
            lambda s: s.rstrip("\r\n").rstrip(),
            lambda s: s.strip(),
            _normalize_line_unicode,
        ):
            spans = _find_line_span_matches(file_lines, old_lines, normalizer)
            if spans:
                break

        if not spans:
            return f"Patch failed: 'old_text' not found in '{rel_posix}'.", 0, ""
        if len(spans) > 1 and not replace_all:
            return (
                f"Patch failed: 'old_text' matched {len(spans)} times in '{rel_posix}' "
                "(set replace_all=true to replace all occurrences).",
                0,
                "",
            )

        target_spans = spans if replace_all else spans[:1]
        out_lines = list(file_lines)
        for start, end in reversed(target_spans):
            # Preserve line ending on the last line of the replacement block
            block_had_nl = out_lines[end - 1].endswith(("\n", "\r\n")) if end > start else True
            replacement_lines = [
                f"{line}{eol}" if (i < len(new_lines) - 1 or block_had_nl) else line
                for i, line in enumerate(new_lines)
            ]
            out_lines[start:end] = replacement_lines

        updated = "".join(out_lines)
        if had_trailing_nl and updated and not updated.endswith(("\n", "\r\n")):
            updated += eol
        replacements = len(target_spans)

    target.write_text(updated, encoding="utf-8")
    diff = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{rel_posix}",
            tofile=f"b/{rel_posix}",
        )
    )
    return None, replacements, diff


class ReadFileTool(_ConfigAwareTool):
    """Safely reads UTF-8 text files inside the workspace root."""

    name: str = "read_file"
    description: str = (
        "Read UTF-8 text content of a file inside the workspace. "
        "Optionally pass 1-indexed start_line/end_line to read a specific slice with line numbers."
    )
    is_mutating: bool = False

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        super().__init__(config=config, config_provider=config_provider)

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the file to read (must stay inside workspace).",
                },
                "start_line": {
                    "type": "integer",
                    "description": "Optional 1-indexed starting line number.",
                    "minimum": 1,
                },
                "end_line": {
                    "type": "integer",
                    "description": "Optional 1-indexed inclusive ending line number.",
                    "minimum": 1,
                },
                "max_bytes": {
                    "type": "integer",
                    "description": "Maximum number of bytes to read.",
                    "default": _DEFAULT_MAX_BYTES,
                    "minimum": 1,
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return ToolResult(
                output="Invalid argument 'path': expected a non-empty string.",
                is_error=True,
            )

        raw_start = arguments.get("start_line")
        if raw_start is not None and (
            isinstance(raw_start, bool) or not isinstance(raw_start, int) or raw_start < 1
        ):
            return ToolResult(
                output="Invalid argument 'start_line': expected a positive integer.",
                is_error=True,
            )

        raw_end = arguments.get("end_line")
        if raw_end is not None and (
            isinstance(raw_end, bool) or not isinstance(raw_end, int) or raw_end < 1
        ):
            return ToolResult(
                output="Invalid argument 'end_line': expected a positive integer.",
                is_error=True,
            )

        if raw_start is not None and raw_end is not None and raw_end < raw_start:
            return ToolResult(
                output="Invalid line range: 'end_line' must be >= 'start_line'.",
                is_error=True,
            )

        raw_max_bytes = arguments.get("max_bytes", _DEFAULT_MAX_BYTES)
        if (
            isinstance(raw_max_bytes, bool)
            or not isinstance(raw_max_bytes, int)
            or raw_max_bytes <= 0
        ):
            return ToolResult(
                output="Invalid argument 'max_bytes': expected a positive integer.",
                is_error=True,
            )

        try:
            guard = _build_path_guard(cwd, self._get_config())
            target = guard.resolve_checked(raw_path, write=False)
        except PathSecurityError as exc:
            return ToolResult(output=f"Access denied: {exc}", is_error=True)

        if not target.exists():
            return ToolResult(output=f"File not found: {raw_path}", is_error=True)

        if not target.is_file():
            return ToolResult(output=f"Path is not a file: {raw_path}", is_error=True)

        try:
            text, truncated, bytes_read, total_lines = await asyncio.to_thread(
                _read_file_lines_sync,
                target,
                start_line=raw_start,
                end_line=raw_end,
                max_bytes=raw_max_bytes,
            )
        except OSError as exc:
            return ToolResult(output=f"Failed to read '{raw_path}': {exc}", is_error=True)

        return ToolResult(
            output=text,
            is_error=False,
            metadata={
                "path": _relative_posix(target, guard.workspace_root),
                "bytes_read": bytes_read,
                "total_lines": total_lines,
                "truncated": truncated,
            },
        )


class ListDirTool(_ConfigAwareTool):
    """Lists files and subdirectories inside a workspace directory."""

    name: str = "list_dir"
    description: str = "List entries inside a directory within the workspace (skips .git)."
    is_mutating: bool = False

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        super().__init__(config=config, config_provider=config_provider)

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory path relative to workspace root.",
                    "default": ".",
                },
                "max_entries": {
                    "type": "integer",
                    "description": "Maximum number of entries to return.",
                    "default": _DEFAULT_MAX_DIR_ENTRIES,
                    "minimum": 1,
                },
            },
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        raw_path = arguments.get("path", ".")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return ToolResult(
                output="Invalid argument 'path': expected a non-empty string.",
                is_error=True,
            )

        raw_max_entries = arguments.get("max_entries", _DEFAULT_MAX_DIR_ENTRIES)
        if (
            isinstance(raw_max_entries, bool)
            or not isinstance(raw_max_entries, int)
            or raw_max_entries <= 0
        ):
            return ToolResult(
                output="Invalid argument 'max_entries': expected a positive integer.",
                is_error=True,
            )

        try:
            guard = _build_path_guard(cwd, self._get_config())
            target = guard.resolve_checked(raw_path, write=False)
        except PathSecurityError as exc:
            return ToolResult(output=f"Access denied: {exc}", is_error=True)

        if not target.exists():
            return ToolResult(output=f"Directory not found: {raw_path}", is_error=True)
        if not target.is_dir():
            return ToolResult(output=f"Path is not a directory: {raw_path}", is_error=True)

        try:
            entries, truncated = await asyncio.to_thread(_list_dir_sync, target, raw_max_entries)
        except OSError as exc:
            return ToolResult(output=f"Failed to list '{raw_path}': {exc}", is_error=True)

        output = "\n".join(entries) if entries else "(empty directory)"
        if truncated:
            output += f"\n...[truncated at {raw_max_entries} entries]"

        return ToolResult(
            output=output,
            is_error=False,
            metadata={
                "path": _relative_posix(target, guard.workspace_root),
                "count": len(entries),
                "truncated": truncated,
                "entries": entries,
            },
        )


class GrepSearchTool(_ConfigAwareTool):
    """Searches text files inside the workspace for literal or regex matches."""

    name: str = "grep_search"
    description: str = (
        "Search text files inside the workspace for a literal or regex pattern "
        "(skips .git and binary files)."
    )
    is_mutating: bool = False

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        super().__init__(config=config, config_provider=config_provider)

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Text or regular expression pattern to search for.",
                },
                "path": {
                    "type": "string",
                    "description": "File or directory path inside the workspace to search.",
                    "default": ".",
                },
                "regex": {
                    "type": "boolean",
                    "description": "Interpret pattern as a Python regular expression.",
                    "default": False,
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "Perform case-sensitive matching.",
                    "default": True,
                },
                "max_matches": {
                    "type": "integer",
                    "description": "Maximum number of matching lines to return.",
                    "default": _DEFAULT_MAX_GREP_MATCHES,
                    "minimum": 1,
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        pattern = arguments.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            return ToolResult(
                output="Invalid argument 'pattern': expected a non-empty string.",
                is_error=True,
            )

        raw_path = arguments.get("path", ".")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return ToolResult(
                output="Invalid argument 'path': expected a non-empty string.",
                is_error=True,
            )

        use_regex = arguments.get("regex", False)
        if not isinstance(use_regex, bool):
            return ToolResult(
                output="Invalid argument 'regex': expected a boolean.",
                is_error=True,
            )

        case_sensitive = arguments.get("case_sensitive", True)
        if not isinstance(case_sensitive, bool):
            return ToolResult(
                output="Invalid argument 'case_sensitive': expected a boolean.",
                is_error=True,
            )

        raw_max_matches = arguments.get("max_matches", _DEFAULT_MAX_GREP_MATCHES)
        if (
            isinstance(raw_max_matches, bool)
            or not isinstance(raw_max_matches, int)
            or raw_max_matches <= 0
        ):
            return ToolResult(
                output="Invalid argument 'max_matches': expected a positive integer.",
                is_error=True,
            )

        if use_regex:
            try:
                re.compile(pattern)
            except re.error as exc:
                return ToolResult(output=f"Invalid regular expression: {exc}", is_error=True)

        try:
            guard = _build_path_guard(cwd, self._get_config())
            target = guard.resolve_checked(raw_path, write=False)
        except PathSecurityError as exc:
            return ToolResult(output=f"Access denied: {exc}", is_error=True)

        if not target.exists():
            return ToolResult(output=f"Path not found: {raw_path}", is_error=True)

        try:
            matches, truncated, files_searched = await asyncio.to_thread(
                _grep_search_sync,
                guard=guard,
                target=target,
                pattern=pattern,
                use_regex=use_regex,
                case_sensitive=case_sensitive,
                max_matches=raw_max_matches,
            )
        except OSError as exc:
            return ToolResult(output=f"Search failed: {exc}", is_error=True)

        output = "\n".join(matches) if matches else "No matches found."
        if truncated:
            output += f"\n...[truncated at {raw_max_matches} matches]"

        return ToolResult(
            output=output,
            is_error=False,
            metadata={
                "path": _relative_posix(target, guard.workspace_root),
                "matches": len(matches),
                "truncated": truncated,
                "files_searched": files_searched,
            },
        )


class WriteFileTool(_ConfigAwareTool):
    """Creates or overwrites a UTF-8 text file inside the workspace root."""

    name: str = "write_file"
    description: str = "Create or overwrite a UTF-8 text file inside the workspace."
    is_mutating: bool = True

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        super().__init__(config=config, config_provider=config_provider)

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Target file path inside the workspace.",
                },
                "content": {
                    "type": "string",
                    "description": "Full UTF-8 text content to write.",
                },
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return ToolResult(
                output="Invalid argument 'path': expected a non-empty string.",
                is_error=True,
            )

        content = arguments.get("content")
        if not isinstance(content, str):
            return ToolResult(
                output="Invalid argument 'content': expected a string.",
                is_error=True,
            )

        try:
            guard = _build_path_guard(cwd, self._get_config())
            target = guard.ensure_writable(raw_path)
        except PathSecurityError as exc:
            return ToolResult(output=f"Access denied: {exc}", is_error=True)

        if target.exists() and target.is_dir():
            return ToolResult(output=f"Cannot overwrite directory: {raw_path}", is_error=True)

        rel_posix = _relative_posix(target, guard.workspace_root)
        try:
            kind, diff = await asyncio.to_thread(_write_file_sync, target, content, rel_posix)
        except OSError as exc:
            return ToolResult(output=f"Failed to write '{raw_path}': {exc}", is_error=True)

        bytes_written = len(content.encode("utf-8"))
        action = "Created" if kind == "create" else "Updated"
        return ToolResult(
            output=f"{action} '{rel_posix}' ({bytes_written} bytes).",
            is_error=False,
            metadata={
                "path": rel_posix,
                "kind": kind,
                "diff": diff,
                "bytes_written": bytes_written,
            },
        )


class ApplyPatchTool(_ConfigAwareTool):
    """Applies a targeted text replacement patch to an existing workspace file."""

    name: str = "apply_patch"
    description: str = "Replace an exact text snippet in an existing file inside the workspace."
    is_mutating: bool = True

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        super().__init__(config=config, config_provider=config_provider)

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the file to patch inside the workspace.",
                },
                "old_text": {
                    "type": "string",
                    "description": "Exact existing text to locate and replace.",
                },
                "new_text": {
                    "type": "string",
                    "description": "Replacement text.",
                },
                "replace_all": {
                    "type": "boolean",
                    "description": "Replace all occurrences instead of requiring a single match.",
                    "default": False,
                },
            },
            "required": ["path", "old_text", "new_text"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return ToolResult(
                output="Invalid argument 'path': expected a non-empty string.",
                is_error=True,
            )

        old_text = arguments.get("old_text")
        if not isinstance(old_text, str) or not old_text:
            return ToolResult(
                output="Invalid argument 'old_text': expected a non-empty string.",
                is_error=True,
            )

        new_text = arguments.get("new_text")
        if not isinstance(new_text, str):
            return ToolResult(
                output="Invalid argument 'new_text': expected a string.",
                is_error=True,
            )

        replace_all = arguments.get("replace_all", False)
        if not isinstance(replace_all, bool):
            return ToolResult(
                output="Invalid argument 'replace_all': expected a boolean.",
                is_error=True,
            )

        try:
            guard = _build_path_guard(cwd, self._get_config())
            target = guard.ensure_writable(raw_path)
        except PathSecurityError as exc:
            return ToolResult(output=f"Access denied: {exc}", is_error=True)

        if not target.exists():
            return ToolResult(output=f"File not found: {raw_path}", is_error=True)
        if not target.is_file():
            return ToolResult(output=f"Path is not a file: {raw_path}", is_error=True)

        rel_posix = _relative_posix(target, guard.workspace_root)
        try:
            error_msg, replacements, diff = await asyncio.to_thread(
                _apply_patch_sync,
                target,
                old_text,
                new_text,
                replace_all,
                rel_posix,
            )
        except (OSError, UnicodeDecodeError) as exc:
            return ToolResult(output=f"Failed to patch '{raw_path}': {exc}", is_error=True)

        if error_msg is not None:
            return ToolResult(output=error_msg, is_error=True)

        return ToolResult(
            output=f"Patched '{rel_posix}' ({replacements} replacement(s)).",
            is_error=False,
            metadata={
                "path": rel_posix,
                "kind": "update",
                "replacements": replacements,
                "diff": diff,
            },
        )


class RunCommandTool(_ConfigAwareTool):
    """Executes a shell command with OS sandbox, sanitized env, and bounded output."""

    name: str = "run_command"
    description: str = "Run a shell command inside the workspace with timeout and output bounds."
    is_mutating: bool = True

    def __init__(
        self,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> None:
        super().__init__(
            config=config if config is not None else CodexConfig(),
            config_provider=config_provider,
        )

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command to execute.",
                },
                "timeout_seconds": {
                    "type": "number",
                    "description": "Maximum execution time in seconds.",
                    "default": _DEFAULT_COMMAND_TIMEOUT_SECONDS,
                    "exclusiveMinimum": 0,
                },
                "cwd": {
                    "type": "string",
                    "description": "Optional working directory inside the workspace.",
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        command = arguments.get("command")
        if not isinstance(command, str) or not command.strip():
            return ToolResult(
                output="Invalid argument 'command': expected a non-empty string.",
                is_error=True,
            )

        raw_timeout = arguments.get("timeout_seconds", _DEFAULT_COMMAND_TIMEOUT_SECONDS)
        if (
            isinstance(raw_timeout, bool)
            or not isinstance(raw_timeout, int | float)
            or raw_timeout <= 0
        ):
            return ToolResult(
                output="Invalid argument 'timeout_seconds': expected a positive number.",
                is_error=True,
            )

        cfg = self._get_config()
        try:
            guard = _build_path_guard(cwd, cfg)
        except PathSecurityError as exc:
            return ToolResult(output=f"Access denied: {exc}", is_error=True)

        raw_cwd = arguments.get("cwd")
        if raw_cwd is not None:
            if not isinstance(raw_cwd, str) or not raw_cwd.strip():
                return ToolResult(
                    output="Invalid argument 'cwd': expected a non-empty string.",
                    is_error=True,
                )
            try:
                exec_cwd = guard.resolve_checked(raw_cwd, write=False)
            except PathSecurityError as exc:
                return ToolResult(output=f"Access denied: {exc}", is_error=True)
            if not exec_cwd.exists() or not exec_cwd.is_dir():
                return ToolResult(
                    output=f"Working directory not found: {raw_cwd}",
                    is_error=True,
                )
        else:
            exec_cwd = guard.workspace_root

        env = build_sanitized_env(cfg.shell_environment_policy)
        try:
            result = await execute_sandboxed_command(
                command,
                cwd=exec_cwd,
                config=cfg,
                workspace_root=guard.workspace_root,
                env=env,
                timeout_seconds=float(raw_timeout),
                max_output_bytes=cfg.max_command_output_bytes,
            )
        except SandboxUnavailableError as exc:
            return ToolResult(
                output=f"Sandbox unavailable (fail-closed): {exc}",
                is_error=True,
                metadata={
                    "sandbox_error": str(exc),
                    "execution_trust_mode": cfg.execution_trust_mode.value,
                },
            )
        except ValueError as exc:
            return ToolResult(
                output=f"Invalid permission configuration: {exc}",
                is_error=True,
            )

        lines: list[str] = []
        if result.timed_out:
            lines.append(f"Command timed out after {float(raw_timeout):g}s.")
        lines.append(f"exit_code: {result.exit_code}")
        if result.stdout:
            lines.append(f"stdout:\n{result.stdout}")
        if result.stderr:
            lines.append(f"stderr:\n{result.stderr}")

        is_error = result.timed_out or (result.exit_code is not None and result.exit_code != 0)
        return ToolResult(
            output="\n".join(lines),
            is_error=is_error,
            metadata={
                "exit_code": result.exit_code,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
                "timed_out": result.timed_out,
            },
        )


class ToolRegistry:
    """Registry of built-in and dynamically registered agent tools."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        """Register (or replace) a tool by its unique name."""
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        """Look up a registered tool by name."""
        return self._tools.get(name)

    def update_config(self, config: CodexConfig) -> None:
        """Propagate an updated ``CodexConfig`` to all registered config-aware tools."""
        for tool in self._tools.values():
            updater = getattr(tool, "update_config", None)
            if callable(updater):
                updater(config)

    def is_mutating(self, name: str) -> bool:
        """Return whether ``name`` may mutate workspace state (fail-safe True if unknown)."""
        tool = self._tools.get(name)
        if tool is None:
            return True
        return bool(getattr(tool, "is_mutating", True))

    def list_schemas(self) -> list[dict[str, Any]]:
        """Return JSON schemas for all registered tools."""
        return [
            {
                "type": "function",
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.json_schema(),
            }
            for tool in self._tools.values()
        ]

    @classmethod
    def default(
        cls,
        config: CodexConfig | None = None,
        *,
        config_provider: ConfigProvider | None = None,
    ) -> ToolRegistry:
        """Build a registry pre-populated with all 6 default built-in tools."""
        registry = cls()
        registry.register(ReadFileTool(config=config, config_provider=config_provider))
        registry.register(ListDirTool(config=config, config_provider=config_provider))
        registry.register(GrepSearchTool(config=config, config_provider=config_provider))
        registry.register(WriteFileTool(config=config, config_provider=config_provider))
        registry.register(ApplyPatchTool(config=config, config_provider=config_provider))
        registry.register(RunCommandTool(config=config, config_provider=config_provider))
        return registry
