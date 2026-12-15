"""Built-in agent tools and tool registry for codex-core."""

from __future__ import annotations

import asyncio
import difflib
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any

from codex_core.compaction import APPROX_BYTES_PER_TOKEN, truncate_middle_out
from codex_core.interfaces import Tool, ToolResult
from codex_core.process import run_command_bounded
from codex_core.security import PathGuard, PathSecurityError, build_sanitized_env
from codex_protocol import CodexConfig

_DEFAULT_MAX_BYTES = 65_536
_DEFAULT_MAX_DIR_ENTRIES = 200
_DEFAULT_MAX_GREP_MATCHES = 100
_DEFAULT_COMMAND_TIMEOUT_SECONDS = 60.0
_BINARY_PROBE_BYTES = 8192


def _build_path_guard(cwd: Path, config: CodexConfig | None = None) -> PathGuard:
    """Create a ``PathGuard`` honoring active ``PermissionProfile`` rules when configured."""
    if config is not None and config.default_permissions:
        profile = config.permissions.get(config.default_permissions)
        if profile is not None:
            return PathGuard(
                cwd,
                read_only_paths=profile.read_only_paths,
                denied_globs=profile.denied_globs,
            )
    return PathGuard(cwd)


def _relative_posix(target: Path, workspace_root: Path) -> str:
    """Compute a normalized POSIX path relative to ``workspace_root``."""
    rel_parts = target.parts[len(workspace_root.parts) :]
    if not rel_parts:
        return "."
    return PurePosixPath(*rel_parts).as_posix()


def _read_file_lines_sync(
    target: Path,
    *,
    start_line: int | None,
    end_line: int | None,
    max_bytes: int,
) -> tuple[str, bool, int, int]:
    raw_bytes = target.read_bytes()
    text = raw_bytes.decode("utf-8", errors="replace")
    all_lines = text.splitlines()
    total_lines = len(all_lines)

    if start_line is None and end_line is None:
        if len(raw_bytes) <= max_bytes:
            return text, False, len(raw_bytes), total_lines
        max_tokens = max(1, max_bytes // APPROX_BYTES_PER_TOKEN)
        truncated_text, was_truncated = truncate_middle_out(text, max_tokens=max_tokens)
        if was_truncated:
            truncated_text += f"\n...[truncated at {max_bytes} bytes]"
        return truncated_text, was_truncated, min(len(raw_bytes), max_bytes), total_lines

    lo = max(1, start_line or 1)
    hi = min(total_lines, end_line if end_line is not None else total_lines)
    if total_lines == 0 or lo > total_lines:
        msg = f"(file has {total_lines} lines; requested range {lo}-{hi} is empty)"
        return msg, False, 0, total_lines

    selected = all_lines[lo - 1 : hi]
    numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(selected, start=lo))
    header = f"[Lines {lo}-{hi} of {total_lines}]\n"
    combined = header + numbered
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


class ReadFileTool:
    """Safely reads UTF-8 text files inside the workspace root."""

    name: str = "read_file"
    description: str = (
        "Read UTF-8 text content of a file inside the workspace. "
        "Optionally pass 1-indexed start_line/end_line to read a specific slice with line numbers."
    )
    is_mutating: bool = False

    def __init__(self, config: CodexConfig | None = None) -> None:
        self._config = config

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

        guard = _build_path_guard(cwd, self._config)
        try:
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


class ListDirTool:
    """Lists files and subdirectories inside a workspace directory."""

    name: str = "list_dir"
    description: str = "List entries inside a directory within the workspace (skips .git)."
    is_mutating: bool = False

    def __init__(self, config: CodexConfig | None = None) -> None:
        self._config = config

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

        guard = _build_path_guard(cwd, self._config)
        try:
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


class GrepSearchTool:
    """Searches text files inside the workspace for literal or regex matches."""

    name: str = "grep_search"
    description: str = (
        "Search text files inside the workspace for a literal or regex pattern "
        "(skips .git and binary files)."
    )
    is_mutating: bool = False

    def __init__(self, config: CodexConfig | None = None) -> None:
        self._config = config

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

        guard = _build_path_guard(cwd, self._config)
        try:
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


class WriteFileTool:
    """Creates or overwrites a UTF-8 text file inside the workspace root."""

    name: str = "write_file"
    description: str = "Create or overwrite a UTF-8 text file inside the workspace."
    is_mutating: bool = True

    def __init__(self, config: CodexConfig | None = None) -> None:
        self._config = config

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

        guard = _build_path_guard(cwd, self._config)
        try:
            target = guard.resolve_checked(raw_path, write=True)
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


class ApplyPatchTool:
    """Applies a targeted text replacement patch to an existing workspace file."""

    name: str = "apply_patch"
    description: str = "Replace an exact text snippet in an existing file inside the workspace."
    is_mutating: bool = True

    def __init__(self, config: CodexConfig | None = None) -> None:
        self._config = config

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

        guard = _build_path_guard(cwd, self._config)
        try:
            target = guard.resolve_checked(raw_path, write=True)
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


class RunCommandTool:
    """Executes a shell command inside the workspace with sanitized env and bounded output."""

    name: str = "run_command"
    description: str = "Run a shell command inside the workspace with timeout and output bounds."
    is_mutating: bool = True

    def __init__(self, config: CodexConfig | None = None) -> None:
        self._config = config if config is not None else CodexConfig()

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

        guard = _build_path_guard(cwd, self._config)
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

        env = build_sanitized_env(self._config.shell_environment_policy)
        result = await run_command_bounded(
            command,
            cwd=exec_cwd,
            env=env,
            timeout_seconds=float(raw_timeout),
            max_output_bytes=self._config.max_command_output_bytes,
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
    def default(cls, config: CodexConfig | None = None) -> ToolRegistry:
        """Build a registry pre-populated with all 6 default built-in tools."""
        registry = cls()
        registry.register(ReadFileTool(config=config))
        registry.register(ListDirTool(config=config))
        registry.register(GrepSearchTool(config=config))
        registry.register(WriteFileTool(config=config))
        registry.register(ApplyPatchTool(config=config))
        registry.register(RunCommandTool(config=config))
        return registry
