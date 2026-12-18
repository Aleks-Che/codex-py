"""Shared git diff, review prompt, and WebSocket address helpers for codex-cli."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

_DEFAULT_WS_PORT = 8765
_HEX_OID_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_MAX_UNTRACKED_FILE_BYTES = 64 * 1024
_MAX_UNTRACKED_TOTAL_BYTES = 256 * 1024
_MAX_UNTRACKED_STAT_FILES = 200


def parse_ws_address(address: str, *, default_port: int = _DEFAULT_WS_PORT) -> tuple[str, int]:
    """Parse a host:port or ws://host:port address string into (host, port)."""
    cleaned = address.strip()
    for prefix in ("ws://", "wss://"):
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    cleaned = cleaned.rstrip("/")
    if not cleaned:
        raise ValueError("WebSocket address cannot be empty.")

    host: str
    port_str: str | None = None

    if cleaned.startswith("["):
        closing = cleaned.find("]")
        if closing == -1:
            raise ValueError(f"Invalid IPv6 WebSocket address: {address!r}")
        host = cleaned[1:closing]
        rest = cleaned[closing + 1 :]
        if rest.startswith(":"):
            port_str = rest[1:]
        elif rest:
            raise ValueError(f"Invalid IPv6 WebSocket address: {address!r}")
    elif ":" in cleaned:
        host_part, port_str = cleaned.rsplit(":", 1)
        host = host_part or "127.0.0.1"
    else:
        host = cleaned

    if port_str is None or not port_str:
        port = default_port
    else:
        try:
            port = int(port_str)
        except ValueError as exc:
            msg = f"Invalid port in WebSocket address {address!r}: {port_str!r}"
            raise ValueError(msg) from exc
        if port < 0 or port > 65535:
            raise ValueError(f"Port out of range (0-65535): {port}")

    return host, port


def _run_git(cwd: Path, args: list[str], *, timeout: float = 15.0) -> tuple[int, str, str]:
    extra_kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        extra_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            **extra_kwargs,
        )
    except FileNotFoundError:
        return (127, "", "git executable not found on PATH.")
    except subprocess.TimeoutExpired:
        return (124, "", "git command timed out.")
    except OSError as exc:
        return (1, "", str(exc))
    return (completed.returncode, completed.stdout, completed.stderr)


def resolve_git_base_ref(cwd: Path, base: str) -> str:
    """Validate and resolve a git base ref to a canonical commit object ID.

    Rejects empty, whitespace, or option-like refs (starting with ``-``) and
    resolves the ref with ``git rev-parse --verify --end-of-options`` so git
    flags such as ``--output=...`` can never be injected into ``git diff``.
    """
    cleaned = base.strip()
    if not cleaned:
        raise ValueError("Git base ref cannot be empty.")
    if cleaned.startswith("-"):
        raise ValueError(f"Invalid git base ref {base!r}: refs must not start with '-'.")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(
            f"Invalid git base ref {base!r}: refs must not contain whitespace or control chars."
        )

    code, stdout, stderr = _run_git(
        cwd,
        ["rev-parse", "--verify", "--end-of-options", f"{cleaned}^{{commit}}"],
    )
    if code != 0:
        detail = stderr.strip() or f"git rev-parse exited with code {code}"
        raise ValueError(f"Invalid git base ref {base!r}: {detail}")

    oid = stdout.strip()
    if not _HEX_OID_RE.fullmatch(oid):
        raise ValueError(f"Invalid resolved git object ID for {base!r}: {oid!r}")
    return oid


def _is_link_or_junction(path: Path, st: os.stat_result) -> bool:
    """Return True if ``path`` is a symlink or a Windows NTFS reparse-point junction."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_reparse_tag", 0):
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return True
    return False


def _is_within_root(candidate: Path, root: Path) -> bool:
    """Return True if ``candidate.resolve()`` is strictly inside ``root.resolve()``."""
    cand_norm = Path(os.path.normcase(str(candidate.resolve())))
    root_norm = Path(os.path.normcase(str(root.resolve())))
    return cand_norm != root_norm and cand_norm.is_relative_to(root_norm)


def _resolve_git_repo_root(cwd: Path) -> Path:
    """Return the canonical git repository top-level directory for ``cwd``."""
    code, stdout, _ = _run_git(cwd, ["rev-parse", "--show-toplevel"])
    if code == 0 and stdout.strip():
        return Path(stdout.strip()).resolve()
    return cwd.resolve()


def _validate_untracked_rel_path(
    base_dir: Path,
    repo_root: Path,
    rel_path: str,
) -> tuple[str, Path] | None:
    """Validate that an untracked path stays within ``repo_root`` without link ancestors.

    Does not dereference the leaf entry itself so callers can safely inspect it via ``lstat``.
    """
    if not rel_path or "\x00" in rel_path or not rel_path.strip():
        return None
    if (
        rel_path.startswith(("/", "\\"))
        or Path(rel_path).is_absolute()
        or PurePosixPath(rel_path).is_absolute()
        or PureWindowsPath(rel_path).is_absolute()
        or (len(rel_path) >= 2 and rel_path[1] == ":")
    ):
        return None

    normalized = rel_path.replace("\\", "/")
    raw_parts = normalized.split("/")
    if any(part == ".." for part in raw_parts):
        return None

    clean_parts = [part for part in raw_parts if part and part != "."]
    if not clean_parts:
        return None

    current = base_dir
    for ancestor in clean_parts[:-1]:
        current = current / ancestor
        try:
            st = os.lstat(current)
        except OSError:
            return None
        if _is_link_or_junction(current, st) or not stat.S_ISDIR(st.st_mode):
            return None

    target = base_dir.joinpath(*clean_parts)
    if target.parent != repo_root and not _is_within_root(target.parent, repo_root):
        return None

    return "/".join(clean_parts), target


def _decode_utf8_prefix(raw: bytes, *, truncated: bool) -> str | None:
    """Decode ``raw`` as UTF-8 text, returning ``None`` for binary or non-UTF-8 content."""
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if truncated:
            for trim in (1, 2, 3):
                if len(raw) > trim:
                    try:
                        return raw[:-trim].decode("utf-8")
                    except UnicodeDecodeError:
                        continue
        return None


def _collect_untracked_files(
    cwd: Path,
    *,
    stat_only: bool,
    max_file_bytes: int = _MAX_UNTRACKED_FILE_BYTES,
    max_total_bytes: int = _MAX_UNTRACKED_TOTAL_BYTES,
) -> tuple[bool, str]:
    """Discover untracked files via ``git ls-files --others --exclude-standard -z`` safely."""
    code, stdout, stderr = _run_git(cwd, ["ls-files", "--others", "--exclude-standard", "-z"])
    if code != 0:
        return (False, stderr.strip() or f"git ls-files exited with code {code}")

    rel_paths = [p for p in stdout.split("\x00") if p]
    if not rel_paths:
        return (True, "")

    base_dir = cwd.resolve()
    repo_root = _resolve_git_repo_root(cwd)

    if stat_only:
        stat_lines: list[str] = []
        for raw_rel in rel_paths[:_MAX_UNTRACKED_STAT_FILES]:
            validated = _validate_untracked_rel_path(base_dir, repo_root, raw_rel)
            if validated is None:
                stat_lines.append(f" {raw_rel} | skipped (outside repository)")
                continue
            rel_posix, target = validated
            try:
                st = os.lstat(target)
            except OSError:
                continue
            if _is_link_or_junction(target, st):
                stat_lines.append(f" {rel_posix} | symlink (untracked, not followed)")
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if not _is_within_root(target, repo_root):
                stat_lines.append(f" {rel_posix} | skipped (outside repository)")
                continue
            try:
                with target.open("rb") as stream:
                    probe = stream.read(min(max_file_bytes, 8192) + 1)
            except OSError:
                continue
            probe_cap = min(max_file_bytes, 8192)
            decoded = _decode_utf8_prefix(probe[:probe_cap], truncated=len(probe) > probe_cap)
            if decoded is None:
                stat_lines.append(f" {rel_posix} | Bin (untracked, {st.st_size} bytes)")
            else:
                stat_lines.append(f" {rel_posix} | untracked ({st.st_size} bytes)")

        if len(rel_paths) > _MAX_UNTRACKED_STAT_FILES:
            extra = len(rel_paths) - _MAX_UNTRACKED_STAT_FILES
            stat_lines.append(f" ... ({extra} more untracked file(s))")
        return (True, "\n".join(stat_lines))

    remaining_budget = max_total_bytes
    blocks: list[str] = []

    for idx, raw_rel in enumerate(rel_paths):
        validated = _validate_untracked_rel_path(base_dir, repo_root, raw_rel)
        if validated is None:
            blocks.append(f"# Skipped unsafe untracked path: {raw_rel}")
            continue
        rel_posix, target = validated
        try:
            st = os.lstat(target)
        except OSError:
            continue

        if _is_link_or_junction(target, st):
            blocks.append(
                f"diff --git a/{rel_posix} b/{rel_posix}\n"
                f"new file mode 120000\n"
                f"# Symlink {rel_posix} (untracked, not followed)"
            )
            continue

        if not stat.S_ISREG(st.st_mode):
            continue

        if not _is_within_root(target, repo_root):
            blocks.append(f"# Skipped untracked path outside repository: {rel_posix}")
            continue

        if remaining_budget <= 0:
            omitted = len(rel_paths) - idx
            blocks.append(
                f"... [{omitted} additional untracked file(s) omitted due to size limit]"
            )
            break

        read_cap = min(max_file_bytes, remaining_budget)
        try:
            with target.open("rb") as stream:
                raw = stream.read(read_cap + 1)
        except OSError:
            continue

        truncated = len(raw) > read_cap
        sample = raw[:read_cap]
        remaining_budget -= len(sample)

        decoded = _decode_utf8_prefix(sample, truncated=truncated)
        if decoded is None:
            blocks.append(f"Binary file {rel_posix} (untracked, {st.st_size} bytes)")
            continue

        header_lines = [
            f"diff --git a/{rel_posix} b/{rel_posix}",
            "new file mode 100644",
            "--- /dev/null",
            f"+++ b/{rel_posix}",
        ]
        if decoded:
            file_lines = decoded.splitlines()
            header_lines.append(f"@@ -0,0 +1,{len(file_lines)} @@")
            header_lines.extend(f"+{line}" for line in file_lines)
            if truncated:
                header_lines.append(f"... [untracked file truncated at {read_cap} bytes]")
        blocks.append("\n".join(header_lines))

    return (True, "\n\n".join(blocks))


def collect_git_diff(
    cwd: Path,
    *,
    base: str | None = None,
    stat_only: bool = False,
    max_chars: int = 60_000,
) -> tuple[bool, str]:
    """Safely collect git diff output (or --stat) in ``cwd`` without option or shell injection."""
    resolved_base: str | None = None
    if base is not None:
        try:
            resolved_base = resolve_git_base_ref(cwd, base)
        except ValueError as exc:
            return (False, str(exc))

    if stat_only:
        if resolved_base is not None:
            code, stdout, stderr = _run_git(
                cwd,
                ["diff", "--stat", "--end-of-options", f"{resolved_base}...HEAD", "--"],
            )
            if code != 0:
                code, stdout, stderr = _run_git(
                    cwd,
                    ["diff", "--stat", "--end-of-options", resolved_base, "--"],
                )
            if code != 0:
                return (False, stderr.strip() or f"git diff exited with code {code}")
            return (True, stdout.strip())

        code, stdout, stderr = _run_git(cwd, ["diff", "--stat"])
        if code != 0:
            return (False, stderr.strip() or f"git diff exited with code {code}")

        s_code, s_out, s_err = _run_git(cwd, ["diff", "--cached", "--stat"])
        if s_code != 0:
            return (False, s_err.strip() or f"git diff --cached exited with code {s_code}")

        u_ok, u_out = _collect_untracked_files(cwd, stat_only=True)
        if not u_ok:
            return (False, u_out)

        sections: list[str] = []
        if stdout.strip():
            sections.append(stdout.strip())
        if s_out.strip():
            sections.append(f"Staged:\n{s_out.strip()}")
        if u_out.strip():
            sections.append(f"Untracked:\n{u_out.strip()}")
        return (True, "\n\n".join(sections))

    if resolved_base is not None:
        code, stdout, stderr = _run_git(
            cwd,
            ["diff", "--end-of-options", f"{resolved_base}...HEAD", "--"],
        )
        if code != 0:
            code, stdout, stderr = _run_git(
                cwd,
                ["diff", "--end-of-options", resolved_base, "--"],
            )
        if code != 0:
            return (False, stderr.strip() or f"git diff exited with code {code}")
        diff_text = stdout.strip()
    else:
        code, unstaged, stderr = _run_git(cwd, ["diff"])
        if code != 0:
            return (False, stderr.strip() or f"git diff exited with code {code}")

        s_code, staged, s_err = _run_git(cwd, ["diff", "--cached"])
        if s_code != 0:
            return (False, s_err.strip() or f"git diff --cached exited with code {s_code}")

        u_ok, untracked = _collect_untracked_files(cwd, stat_only=False)
        if not u_ok:
            return (False, untracked)

        parts: list[str] = []
        if staged.strip():
            parts.append(f"# Staged changes\n{staged.strip()}")
        if unstaged.strip():
            parts.append(f"# Unstaged changes\n{unstaged.strip()}")
        if untracked.strip():
            parts.append(f"# Untracked files\n{untracked.strip()}")
        diff_text = "\n\n".join(parts)

    if len(diff_text) > max_chars:
        diff_text = diff_text[:max_chars] + f"\n... [diff truncated at {max_chars} chars]"
    return (True, diff_text)


def build_review_prompt(diff_text: str, *, base: str | None = None) -> str:
    """Build a structured read-only code review prompt requesting P1/P2 findings."""
    scope = f"changes against `{base}`" if base else "current uncommitted changes"
    header = (
        f"Perform a read-only code review of the {scope}.\n"
        "Report prioritized findings grouped as:\n"
        "- **P1**: critical bugs, security vulnerabilities, data loss, or broken invariants\n"
        "- **P2**: edge cases, regressions, error handling, or maintainability issues\n"
        "Include file paths and concise recommended fixes. Do not modify any files.\n"
    )
    if not diff_text.strip():
        return f"{header}\nNo diff content was detected in the workspace."
    return f"{header}\n```diff\n{diff_text}\n```"
