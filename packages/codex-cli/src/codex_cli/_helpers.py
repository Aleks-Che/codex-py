"""Shared git diff, review prompt, and WebSocket address helpers for codex-cli."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

_DEFAULT_WS_PORT = 8765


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


def collect_git_diff(
    cwd: Path,
    *,
    base: str | None = None,
    stat_only: bool = False,
    max_chars: int = 60_000,
) -> tuple[bool, str]:
    """Safely collect git diff output (or --stat) in ``cwd`` without shell injection."""
    if stat_only:
        args = ["diff", "--stat"]
        if base:
            args = ["diff", "--stat", f"{base}...HEAD"]
        code, stdout, stderr = _run_git(cwd, args)
        if code != 0 and base:
            code, stdout, stderr = _run_git(cwd, ["diff", "--stat", base])
        if code != 0:
            return (False, stderr.strip() or f"git diff exited with code {code}")

        sections: list[str] = []
        if stdout.strip():
            sections.append(stdout.strip())
        if not base:
            s_code, s_out, _ = _run_git(cwd, ["diff", "--cached", "--stat"])
            if s_code == 0 and s_out.strip():
                sections.append(f"Staged:\n{s_out.strip()}")
        combined = "\n\n".join(sections)
        return (True, combined)

    if base:
        code, stdout, stderr = _run_git(cwd, ["diff", f"{base}...HEAD"])
        if code != 0:
            code, stdout, stderr = _run_git(cwd, ["diff", base])
        if code != 0:
            return (False, stderr.strip() or f"git diff exited with code {code}")
        diff_text = stdout.strip()
    else:
        code, unstaged, stderr = _run_git(cwd, ["diff"])
        if code != 0:
            return (False, stderr.strip() or f"git diff exited with code {code}")
        s_code, staged, _ = _run_git(cwd, ["diff", "--cached"])
        parts: list[str] = []
        if staged.strip():
            parts.append(f"# Staged changes\n{staged.strip()}")
        if unstaged.strip():
            parts.append(f"# Unstaged changes\n{unstaged.strip()}")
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
