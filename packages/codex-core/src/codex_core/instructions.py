"""AGENTS.md and AGENTS.override.md discovery and UTF-8-safe concatenation."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from codex_core.config_loader import _iter_dirs_from_root_to_cwd, find_project_root
from codex_core.paths import get_codex_home

AGENTS_OVERRIDE_FILENAME = "AGENTS.override.md"
AGENTS_FILENAME = "AGENTS.md"


@dataclass(slots=True)
class LoadedInstructions:
    """Aggregated AGENTS instructions with source tracking and truncation metadata."""

    text: str
    sources: list[Path]
    truncated: bool
    total_bytes: int


def _pick_directory_instruction(directory: Path) -> tuple[Path, str] | None:
    """Pick at most one non-empty instruction file in ``directory``.

    Prefers ``AGENTS.override.md`` over ``AGENTS.md``. Empty or whitespace-only
    files are skipped.
    """
    for filename in (AGENTS_OVERRIDE_FILENAME, AGENTS_FILENAME):
        candidate = directory / filename
        if not candidate.is_file():
            continue
        raw = candidate.read_text(encoding="utf-8-sig")
        if raw.strip():
            return candidate.resolve(), raw.strip("\n")
    return None


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate ``text`` to at most ``max_bytes`` UTF-8 bytes without splitting code points."""
    if max_bytes <= 0:
        return "", bool(text)
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    # Because `encoded` originates from valid UTF-8, the only invalid sequence in
    # `encoded[:max_bytes]` can be an incomplete trailing multibyte character.
    clipped = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return clipped, True


def load_agents_instructions(
    *,
    cwd: Path,
    home: Path | None = None,
    root_markers: Sequence[str] = (".git",),
    max_bytes: int = 32_768,
) -> LoadedInstructions:
    """Discover and concatenate AGENTS instruction files from global home and project tree.

    Order:
      1. Global: ``<home>/AGENTS.override.md`` else ``<home>/AGENTS.md`` (first non-empty)
      2. Project: walk from ``project_root`` down to ``cwd``; per directory pick at most one
         non-empty file (``AGENTS.override.md`` first, else ``AGENTS.md``)

    Sections are prefixed with ``<!-- source: <path> -->\\n`` and capped strictly at
    ``max_bytes`` UTF-8 bytes without splitting multi-byte UTF-8 characters.
    """
    resolved_cwd = cwd.resolve()
    resolved_home = (home or get_codex_home()).resolve()
    project_root = find_project_root(resolved_cwd, root_markers)

    discovered: list[tuple[Path, str]] = []
    seen_paths: set[str] = set()

    def _collect(directory: Path) -> None:
        picked = _pick_directory_instruction(directory)
        if picked is None:
            return
        file_path, content = picked
        norm_key = os.path.normcase(str(file_path))
        if norm_key in seen_paths:
            return
        seen_paths.add(norm_key)
        discovered.append((file_path, content))

    # 1. Global instructions
    _collect(resolved_home)

    # 2. Project root -> cwd instructions
    for directory in _iter_dirs_from_root_to_cwd(project_root, resolved_cwd):
        _collect(directory)

    parts: list[str] = []
    included_sources: list[Path] = []
    used_bytes = 0
    truncated = False

    for source_path, content in discovered:
        prefix = "\n\n" if parts else ""
        prefix_bytes = len(prefix.encode("utf-8"))
        body = f"<!-- source: {source_path} -->\n{content}"
        body_bytes = len(body.encode("utf-8"))
        remaining = max_bytes - used_bytes

        if remaining <= prefix_bytes:
            truncated = True
            break

        if prefix_bytes + body_bytes <= remaining:
            parts.append(prefix + body)
            included_sources.append(source_path)
            used_bytes += prefix_bytes + body_bytes
        else:
            clipped_body, _ = _truncate_utf8(body, remaining - prefix_bytes)
            if clipped_body:
                parts.append(prefix + clipped_body)
                included_sources.append(source_path)
                used_bytes += prefix_bytes + len(clipped_body.encode("utf-8"))
            truncated = True
            break

    final_text = "".join(parts)
    return LoadedInstructions(
        text=final_text,
        sources=included_sources,
        truncated=truncated,
        total_bytes=len(final_text.encode("utf-8")),
    )
