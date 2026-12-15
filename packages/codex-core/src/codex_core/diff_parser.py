"""Unified diff line classification, file line numbers, stats, and scrollbar clustering.

Ported cleanly from ``git-py/src/core/diff_parser.py`` without any Qt or libgit2 dependency.
"""

from __future__ import annotations

import re
from enum import Enum, auto
from typing import NamedTuple


class DiffLineType(Enum):
    """Semantic classification of a single line inside a unified diff."""

    HEADER = auto()
    HUNK = auto()
    ADDITION = auto()
    DELETION = auto()
    CONTEXT = auto()
    EMPTY = auto()


class ParsedDiffLine(NamedTuple):
    """One unified diff row paired with its real pre-/post-image file line number."""

    line_type: DiffLineType
    text: str
    line_number: int | None
    old_line_number: int | None = None
    new_line_number: int | None = None


_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)

_HEADER_PREFIXES: tuple[str, ...] = (
    "diff --git",
    "index ",
    "--- ",
    "+++ ",
    "old mode ",
    "new mode ",
    "deleted file mode ",
    "new file mode ",
    "rename from ",
    "rename to ",
    "similarity index ",
    "copy from ",
    "copy to ",
    "Binary files ",
)


def _parse_hunk_header(line: str) -> tuple[int, int]:
    match = _HUNK_HEADER_RE.match(line)
    if not match:
        return 1, 1
    return int(match.group("old_start")), int(match.group("new_start"))


def is_diff_header_line(line: str) -> bool:
    """Return ``True`` if ``line`` is a redundant file-level diff metadata header."""
    return bool(line) and line.startswith(_HEADER_PREFIXES)


def parse_diff_lines(text: str) -> list[ParsedDiffLine]:
    """Break unified diff ``text`` into :class:`ParsedDiffLine` entries with real line numbers."""
    result: list[ParsedDiffLine] = []
    old_line = 0
    new_line = 0
    in_hunk = False

    for raw_line in text.splitlines(keepends=False):
        stripped = raw_line.rstrip("\n\r")
        if stripped.startswith("@@") and "@@" in stripped[3:]:
            old_start, new_start = _parse_hunk_header(stripped)
            old_line = old_start
            new_line = new_start
            in_hunk = True
            result.append(
                ParsedDiffLine(
                    DiffLineType.HUNK,
                    stripped,
                    None,
                    old_start,
                    new_start,
                )
            )
        elif stripped.startswith("+") and not stripped.startswith("+++"):
            result.append(
                ParsedDiffLine(
                    DiffLineType.ADDITION,
                    stripped,
                    new_line if in_hunk else None,
                    old_line if in_hunk else None,
                    new_line if in_hunk else None,
                )
            )
            if in_hunk:
                new_line += 1
        elif stripped.startswith("-") and not stripped.startswith("---"):
            result.append(
                ParsedDiffLine(
                    DiffLineType.DELETION,
                    stripped,
                    old_line if in_hunk else None,
                    old_line if in_hunk else None,
                    new_line if in_hunk else None,
                )
            )
            if in_hunk:
                old_line += 1
        elif stripped.startswith(" "):
            result.append(
                ParsedDiffLine(
                    DiffLineType.CONTEXT,
                    stripped,
                    new_line if in_hunk else None,
                    old_line if in_hunk else None,
                    new_line if in_hunk else None,
                )
            )
            if in_hunk:
                old_line += 1
                new_line += 1
        elif is_diff_header_line(stripped):
            in_hunk = False
            result.append(ParsedDiffLine(DiffLineType.HEADER, stripped, None))
        else:
            result.append(ParsedDiffLine(DiffLineType.EMPTY, stripped, None))

    return result


def count_diff_line_stats(diff_text: str) -> tuple[int, int]:
    """Count ``(added_lines, removed_lines)`` from unified diff text."""
    added = 0
    removed = 0
    for line in diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return added, removed


def cluster_indices_to_blocks(
    indices: list[int],
    total: int,
    gap_threshold: int = 2,
) -> list[tuple[float, float]]:
    """Group line indices into normalized ``[0.0, 1.0]`` blocks for minimap scrollbar rendering."""
    if not indices or total <= 0:
        return []
    sorted_indices = sorted(indices)
    blocks: list[tuple[float, float]] = []
    cluster_start = sorted_indices[0]
    cluster_end = sorted_indices[0]
    for idx in sorted_indices[1:]:
        if idx - cluster_end <= gap_threshold:
            cluster_end = idx
            continue
        blocks.append((cluster_start / total, (cluster_end + 1) / total))
        cluster_start = idx
        cluster_end = idx
    blocks.append((cluster_start / total, (cluster_end + 1) / total))
    return blocks
