"""SKILL.md discovery, progressive disclosure indexing, and on-demand body loading."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from codex_core.compaction import estimate_tokens
from codex_core.config_loader import _iter_dirs_from_root_to_cwd, find_project_root
from codex_core.paths import get_codex_home

logger = logging.getLogger(__name__)

SkillScope = Literal["builtin", "project", "user", "plugin"]

SKILL_FILENAME = "SKILL.md"
_KEY_VALUE_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_BLOCK_SCALAR_RE = re.compile(r"^([>|])[0-9]*[-+]?$")
_VALID_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


@dataclass(slots=True)
class SkillMetadata:
    """Lightweight metadata loaded from a ``SKILL.md`` YAML frontmatter header."""

    name: str
    description: str
    path: Path
    scope: SkillScope
    always_apply: bool = False


@dataclass(frozen=True, slots=True)
class BuiltinSkillSpec:
    """Built-in skill bundled with codex-py (toggleable and overridable by user skills)."""

    name: str
    description: str
    body: str
    always_apply: bool = False
    default_enabled: bool = True


BUILTIN_SKILLS: dict[str, BuiltinSkillSpec] = {
    "auto-commit": BuiltinSkillSpec(
        name="auto-commit",
        description=(
            "Automatically stage and commit verified changes in Git using clean commit messages "
            "(disabled by default; enable in Settings -> Skills)."
        ),
        body=(
            "When you finish implementing and verifying code changes inside a Git repository, "
            "automatically create a clean Git commit:\n"
            "1. Run `git status --short` and `git diff --stat` to verify only intended files "
            "changed and no secrets, temp files, or unrelated edits are included.\n"
            "2. Stage only the relevant files (never `git add` untracked secrets or build noise).\n"
            "3. Write a commit message strictly backed by the actual diff:\n"
            "   - Single-line summary (<= 72 chars, no trailing period).\n"
            "   - Concise bullet-point description explaining what changed and why.\n"
            "   - Never invent tests, issue numbers, or changes absent from the diff.\n"
            "4. Run `git commit` and report the resulting short commit hash in your final summary."
        ),
        always_apply=True,
        default_enabled=False,
    ),
    "code-review": BuiltinSkillSpec(
        name="code-review",
        description=(
            "Review diffs and code changes for bugs, edge cases, security risks, and missing tests."
        ),
        body=(
            "Perform a rigorous code review of the requested changes or current `git diff`:\n"
            "1. Inspect the diff and surrounding code before commenting.\n"
            "2. Prioritize real issues: correctness bugs, regressions, race conditions, security "
            "flaws, and missing edge-case tests.\n"
            "3. Cite exact `path:line` references for every finding and propose concrete fixes.\n"
            "4. Skip stylistic nitpicks unless they affect readability or violate project lint."
        ),
        always_apply=False,
        default_enabled=True,
    ),
    "git-conflict-resolver": BuiltinSkillSpec(
        name="git-conflict-resolver",
        description=(
            "Resolve Git merge/rebase conflicts while preserving independent changes from both "
            "sides."
        ),
        body=(
            "When resolving Git merge or rebase conflicts:\n"
            "1. Inspect `git status` and examine every conflicted file (base, ours, theirs).\n"
            "2. Preserve independent changes from both sides and all unchanged lines.\n"
            "3. Combine overlapping edits accurately without introducing unrelated modifications.\n"
            "4. Ensure zero conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`) remain.\n"
            "5. Run linters/tests after resolving to verify the merged result."
        ),
        always_apply=False,
        default_enabled=True,
    ),
    "debug-root-cause": BuiltinSkillSpec(
        name="debug-root-cause",
        description=(
            "Systematically reproduce bugs, isolate root causes from evidence, fix minimally, "
            "and add regression tests."
        ),
        body=(
            "Follow a strict root-cause debugging workflow:\n"
            "1. Reproduce the failure first with a targeted command or failing test.\n"
            "2. Read exact tracebacks, logs, and relevant code paths — never guess.\n"
            "3. Fix the underlying root cause cleanly rather than patching symptoms.\n"
            "4. Add or update a regression test proving the fix and re-run checks."
        ),
        always_apply=False,
        default_enabled=True,
    ),
    "skill-creator": BuiltinSkillSpec(
        name="skill-creator",
        description=(
            "Create or update reusable codex-py SKILL.md skills with valid YAML frontmatter."
        ),
        body=(
            "To create a new reusable skill for codex-py:\n"
            "1. Choose a lowercase kebab-case slug name (e.g. `my-skill`).\n"
            "2. Save it to `~/.codex-py/skills/<name>/SKILL.md` (user-global) or "
            "`<project>/.agents/skills/<name>/SKILL.md` (project-scoped).\n"
            "3. Start the file with YAML frontmatter containing `name`, `description`, and "
            "optionally `always_apply: true` if it should inject automatically whenever enabled.\n"
            "4. Keep the markdown body concise, actionable, and focused on repeatable steps."
        ),
        always_apply=False,
        default_enabled=True,
    ),
    "web-search": BuiltinSkillSpec(
        name="web-search",
        description=(
            "Search the live internet, open web pages, and find text inside documentation with "
            "cited Markdown links (toggle in Settings -> Skills)."
        ),
        body=(
            "You have access to the `web_search` tool for live internet research.\n\n"
            "## Tool usage\n"
            "- `web_search(action=\"search\", query=\"...\", allowed_domains=[...])` — search the "
            "web (or pass `queries=[...]` with up to 4 related queries in one call).\n"
            "- `web_search(action=\"open_page\", url=\"https://...\", start_char=0)` — fetch and "
            "read the extracted text of a page (paginate with `start_char` if truncated).\n"
            "- `web_search(action=\"find_in_page\", url=\"https://...\", pattern=\"...\")` — find "
            "a keyword or regex inside a specific page.\n\n"
            "## Decision boundary\n"
            "Always obey explicit user requests to search or not search.\n"
            "Browse the web when completing the request requires current facts, external research, "
            "sources, or verification:\n"
            "- Official documentation, library APIs, release notes, version changes, and "
            "deprecations.\n"
            "- Recent events, news, prices, schedules, or other time-sensitive facts.\n"
            "- Referenced URLs, papers, repositories, or specs whose contents were not provided.\n"
            "- High-stakes or uncertain facts where verifying against authoritative sources "
            "prevents errors.\n"
            "Do not browse when the task can be solved purely from the local workspace or static "
            "knowledge.\n\n"
            "## Citations\n"
            "- Cite claims supported by web sources using inline Markdown links: "
            "`[descriptive source title](https://example.com/page)` placed right after the claim.\n"
            "- Link directly to the page supporting the claim (avoid bare URLs or search-result "
            "pages, and never place citations inside code fences).\n"
            "- Prefer primary and authoritative sources; paraphrase rather than quoting long "
            "verbatim passages."
        ),
        always_apply=True,
        default_enabled=True,
    ),
}


@dataclass(slots=True)
class LoadedSkill:
    """Full skill instructions loaded on demand along with optional resource directories."""

    metadata: SkillMetadata
    body: str
    scripts_dir: Path | None
    references_dir: Path | None


def _unquote_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            decoded = json.loads(value)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            pass
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def _dedent_block(block_lines: list[str]) -> list[str]:
    non_empty = [line for line in block_lines if line.strip()]
    if not non_empty:
        return []
    min_indent = min(len(line) - len(line.lstrip(" \t")) for line in non_empty)
    return [line[min_indent:] if len(line) >= min_indent else "" for line in block_lines]


def _fold_block(block_lines: list[str]) -> str:
    dedented = _dedent_block(block_lines)
    out_parts: list[str] = []
    current_para: list[str] = []
    pending_blanks = 0

    for line in dedented:
        stripped = line.strip()
        if not stripped:
            if current_para:
                out_parts.append(" ".join(current_para))
                current_para = []
            if out_parts:
                pending_blanks += 1
        else:
            if pending_blanks > 0:
                out_parts.append("\n" * pending_blanks)
                pending_blanks = 0
            current_para.append(stripped)

    if current_para:
        out_parts.append(" ".join(current_para))
    return "".join(out_parts).strip()


def _literal_block(block_lines: list[str]) -> str:
    dedented = _dedent_block(block_lines)
    return "\n".join(line.rstrip() for line in dedented).strip()


def _parse_frontmatter_mapping(fm_lines: Sequence[str]) -> dict[str, str]:
    fields: dict[str, str] = {}
    idx = 0
    total = len(fm_lines)

    while idx < total:
        line = fm_lines[idx]
        idx += 1

        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in (" ", "\t"):
            # Indented line belonging to an ignored/nested structure.
            continue

        match = _KEY_VALUE_RE.match(line)
        if not match:
            continue

        key = match.group(1)
        raw_val = match.group(2).strip()

        block_match = _BLOCK_SCALAR_RE.match(raw_val)
        if block_match:
            style = block_match.group(1)
            block_lines: list[str] = []
            while idx < total:
                next_line = fm_lines[idx]
                if not next_line.strip() or next_line[0] in (" ", "\t"):
                    block_lines.append(next_line)
                    idx += 1
                else:
                    break
            fields[key] = _fold_block(block_lines) if style == ">" else _literal_block(block_lines)
            continue

        if raw_val == "":
            # Collect optional indented continuation lines (plain folded scalar or nested block).
            cont_lines: list[str] = []
            while idx < total:
                next_line = fm_lines[idx]
                if not next_line.strip() or next_line[0] in (" ", "\t"):
                    cont_lines.append(next_line)
                    idx += 1
                else:
                    break
            # Treat indented continuation lines as folded text only if they are plain scalars.
            non_empty = [c.strip() for c in cont_lines if c.strip()]
            if non_empty and not any(c.startswith("- ") for c in non_empty):
                fields[key] = _fold_block(cont_lines)
            else:
                fields[key] = ""
            continue

        value = _unquote_yaml_scalar(raw_val)
        # Support folded plain multiline continuation lines for unquoted scalars.
        is_quoted = len(raw_val) >= 2 and (
            (raw_val[0] == '"' and raw_val[-1] == '"')
            or (raw_val[0] == "'" and raw_val[-1] == "'")
        )
        if not is_quoted:
            extra_lines: list[str] = []
            while idx < total:
                next_line = fm_lines[idx]
                if next_line and next_line[0] in (" ", "\t") and next_line.strip():
                    extra_lines.append(next_line.strip())
                    idx += 1
                else:
                    break
            if extra_lines:
                value = " ".join([value, *extra_lines])

        fields[key] = value

    return fields


def _read_frontmatter_lines(path: Path) -> list[str]:
    """Read ONLY the YAML frontmatter lines from ``path`` without loading the body."""
    with path.open("r", encoding="utf-8-sig") as handle:
        first_line = handle.readline()
        if not first_line or first_line.strip() != "---":
            raise ValueError(f"Skill file {path} is missing YAML frontmatter delimiter '---'")

        fm_lines: list[str] = []
        for line in handle:
            if line.strip() in ("---", "..."):
                return fm_lines
            fm_lines.append(line.rstrip("\r\n"))

    raise ValueError(f"Skill file {path} has unterminated YAML frontmatter")


def _parse_skill_header(path: Path) -> tuple[str, str, bool]:
    fm_lines = _read_frontmatter_lines(path)
    fields = _parse_frontmatter_mapping(fm_lines)
    name = fields.get("name", "").strip()
    description = fields.get("description", "").strip()
    if not name or not description:
        raise ValueError(
            f"Skill frontmatter in {path} must define non-empty 'name' and 'description'"
        )
    raw_always = fields.get("always_apply", "").strip().lower()
    always_apply = raw_always in {"true", "yes", "1", "on"}
    return name, description, always_apply


def parse_skill_frontmatter(path: Path) -> tuple[str, str]:
    """Parse ``name`` and ``description`` from a ``SKILL.md`` YAML frontmatter header.

    Reads only the frontmatter block from disk (progressive disclosure) using Python's
    standard library. Supports single-line quoted/unquoted values as well as folded
    (``>``) and literal (``|``) multiline scalars.

    Raises ``ValueError`` if frontmatter is missing/unterminated or if ``name`` or
    ``description`` is missing or empty.
    """
    name, description, _always = _parse_skill_header(path)
    return name, description


def _iter_skill_files(skills_root: Path) -> list[Path]:
    """Yield candidate ``SKILL.md`` files under ``skills_root`` in deterministic order."""
    if not skills_root.is_dir():
        return []

    found: list[Path] = []
    direct = skills_root / SKILL_FILENAME
    if direct.is_file():
        found.append(direct.resolve())

    for entry in sorted(skills_root.iterdir(), key=lambda p: p.name):
        if entry.is_dir():
            candidate = entry / SKILL_FILENAME
            if candidate.is_file():
                found.append(candidate.resolve())
    return found


def discover_skills(
    *,
    cwd: Path,
    home: Path | None = None,
    root_markers: Sequence[str] = (".git",),
    extra_dirs: Sequence[tuple[Path, SkillScope]] = (),
    include_builtins: bool = False,
    disabled_skills: Sequence[str] = (),
) -> list[SkillMetadata]:
    """Discover ``SKILL.md`` metadata with progressive disclosure and scope precedence.

    Scans:
      0. Built-in skills bundled in ``BUILTIN_SKILLS`` (when ``include_builtins=True``)
      1. Plugin directories from ``extra_dirs``
      2. User skills in ``<home>/skills/*/SKILL.md`` and user ``extra_dirs``
      3. Project skills in ``<dir>/.agents/skills/*/SKILL.md`` walking from project root
         down to ``cwd`` (closer directory overrides parent), plus project ``extra_dirs``

    Deduplicates by ``name`` (higher-precedence / closer project skill wins) and reads
    ONLY frontmatter headers without loading or caching skill bodies.
    """
    resolved_cwd = cwd.resolve()
    resolved_home = (home or get_codex_home()).resolve()
    project_root = find_project_root(resolved_cwd, root_markers)

    by_name: dict[str, SkillMetadata] = {}
    if include_builtins:
        for spec in BUILTIN_SKILLS.values():
            by_name[spec.name] = SkillMetadata(
                name=spec.name,
                description=spec.description,
                path=Path(f"<builtin>/{spec.name}/{SKILL_FILENAME}"),
                scope="builtin",
                always_apply=spec.always_apply,
            )

    scan_sources: list[tuple[Path, SkillScope]] = []

    # 1. Plugin extra dirs (lowest filesystem precedence)
    for directory, scope in extra_dirs:
        if scope == "plugin":
            scan_sources.append((directory.resolve(), "plugin"))

    # 2. User skills (<home>/skills and user extra dirs)
    scan_sources.append((resolved_home / "skills", "user"))
    for directory, scope in extra_dirs:
        if scope == "user":
            scan_sources.append((directory.resolve(), "user"))

    # 3. Project skills (project_root -> cwd so closer overrides farther, then project extra dirs)
    for directory in _iter_dirs_from_root_to_cwd(project_root, resolved_cwd):
        scan_sources.append((directory / ".agents" / "skills", "project"))
    for directory, scope in extra_dirs:
        if scope == "project":
            scan_sources.append((directory.resolve(), "project"))

    for skills_root, scope in scan_sources:
        for skill_file in _iter_skill_files(skills_root):
            try:
                name, description, always_apply = _parse_skill_header(skill_file)
            except (OSError, ValueError) as exc:
                logger.warning("Skipping invalid skill %s: %s", skill_file, exc)
                continue
            by_name[name] = SkillMetadata(
                name=name,
                description=description,
                path=skill_file,
                scope=scope,
                always_apply=always_apply,
            )

    disabled_set = {item.strip() for item in disabled_skills if item.strip()}
    if disabled_set:
        for disabled_name in disabled_set:
            by_name.pop(disabled_name, None)

    return sorted(by_name.values(), key=lambda s: s.name)


def build_skills_index_prompt(
    skills: Sequence[SkillMetadata],
    *,
    max_tokens: int = 2000,
) -> str:
    """Build a compact prompt section listing only skill names and descriptions.

    Respects ``max_tokens`` using :func:`codex_core.compaction.estimate_tokens`.
    """
    if not skills or max_tokens <= 0:
        return ""

    header = "# Available Skills\nInvoke explicitly with $<name> or /<name>."
    if estimate_tokens(header) > max_tokens:
        header = "# Skills"
        if estimate_tokens(header) > max_tokens:
            return ""

    lines: list[str] = [header]
    included = 0

    for skill in skills:
        compact_desc = " ".join(skill.description.split())
        entry = f"- {skill.name}: {compact_desc}"
        candidate = "\n".join([*lines, entry])
        if estimate_tokens(candidate) <= max_tokens:
            lines.append(entry)
            included += 1
            continue

        if included == 0:
            # Fit a truncated description for the first skill if possible.
            prefix = f"- {skill.name}: "
            base = "\n".join([*lines, prefix])
            max_chars = max_tokens * 4
            avail = max_chars - len(base)
            if avail >= 4:
                clipped = compact_desc[: max(0, avail - 3)].rstrip() + "..."
                truncated_entry = f"{prefix}{clipped}"
                candidate_trunc = "\n".join([*lines, truncated_entry])
                if estimate_tokens(candidate_trunc) <= max_tokens:
                    lines.append(truncated_entry)
                    included += 1
        break

    if included == 0:
        return ""

    omitted = len(skills) - included
    if omitted > 0:
        footer = f"... ({omitted} more skills omitted)"
        with_footer = "\n".join([*lines, footer])
        if estimate_tokens(with_footer) <= max_tokens:
            lines.append(footer)

    return "\n".join(lines)


def _extract_skill_body(raw_text: str) -> str:
    """Strip the leading YAML frontmatter block and return the markdown body."""
    lines = raw_text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return raw_text.strip()

    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            return "".join(lines[idx + 1 :]).strip()
    return raw_text.strip()


def load_skill_body(skill: SkillMetadata) -> LoadedSkill:
    """Read a skill's full markdown body on demand and detect sibling resource directories."""
    if skill.scope == "builtin":
        spec = BUILTIN_SKILLS.get(skill.name)
        body = spec.body if spec is not None else ""
        return LoadedSkill(
            metadata=skill,
            body=body,
            scripts_dir=None,
            references_dir=None,
        )

    raw = skill.path.read_text(encoding="utf-8-sig")
    body = _extract_skill_body(raw)

    skill_dir = skill.path.parent
    scripts_candidate = skill_dir / "scripts"
    references_candidate = skill_dir / "references"

    return LoadedSkill(
        metadata=skill,
        body=body,
        scripts_dir=scripts_candidate.resolve() if scripts_candidate.is_dir() else None,
        references_dir=references_candidate.resolve() if references_candidate.is_dir() else None,
    )


def save_user_skill(
    *,
    name: str,
    description: str,
    body: str,
    always_apply: bool = False,
    home: Path | None = None,
) -> Path:
    """Atomically write a user skill to ``<home>/skills/<name>/SKILL.md``."""
    slug = name.strip().lower()
    if not _VALID_SKILL_NAME_RE.match(slug):
        raise ValueError(
            "Invalid skill name: use lowercase letters, digits, hyphens, or underscores "
            "(starting with a letter or digit)."
        )
    cleaned_desc = " ".join(description.split()).strip()
    if not cleaned_desc:
        raise ValueError("Skill description must be non-empty.")

    resolved_home = (home or get_codex_home()).resolve()
    skill_dir = resolved_home / "skills" / slug
    skill_dir.mkdir(parents=True, exist_ok=True)
    target = skill_dir / SKILL_FILENAME

    fm_lines = [
        "---",
        f"name: {json.dumps(slug, ensure_ascii=False)}",
        f"description: {json.dumps(cleaned_desc, ensure_ascii=False)}",
    ]
    if always_apply:
        fm_lines.append("always_apply: true")
    fm_lines.append("---")
    content = "\n".join(fm_lines) + "\n\n" + body.strip() + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".skill.", suffix=".tmp", dir=skill_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return target


def delete_user_skill(name: str, *, home: Path | None = None) -> bool:
    """Delete a user skill directory under ``<home>/skills/<name>`` safely."""
    slug = name.strip().lower()
    if not _VALID_SKILL_NAME_RE.match(slug):
        return False
    resolved_home = (home or get_codex_home()).resolve()
    skills_root = (resolved_home / "skills").resolve()
    target_dir = (skills_root / slug).resolve()
    if target_dir.parent != skills_root or not target_dir.exists():
        return False
    shutil.rmtree(target_dir)
    return True


def match_skills(prompt: str, skills: Sequence[SkillMetadata]) -> list[SkillMetadata]:
    """Match explicit ``$skill-name`` or ``/skill-name`` triggers in ``prompt``.

    Returns matched skills deduplicated in order of first mention in ``prompt``.
    Avoids false positives inside file paths and URLs (e.g. ``/path/to/skill``).
    """
    if not prompt or not skills:
        return []

    first_matches: list[tuple[int, SkillMetadata]] = []
    for skill in skills:
        escaped = re.escape(skill.name)
        pattern = re.compile(
            rf"(?<![A-Za-z0-9_./:-])(?:\${escaped}(?![A-Za-z0-9_-])|/{escaped}(?![A-Za-z0-9_/-]))"
        )
        found = pattern.search(prompt)
        if found is not None:
            first_matches.append((found.start(), skill))

    first_matches.sort(key=lambda pair: pair[0])
    seen: set[str] = set()
    ordered: list[SkillMetadata] = []
    for _, skill in first_matches:
        if skill.name not in seen:
            seen.add(skill.name)
            ordered.append(skill)
    return ordered
