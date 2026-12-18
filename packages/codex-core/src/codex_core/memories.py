"""Opt-in local persistent memories with mandatory secret redaction."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from codex_core.paths import get_codex_home
from codex_protocol.events import ItemCompletedEvent, ItemStartedEvent, ProtocolEvent
from codex_protocol.items import TextInput, UserMessageItem

logger = logging.getLogger(__name__)

REDACTION_PLACEHOLDER = "[REDACTED]"

# Ordered from broadest / composite patterns to standalone secret tokens so
# composite matches (e.g. PEM blocks, key=value assignments, Bearer headers,
# URL credentials) are redacted once without double-counting nested tokens.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
        ),
        REDACTION_PLACEHOLDER,
    ),
    (
        re.compile(
            r"""(?i)(?P<prefix>(?:["']?)\b(?:[A-Za-z0-9_-]*[_-])?"""
            r"""(?:(?:api|access|secret|private)[_-]?key|"""
            r"""(?:client|app|signing|webhook)[_-]?secret|"""
            r"""secret|password|passwd|passphrase|"""
            r"""(?:(?:access|refresh|auth|bearer|api|session)[_-]?)?token)"""
            r"""\b(?:["']?)\s*[:=]\s*)"""
            r"""(?:"""
            r""""(?!\[REDACTED\]")(?:\\.|[^"\\\r\n])+"|"""
            r"""'(?!\[REDACTED\]')(?:\\.|[^'\\\r\n])+'|"""
            r"""(?!\[REDACTED\])[^\s"',;)\]}]{6,}"""
            r""")"""
        ),
        r"\g<prefix>" + REDACTION_PLACEHOLDER,
    ),
    (
        re.compile(r"(?i)\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{16,}"),
        REDACTION_PLACEHOLDER,
    ),
    (
        re.compile(
            r"""(?i)(?P<prefix>\bAuthorization\s*[:=]\s*["']?)"""
            r"""Basic\s+(?!\[REDACTED\])[A-Za-z0-9+/=]{8,}["']?"""
        ),
        r"\g<prefix>" + REDACTION_PLACEHOLDER,
    ),
    (
        re.compile(
            r"""(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)"""
            r"""(?P<user>[^\s/@:"'<>()\[\]{},;]*):"""
            r"""(?!(?:\[REDACTED\])@)"""
            r"""(?P<pass>[^\s/@"'<>()\[\]{},;]+)@"""
        ),
        r"\g<scheme>" + REDACTION_PLACEHOLDER + "@",
    ),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}"), REDACTION_PLACEHOLDER),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}"), REDACTION_PLACEHOLDER),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), REDACTION_PLACEHOLDER),
    (re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), REDACTION_PLACEHOLDER),
)

_SENSITIVE_DATA_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "client_secret",
        "secret_key",
        "api_key",
        "apikey",
        "api-key",
        "x-api-key",
        "access_key",
        "private_key",
        "token",
        "auth_token",
        "access_token",
        "refresh_token",
        "bearer_token",
        "authorization",
    }
)

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_RE = re.compile(r"[^\W_]+", flags=re.UNICODE)
_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
_LIST_MARKER_RE = re.compile(r"^(?:[-*•]\s+|\d+[.)]\s+)")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_PREFERENCE_CUE_RE = re.compile(
    r"(?iu)(?:^|(?<=[\s,;:(\-—]))(?:"
    r"always|never|prefer|use|remember|avoid|don't|do\s+not"
    r"|никогда|всегда|предпочитаю|используй|используйте|запомни|помни"
    r")(?:\s+|[:,]\s*)"
)

_QUESTION_PREFIX_RE = re.compile(
    r"(?iu)^(?:what|why|how|when|where|who|which|should|could|would|can\s+you|"
    r"do\s+you|did\s+you|is|are|was|were|что|как|почему|когда|где|кто|можно\s+ли)\b"
)

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact common credentials and secrets with ``[REDACTED]``.

    Returns ``(redacted_text, redaction_count)``.
    """
    redacted = text
    total_count = 0
    for pattern, replacement in _SECRET_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        total_count += count
    return redacted, total_count


def redact_text(text: str) -> str:
    """Return ``text`` with common credentials and secrets replaced by ``[REDACTED]``."""
    redacted, _ = redact_secrets(text)
    return redacted


def redact_data(obj: Any) -> Any:
    """Recursively redact secrets from strings inside nested dicts, lists, and tuples."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        redacted_dict: dict[Any, Any] = {}
        for key, value in obj.items():
            clean_key = redact_text(key) if isinstance(key, str) else key
            if (
                isinstance(key, str)
                and key.strip().lower() in _SENSITIVE_DATA_KEYS
                and isinstance(value, str)
                and value.strip()
                and value != REDACTION_PLACEHOLDER
            ):
                redacted_dict[clean_key] = REDACTION_PLACEHOLDER
            else:
                redacted_dict[clean_key] = redact_data(value)
        return redacted_dict
    if isinstance(obj, list):
        return [redact_data(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_data(item) for item in obj)
    return obj


class MemoryEntry(BaseModel):
    """A locally persisted opt-in memory stored as Markdown with YAML frontmatter."""

    id: str
    title: str
    content: str
    tags: list[str] = Field(default_factory=list)
    source_thread_id: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


def _is_safe_memory_id(memory_id: str) -> bool:
    if not memory_id or memory_id in {".", ".."}:
        return False
    if Path(memory_id).name != memory_id:
        return False
    if memory_id.lower() in _WINDOWS_RESERVED_NAMES:
        return False
    return _SAFE_ID_RE.match(memory_id) is not None


def _slugify(text: str, *, max_len: int = 48) -> str:
    slug = _SLUG_NON_ALNUM_RE.sub("-", text.lower()).strip("-")
    if len(slug) > max_len:
        slug = slug[:max_len].rstrip("-")
    return slug


def _resolve_memory_id(title: str, memory_id: str | None) -> str:
    if memory_id is not None:
        cleaned = memory_id.strip()
        if _is_safe_memory_id(cleaned):
            return cleaned
        slug = _slugify(cleaned, max_len=64)
        if not slug:
            return f"mem-{uuid4().hex[:8]}"
        if slug.lower() in _WINDOWS_RESERVED_NAMES:
            slug = f"mem-{slug}"
        return slug

    title_slug = _slugify(title, max_len=48)
    suffix = uuid4().hex[:8]
    if not title_slug:
        return f"mem-{suffix}"
    return f"{title_slug}-{suffix}"


def _format_yaml_scalar(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _render_memory_markdown(entry: MemoryEntry) -> str:
    lines: list[str] = [
        "---",
        f"id: {_format_yaml_scalar(entry.id)}",
        f"title: {_format_yaml_scalar(entry.title)}",
    ]
    if entry.tags:
        lines.append("tags:")
        for tag in entry.tags:
            lines.append(f"  - {_format_yaml_scalar(tag)}")
    else:
        lines.append("tags: []")

    if entry.source_thread_id is None:
        lines.append("source_thread_id: null")
    else:
        lines.append(f"source_thread_id: {_format_yaml_scalar(entry.source_thread_id)}")

    lines.append(f"created_at: {_format_yaml_scalar(entry.created_at.isoformat())}")
    lines.append(f"updated_at: {_format_yaml_scalar(entry.updated_at.isoformat())}")
    lines.append("---")

    frontmatter = "\n".join(lines)
    return f"{frontmatter}\n\n{entry.content}\n"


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


def _parse_inline_yaml_list(raw: str) -> list[str]:
    stripped = raw.strip()
    if not (stripped.startswith("[") and stripped.endswith("]")):
        return []
    try:
        decoded = json.loads(stripped)
        if isinstance(decoded, list):
            return [str(item) for item in decoded if str(item).strip()]
    except json.JSONDecodeError:
        pass
    inner = stripped[1:-1].strip()
    if not inner:
        return []
    return [_unquote_yaml_scalar(part) for part in inner.split(",") if part.strip()]


def _parse_frontmatter(fm_text: str) -> tuple[dict[str, str], list[str]]:
    scalars: dict[str, str] = {}
    tags: list[str] = []
    lines = fm_text.split("\n") if fm_text else []
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        idx += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in {" ", "\t"}:
            continue

        match = _FRONTMATTER_KEY_RE.match(line)
        if not match:
            continue

        key = match.group(1)
        raw_val = match.group(2).strip()

        if key == "tags":
            if raw_val.startswith("["):
                tags = _parse_inline_yaml_list(raw_val)
            elif not raw_val:
                block_tags: list[str] = []
                while idx < total:
                    sub = lines[idx]
                    if not sub.strip():
                        idx += 1
                        continue
                    stripped_sub = sub.lstrip(" \t")
                    if sub[0] in {" ", "\t"} and stripped_sub.startswith("-"):
                        item_raw = stripped_sub[1:].strip()
                        if item_raw:
                            block_tags.append(_unquote_yaml_scalar(item_raw))
                        idx += 1
                    else:
                        break
                tags = block_tags
            else:
                tags = [_unquote_yaml_scalar(raw_val)]
        else:
            scalars[key] = raw_val

    return scalars, tags


def _parse_datetime(raw: str | None, fallback: datetime) -> datetime:
    if not raw:
        return fallback
    unquoted = _unquote_yaml_scalar(raw)
    if not unquoted or unquoted.lower() in {"null", "~"}:
        return fallback
    parsed = datetime.fromisoformat(unquoted)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


def _parse_memory_markdown(path: Path) -> MemoryEntry | None:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("Failed to read memory file %s: %s", path, exc)
        return None

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n"):
        logger.warning("Memory file %s is missing YAML frontmatter", path)
        return None

    if normalized.startswith("---\n---\n"):
        fm_text = ""
        body = normalized[8:]
    else:
        closing = normalized.find("\n---\n", 4)
        if closing != -1:
            fm_text = normalized[4:closing]
            body = normalized[closing + 5 :]
        elif normalized.endswith("\n---"):
            fm_text = normalized[4:-4]
            body = ""
        else:
            logger.warning("Memory file %s has unterminated YAML frontmatter", path)
            return None

    if body.startswith("\n"):
        body = body[1:]
    if body.endswith("\n"):
        body = body[:-1]

    scalars, tags = _parse_frontmatter(fm_text)
    mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)

    entry_id_raw = scalars.get("id")
    entry_id = _unquote_yaml_scalar(entry_id_raw) if entry_id_raw else path.stem
    title_raw = scalars.get("title")
    title = _unquote_yaml_scalar(title_raw) if title_raw else path.stem

    source_raw = scalars.get("source_thread_id")
    if source_raw is None:
        source_thread_id: str | None = None
    else:
        unquoted_source = _unquote_yaml_scalar(source_raw)
        if not unquoted_source or (
            source_raw.strip().lower() in {"null", "~"}
            and not (source_raw.startswith('"') or source_raw.startswith("'"))
        ):
            source_thread_id = None
        else:
            source_thread_id = unquoted_source

    try:
        created_at = _parse_datetime(scalars.get("created_at"), mtime)
        updated_at = _parse_datetime(scalars.get("updated_at"), created_at)
    except ValueError as exc:
        logger.warning("Invalid timestamp in memory file %s: %s", path, exc)
        return None

    return MemoryEntry(
        id=entry_id,
        title=title,
        content=body,
        tags=tags,
        source_thread_id=source_thread_id,
        created_at=created_at,
        updated_at=updated_at,
    )


def _atomic_write_utf8(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = content.encode("utf-8")
    tmp_fd, tmp_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.stem}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _tokenize(text: str) -> set[str]:
    tokens = _TOKEN_RE.findall(text.lower())
    long_tokens = {tok for tok in tokens if len(tok) >= 2}
    return long_tokens if long_tokens else set(tokens)


def _normalize_statement(text: str) -> str:
    return " ".join(text.lower().split()).rstrip(".!?;: ")


def _make_concise_title(statement: str, *, max_len: int = 72) -> str:
    compact = " ".join(statement.split()).strip().rstrip(".! ")
    if len(compact) <= max_len:
        return compact
    clipped = compact[:max_len].rsplit(" ", 1)[0].rstrip(",;:- ")
    return clipped if clipped else compact[:max_len]


def _extract_preference_statements(raw_text: str) -> list[str]:
    # Redact secrets BEFORE line/sentence splitting so multi-line secrets
    # (such as PEM private keys) are completely scrubbed up front.
    redacted_text, _ = redact_secrets(raw_text)
    candidates: list[str] = []

    for raw_line in redacted_text.splitlines():
        line = _LIST_MARKER_RE.sub("", raw_line.strip()).strip()
        if not line:
            continue
        for sentence in _SENTENCE_SPLIT_RE.split(line):
            cleaned = " ".join(sentence.split()).strip()
            if len(cleaned) < 6:
                continue
            if cleaned.endswith("?") and _QUESTION_PREFIX_RE.search(cleaned):
                continue
            if not _PREFERENCE_CUE_RE.search(cleaned):
                continue
            if len(_TOKEN_RE.findall(cleaned)) < 2:
                continue
            candidates.append(cleaned)

    return candidates


class MemoryStore:
    """Opt-in local Markdown memory store with mandatory secret redaction.

    Memories are stored as UTF-8 Markdown files with YAML frontmatter at
    ``<memories_dir>/<id>.md``. Persistence and recall are disabled unless
    ``enabled=True`` is explicitly passed.
    """

    def __init__(self, memories_dir: Path | None = None, *, enabled: bool = False) -> None:
        self._memories_dir: Path = (
            memories_dir.expanduser().resolve()
            if memories_dir is not None
            else (get_codex_home() / "memories").resolve()
        )
        self._enabled: bool = enabled

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def memories_dir(self) -> Path:
        return self._memories_dir

    def _memory_path(self, memory_id: str) -> Path:
        return self._memories_dir / f"{memory_id}.md"

    def save_memory(
        self,
        *,
        title: str,
        content: str,
        tags: list[str] | None = None,
        source_thread_id: str | None = None,
        memory_id: str | None = None,
    ) -> MemoryEntry | None:
        """Persist a memory entry atomically after redacting secrets.

        Returns ``None`` without touching disk when ``self.enabled`` is ``False``.
        """
        if not self._enabled:
            return None

        redacted_title, _ = redact_secrets(title)
        redacted_content, _ = redact_secrets(content)
        redacted_tags: list[str] = []
        if tags:
            seen_tags: set[str] = set()
            for raw_tag in tags:
                cleaned_tag, _ = redact_secrets(raw_tag.strip())
                if cleaned_tag and cleaned_tag not in seen_tags:
                    seen_tags.add(cleaned_tag)
                    redacted_tags.append(cleaned_tag)

        resolved_id = _resolve_memory_id(redacted_title, memory_id)
        target_path = self._memory_path(resolved_id)

        now = _utcnow()
        created_at = now
        if target_path.is_file():
            existing = _parse_memory_markdown(target_path)
            if existing is not None:
                created_at = existing.created_at

        entry = MemoryEntry(
            id=resolved_id,
            title=redacted_title,
            content=redacted_content,
            tags=redacted_tags,
            source_thread_id=source_thread_id,
            created_at=created_at,
            updated_at=now,
        )
        _atomic_write_utf8(target_path, _render_memory_markdown(entry))
        return entry

    def list_memories(self) -> list[MemoryEntry]:
        """Parse and return all stored memories, newest first."""
        if not self._enabled or not self._memories_dir.exists():
            return []

        entries: list[MemoryEntry] = []
        for path in sorted(self._memories_dir.glob("*.md")):
            if not path.is_file() or path.name.startswith("."):
                continue
            entry = _parse_memory_markdown(path)
            if entry is not None:
                entries.append(entry)

        entries.sort(key=lambda item: (-item.updated_at.timestamp(), item.id))
        return entries

    def get_memory(self, memory_id: str) -> MemoryEntry | None:
        """Load a single memory by ID, or return ``None`` if disabled or missing."""
        if not self._enabled or not _is_safe_memory_id(memory_id):
            return None
        path = self._memory_path(memory_id)
        if not path.is_file():
            return None
        return _parse_memory_markdown(path)

    def delete_memory(self, memory_id: str) -> bool:
        """Delete a memory file by ID. Returns ``True`` if a file was removed."""
        if not self._enabled or not _is_safe_memory_id(memory_id):
            return False
        path = self._memory_path(memory_id)
        if not path.is_file():
            return False
        path.unlink()
        return True

    def recall(self, query: str, *, limit: int = 5) -> list[MemoryEntry]:
        """Rank and return up to ``limit`` memories matching ``query``."""
        if not self._enabled or limit <= 0:
            return []

        query_clean = query.strip().lower()
        query_tokens = _tokenize(query_clean)
        if not query_tokens:
            return []

        scored: list[tuple[float, float, str, MemoryEntry]] = []
        for entry in self.list_memories():
            title_lower = entry.title.lower()
            tags_lower = " ".join(entry.tags).lower()
            content_lower = entry.content.lower()

            title_tokens = _tokenize(title_lower)
            tag_tokens = _tokenize(tags_lower)
            content_tokens = _tokenize(content_lower)

            score = 0.0
            for token in query_tokens:
                if token in title_tokens:
                    score += 3.0
                elif len(token) >= 3 and token in title_lower:
                    score += 1.0

                if token in tag_tokens:
                    score += 2.5
                elif len(token) >= 3 and token in tags_lower:
                    score += 0.8

                if token in content_tokens:
                    score += 1.0
                elif len(token) >= 3 and token in content_lower:
                    score += 0.4

            if len(query_clean) >= 3:
                if query_clean in title_lower:
                    score += 1.5
                if query_clean in content_lower:
                    score += 0.5

            if score > 0.0:
                scored.append((score, entry.updated_at.timestamp(), entry.id, entry))

        scored.sort(key=lambda row: (-row[0], -row[1], row[2]))
        return [row[3] for row in scored[:limit]]

    def extract_from_events(
        self,
        thread_id: str,
        events: Sequence[ProtocolEvent],
    ) -> list[MemoryEntry]:
        """Extract preference/convention memories from user messages in ``events``.

        Secrets are redacted before persistence and duplicate statements (both
        within the event stream and against existing memories) are skipped.
        """
        if not self._enabled:
            return []

        seen_normalized: set[str] = {
            _normalize_statement(existing.content) for existing in self.list_memories()
        }
        seen_item_ids: set[str] = set()
        saved: list[MemoryEntry] = []

        for event in events:
            if not isinstance(event, (ItemStartedEvent, ItemCompletedEvent)):
                continue
            item = event.item
            if not isinstance(item, UserMessageItem):
                continue
            if item.id in seen_item_ids:
                continue
            seen_item_ids.add(item.id)

            for part in item.content:
                if not isinstance(part, TextInput):
                    continue
                for statement in _extract_preference_statements(part.text):
                    normalized = _normalize_statement(statement)
                    if not normalized or normalized in seen_normalized:
                        continue
                    seen_normalized.add(normalized)
                    entry = self.save_memory(
                        title=_make_concise_title(statement),
                        content=statement,
                        tags=["extracted", "preference"],
                        source_thread_id=thread_id,
                    )
                    if entry is not None:
                        saved.append(entry)

        return saved
