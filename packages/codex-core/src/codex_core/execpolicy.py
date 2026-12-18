"""Starlark-style execpolicy rule parser, shell chain splitter, and evaluator."""

from __future__ import annotations

import ast
import itertools
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from codex_protocol import ExecDecision

_DECISION_PRIORITY: dict[ExecDecision, int] = {
    ExecDecision.ALLOW: 0,
    ExecDecision.PROMPT: 1,
    ExecDecision.FORBIDDEN: 2,
}

_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


@dataclass(frozen=True, slots=True)
class ExecPolicyRule:
    """Single prefix matching rule parsed from a `.rules` policy file."""

    pattern: tuple[str, ...]
    decision: ExecDecision
    justification: str = ""


@dataclass(slots=True)
class ExecPolicyVerdict:
    """Aggregated execpolicy decision across all segments of a shell command."""

    decision: ExecDecision
    matched_rules: list[ExecPolicyRule]
    segments: list[str]
    reason: str


def split_shell_chain(command: str) -> tuple[list[str], bool]:
    """Split linear shell chains on ``&&``, ``||``, ``;``, ``|`` (and unsafe separators).

    Respects single/double quotes and backslash escapes. Returns
    ``(segments, has_unsafe_syntax)`` where ``has_unsafe_syntax`` is ``True`` if
    the command contains single ``&`` (background / Windows ``cmd.exe`` separator),
    newlines (``\\n`` / ``\\r``) outside single quotes, redirections (``>``, ``>>``,
    ``<``, ``<<``, ``>&``, ``<&``, etc.), subshell grouping (``(...)``), backticks,
    command substitution ``$(...)``, process substitution ``<(...)`` or ``>(...)``,
    ``|&``, or unbalanced quotes / trailing escapes.
    """
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    has_unsafe_syntax = False

    n = len(command)
    i = 0

    def _flush() -> None:
        seg = "".join(buf).strip()
        if seg:
            segments.append(seg)
        buf.clear()

    while i < n:
        ch = command[i]

        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue

        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == "\\":
                escaped = True
                buf.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = False
                buf.append(ch)
                i += 1
                continue
            if (
                ch in ("`", "\n", "\r")
                or (ch == "$" and i + 1 < n and command[i + 1] == "(")
            ):
                has_unsafe_syntax = True
            buf.append(ch)
            i += 1
            continue

        # Outside quotes
        if ch == "\\":
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "`":
            has_unsafe_syntax = True
            buf.append(ch)
            i += 1
            continue

        two_char = command[i : i + 2]
        three_char = command[i : i + 3]

        if two_char == "$(":
            has_unsafe_syntax = True
            buf.append(two_char)
            i += 2
            continue
        if two_char in ("<(", ">("):
            has_unsafe_syntax = True
            buf.append(two_char)
            i += 2
            continue

        if two_char in ("&&", "||"):
            _flush()
            i += 2
            continue
        if two_char == "|&":
            has_unsafe_syntax = True
            _flush()
            i += 2
            continue

        if three_char == "<<<":
            has_unsafe_syntax = True
            buf.append(three_char)
            i += 3
            continue
        if two_char in (">>", "<<", ">&", "<&", "<>"):
            has_unsafe_syntax = True
            buf.append(two_char)
            i += 2
            continue
        if ch in (">", "<"):
            has_unsafe_syntax = True
            buf.append(ch)
            i += 1
            continue

        if ch == "&":
            # Single '&' is a background operator on POSIX and a command separator
            # on Windows cmd.exe: always split AND escalate as unsafe syntax.
            has_unsafe_syntax = True
            _flush()
            i += 1
            continue

        if ch in ("\n", "\r"):
            has_unsafe_syntax = True
            _flush()
            i += 1
            continue

        if ch in ("(", ")"):
            # Subshell grouping outside quotes: flush so nested commands are still
            # checked against FORBIDDEN rules while escalating to at least PROMPT.
            has_unsafe_syntax = True
            _flush()
            i += 1
            continue

        if ch in ("{", "}"):
            prev_ch = command[i - 1] if i > 0 else " "
            next_ch = command[i + 1] if i + 1 < n else " "
            if prev_ch in (" ", "\t", "\n", "\r", ";", "|", "&", "(") and next_ch in (
                " ",
                "\t",
                "\n",
                "\r",
                ";",
                "|",
                "&",
                ")",
            ):
                has_unsafe_syntax = True
                _flush()
                i += 1
                continue

        if ch in (";", "|"):
            _flush()
            i += 1
            continue

        buf.append(ch)
        i += 1

    _flush()
    if in_single or in_double or escaped:
        has_unsafe_syntax = True

    return segments, has_unsafe_syntax


def _expand_pattern_spec(raw_pattern: object) -> list[tuple[str, ...]]:
    """Validate and expand a ``pattern`` literal into one or more token tuples."""
    if not isinstance(raw_pattern, (list, tuple)) or not raw_pattern:
        raise ValueError("prefix_rule 'pattern' must be a non-empty list of strings.")

    slot_options: list[list[str]] = []
    for element in raw_pattern:
        if isinstance(element, str):
            if not element:
                raise ValueError("prefix_rule 'pattern' tokens must be non-empty strings.")
            slot_options.append([element])
        elif isinstance(element, (list, tuple)) and element:
            choices: list[str] = []
            for item in element:
                if not isinstance(item, str) or not item:
                    raise ValueError(
                        "prefix_rule nested pattern choices must be non-empty strings."
                    )
                choices.append(item)
            slot_options.append(choices)
        else:
            raise ValueError(
                "prefix_rule 'pattern' elements must be non-empty strings or lists of strings."
            )

    return [tuple(combo) for combo in itertools.product(*slot_options)]


def parse_rules_file(text: str) -> list[ExecPolicyRule]:
    """Safely parse Starlark-style ``prefix_rule(...)`` declarations via ``ast``.

    Never calls ``eval`` or ``exec``; only literal AST nodes are accepted via
    ``ast.literal_eval``.
    """
    try:
        module = ast.parse(text, mode="exec")
    except SyntaxError as exc:
        raise ValueError(f"Invalid execpolicy rules syntax: {exc}") from exc

    rules: list[ExecPolicyRule] = []
    for stmt in module.body:
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            raise ValueError(
                f"Unsupported statement at line {stmt.lineno}: only prefix_rule(...) calls allowed."
            )

        call = stmt.value
        if not isinstance(call.func, ast.Name) or call.func.id != "prefix_rule":
            raise ValueError(
                f"Unsupported call at line {stmt.lineno}: only prefix_rule(...) is permitted."
            )

        if len(call.args) > 3:
            raise ValueError(
                f"Too many positional arguments to prefix_rule at line {stmt.lineno}."
            )

        arg_values: dict[str, object] = {}
        positional_names = ("pattern", "decision", "justification")
        for pos_idx, pos_node in enumerate(call.args):
            try:
                arg_values[positional_names[pos_idx]] = ast.literal_eval(pos_node)
            except (ValueError, SyntaxError) as exc:
                raise ValueError(
                    f"Non-literal argument in prefix_rule at line {stmt.lineno}: {exc}"
                ) from exc

        for kw in call.keywords:
            if kw.arg is None:
                raise ValueError(
                    f"**kwargs unpacking is not allowed in prefix_rule at line {stmt.lineno}."
                )
            if kw.arg not in ("pattern", "decision", "justification"):
                raise ValueError(
                    f"Unknown keyword argument '{kw.arg}' in prefix_rule at line {stmt.lineno}."
                )
            if kw.arg in arg_values:
                raise ValueError(
                    f"Duplicate argument '{kw.arg}' in prefix_rule at line {stmt.lineno}."
                )
            try:
                arg_values[kw.arg] = ast.literal_eval(kw.value)
            except (ValueError, SyntaxError) as exc:
                raise ValueError(
                    f"Non-literal keyword argument '{kw.arg}' in prefix_rule at line "
                    f"{stmt.lineno}: {exc}"
                ) from exc

        if "pattern" not in arg_values:
            raise ValueError(f"prefix_rule missing required 'pattern' at line {stmt.lineno}.")
        if "decision" not in arg_values:
            raise ValueError(f"prefix_rule missing required 'decision' at line {stmt.lineno}.")

        raw_decision = arg_values["decision"]
        if not isinstance(raw_decision, str):
            raise ValueError(
                f"prefix_rule 'decision' must be a string at line {stmt.lineno}."
            )
        try:
            decision = ExecDecision(raw_decision)
        except ValueError as exc:
            raise ValueError(
                f"Invalid execpolicy decision '{raw_decision}' at line {stmt.lineno}; "
                "expected 'allow', 'prompt', or 'forbidden'."
            ) from exc

        raw_justification = arg_values.get("justification", "")
        if not isinstance(raw_justification, str):
            raise ValueError(
                f"prefix_rule 'justification' must be a string at line {stmt.lineno}."
            )

        for expanded_pattern in _expand_pattern_spec(arg_values["pattern"]):
            rules.append(
                ExecPolicyRule(
                    pattern=expanded_pattern,
                    decision=decision,
                    justification=raw_justification,
                )
            )

    return rules


def _tokenize_segment(segment: str) -> tuple[list[str], bool]:
    """Tokenize a single shell command segment, flagging parse failures as unsafe."""
    try:
        return shlex.split(segment, posix=True), False
    except ValueError:
        return segment.split(), True


def _strip_leading_env_assignments(tokens: Sequence[str]) -> list[str]:
    """Drop leading ``KEY=VALUE`` assignments to inspect the invoked executable."""
    idx = 0
    while idx < len(tokens) and _ENV_ASSIGNMENT_RE.match(tokens[idx]):
        idx += 1
    return list(tokens[idx:])


def _rule_matches_tokens(rule: ExecPolicyRule, tokens: Sequence[str]) -> bool:
    """Return True if ``rule.pattern`` matches the prefix of ``tokens``."""
    pat_len = len(rule.pattern)
    if pat_len == 0:
        return False
    if len(tokens) >= pat_len and tuple(tokens[:pat_len]) == rule.pattern:
        return True
    stripped = _strip_leading_env_assignments(tokens)
    if len(stripped) != len(tokens) and len(stripped) >= pat_len:
        return tuple(stripped[:pat_len]) == rule.pattern
    return False


class ExecPolicyEngine:
    """Evaluates shell commands against parsed ``ExecPolicyRule`` entries."""

    def __init__(
        self,
        rules: Sequence[ExecPolicyRule] = (),
        *,
        default_decision: ExecDecision = ExecDecision.PROMPT,
    ) -> None:
        self._rules: tuple[ExecPolicyRule, ...] = tuple(rules)
        self._default_decision = default_decision

    @property
    def rules(self) -> tuple[ExecPolicyRule, ...]:
        """Return the immutable tuple of configured policy rules."""
        return self._rules

    @classmethod
    def from_rules_text(
        cls,
        text: str,
        *,
        default_decision: ExecDecision = ExecDecision.PROMPT,
    ) -> ExecPolicyEngine:
        """Build an ``ExecPolicyEngine`` from Starlark-style rules text."""
        return cls(parse_rules_file(text), default_decision=default_decision)

    @classmethod
    def from_rules_files(
        cls,
        paths: Sequence[Path],
        *,
        default_decision: ExecDecision = ExecDecision.PROMPT,
    ) -> ExecPolicyEngine:
        """Load and combine rules from one or more `.rules` files."""
        combined: list[ExecPolicyRule] = []
        for path in paths:
            combined.extend(parse_rules_file(path.read_text(encoding="utf-8")))
        return cls(combined, default_decision=default_decision)

    def evaluate(self, command: str) -> ExecPolicyVerdict:
        """Evaluate every command segment with strictest priority ``FORBIDDEN > PROMPT > ALLOW``."""
        segments, has_unsafe_syntax = split_shell_chain(command)
        matched_rules: list[ExecPolicyRule] = []

        if not segments:
            decision = self._default_decision
            if has_unsafe_syntax and _DECISION_PRIORITY[decision] < _DECISION_PRIORITY[
                ExecDecision.PROMPT
            ]:
                decision = ExecDecision.PROMPT
            reason = (
                "Unsafe shell syntax detected in empty command."
                if has_unsafe_syntax
                else "Empty command requires approval."
            )
            return ExecPolicyVerdict(
                decision=decision,
                matched_rules=[],
                segments=[],
                reason=reason,
            )

        overall = ExecDecision.ALLOW
        unmatched_segments: list[str] = []

        for segment in segments:
            tokens, token_unsafe = _tokenize_segment(segment)
            if token_unsafe:
                has_unsafe_syntax = True

            seg_matches = [
                rule for rule in self._rules if _rule_matches_tokens(rule, tokens)
            ]
            if seg_matches:
                matched_rules.extend(seg_matches)
                seg_decision = max(
                    (rule.decision for rule in seg_matches),
                    key=lambda d: _DECISION_PRIORITY[d],
                )
            else:
                unmatched_segments.append(segment)
                seg_decision = self._default_decision

            if _DECISION_PRIORITY[seg_decision] > _DECISION_PRIORITY[overall]:
                overall = seg_decision

        elevated_by_unsafe = False
        if has_unsafe_syntax and overall == ExecDecision.ALLOW:
            overall = ExecDecision.PROMPT
            elevated_by_unsafe = True

        reason = self._build_reason(
            overall=overall,
            matched_rules=matched_rules,
            unmatched_segments=unmatched_segments,
            elevated_by_unsafe=elevated_by_unsafe,
        )
        return ExecPolicyVerdict(
            decision=overall,
            matched_rules=matched_rules,
            segments=segments,
            reason=reason,
        )

    @staticmethod
    def _build_reason(
        *,
        overall: ExecDecision,
        matched_rules: Sequence[ExecPolicyRule],
        unmatched_segments: Sequence[str],
        elevated_by_unsafe: bool,
    ) -> str:
        if overall == ExecDecision.FORBIDDEN:
            forbidden_rules = [
                rule for rule in matched_rules if rule.decision == ExecDecision.FORBIDDEN
            ]
            justifications = [r.justification for r in forbidden_rules if r.justification]
            if justifications:
                return "; ".join(justifications)
            if forbidden_rules:
                pat = " ".join(forbidden_rules[0].pattern)
                return f"Command matches forbidden execpolicy rule '{pat}'."
            return "Command is forbidden by execpolicy."

        if elevated_by_unsafe:
            return (
                "Command contains unsafe or ambiguous shell syntax (background '&', "
                "newlines, redirection, subshell, backticks, process substitution, "
                "or unbalanced quotes) and requires approval."
            )

        if overall == ExecDecision.PROMPT:
            prompt_rules = [
                rule for rule in matched_rules if rule.decision == ExecDecision.PROMPT
            ]
            justifications = [r.justification for r in prompt_rules if r.justification]
            if justifications:
                return "; ".join(justifications)
            if unmatched_segments:
                return (
                    f"Command segment '{unmatched_segments[0]}' has no matching allow rule."
                )
            return "Command requires approval by execpolicy."

        return "All command segments matched allow execpolicy rules."
