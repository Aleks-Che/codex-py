"""Git worktree isolation and conflict-checked handoff back to main."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codex_core.paths import get_worktrees_dir
from codex_core.process import subprocess_no_window_kwargs

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_META_DIR_NAME = ".codex-worktrees-meta"


class WorktreeError(RuntimeError):
    """Raised when a git worktree operation fails."""


@dataclass(slots=True)
class WorktreeInfo:
    """Metadata describing a managed detached git worktree."""

    id: str
    path: Path
    repo_root: Path
    base_ref: str
    head_sha: str
    created_at: datetime
    owner_thread_id: str | None = None


@dataclass(slots=True)
class HandoffResult:
    """Result of applying a worktree diff back to the target repository."""

    applied: bool
    changed_files: list[str]
    diff: str
    conflict_error: str | None = None


def _is_relative_to(child: Path, parent: Path) -> bool:
    """Cross-platform path containment check resilient to Windows drive-case differences."""
    child_norm = Path(os.path.normcase(str(child.resolve())))
    parent_norm = Path(os.path.normcase(str(parent.resolve())))
    return child_norm.is_relative_to(parent_norm)


def _same_path(first: Path, second: Path) -> bool:
    return os.path.normcase(str(first.resolve())) == os.path.normcase(str(second.resolve()))


def _force_rmtree(root: Path) -> None:
    """Remove a directory tree cleanly on Windows even when git marks files read-only."""
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for name in filenames:
            target = Path(dirpath) / name
            with contextlib.suppress(OSError):
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        for name in dirnames:
            target = Path(dirpath) / name
            with contextlib.suppress(OSError):
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    shutil.rmtree(root, ignore_errors=True)


def _hardened_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Scrub GIT_* overrides and disable LFS smudge/prompts (matching official codex-main)."""
    source = base_env if base_env is not None else dict(os.environ)
    cleaned = {k: v for k, v in source.items() if not k.upper().startswith("GIT_")}
    cleaned["GIT_TERMINAL_PROMPT"] = "0"
    cleaned["GIT_LFS_SKIP_SMUDGE"] = "1"
    return cleaned


def _hardened_git_config_args() -> tuple[str, ...]:
    """Disable repository hooks and fsmonitor during worktree creation/population."""
    null_dev = "NUL" if os.name == "nt" else "/dev/null"
    return (
        "-c",
        f"core.hooksPath={null_dev}",
        "-c",
        "core.fsmonitor=false",
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


class WorktreeManager:
    """Creates, tracks, hands off, and prunes isolated detached git worktrees."""

    def __init__(
        self,
        worktrees_dir: Path | None = None,
        max_retention: int = 15,
    ) -> None:
        if max_retention < 0:
            raise ValueError("max_retention must be non-negative")
        self.worktrees_dir = (worktrees_dir or get_worktrees_dir()).resolve()
        self.max_retention = max_retention
        self._meta_dir = self.worktrees_dir / _META_DIR_NAME

    async def _run_git_bytes(
        self,
        *args: str,
        cwd: Path,
        env: dict[str, str] | None = None,
    ) -> tuple[int, bytes, bytes]:
        proc = await asyncio.create_subprocess_exec(
            "git",
            *args,
            cwd=str(cwd),
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **subprocess_no_window_kwargs(),
        )
        stdout, stderr = await proc.communicate()
        return proc.returncode or 0, stdout, stderr

    async def _run_git(
        self,
        *args: str,
        cwd: Path,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        code, stdout_b, stderr_b = await self._run_git_bytes(*args, cwd=cwd, env=env)
        return (
            code,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )

    async def _resolve_repo_root(self, repo_path: Path) -> Path:
        resolved = repo_path.resolve()
        if not resolved.exists():
            raise WorktreeError(f"Repository path does not exist: {repo_path}")
        code, stdout, stderr = await self._run_git(
            "rev-parse",
            "--show-toplevel",
            cwd=resolved,
        )
        if code != 0 or not stdout.strip():
            raise WorktreeError(
                f"Not a git repository: {repo_path} ({stderr.strip() or 'git rev-parse failed'})"
            )
        return Path(stdout.strip()).resolve()

    def _meta_path(self, wt_id: str) -> Path:
        return self._meta_dir / f"{wt_id}.json"

    def _write_metadata(
        self,
        info: WorktreeInfo,
        copied_untracked_hashes: dict[str, str],
    ) -> None:
        self._meta_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "id": info.id,
            "path": str(info.path),
            "repo_root": str(info.repo_root),
            "base_ref": info.base_ref,
            "head_sha": info.head_sha,
            "created_at": info.created_at.isoformat(),
            "owner_thread_id": info.owner_thread_id,
            "copied_untracked_hashes": copied_untracked_hashes,
        }
        self._meta_path(info.id).write_text(
            json.dumps(payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    async def is_git_repo(self, path: Path) -> bool:
        """Return True if ``path`` resides inside a valid git repository."""
        try:
            await self._resolve_repo_root(path)
            return True
        except WorktreeError:
            return False

    def bind_thread(self, worktree_id_or_path: str | Path, thread_id: str) -> bool:
        """Bind an owner ``thread_id`` to a managed worktree's metadata."""
        wt_id = (
            worktree_id_or_path.name
            if isinstance(worktree_id_or_path, Path)
            else Path(worktree_id_or_path).name
        )
        meta = self._read_metadata(wt_id)
        if meta is None:
            return False
        meta["owner_thread_id"] = thread_id
        self._meta_dir.mkdir(parents=True, exist_ok=True)
        self._meta_path(wt_id).write_text(
            json.dumps(meta, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return True

    def get_repo_root_for_worktree(self, worktree_path: str | Path) -> Path | None:
        """Look up the originating repository root for a managed worktree path."""
        wt_path = Path(worktree_path).resolve(strict=False)
        meta = self._read_metadata(wt_path.name)
        if meta is None:
            return None
        raw_root = meta.get("repo_root")
        if isinstance(raw_root, str) and raw_root.strip():
            return Path(raw_root).resolve(strict=False)
        return None

    def _read_metadata(self, wt_id: str) -> dict[str, Any] | None:
        meta_file = self._meta_path(wt_id)
        if not meta_file.is_file():
            return None
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _delete_metadata(self, wt_id: str) -> None:
        meta_file = self._meta_path(wt_id)
        if meta_file.exists():
            meta_file.unlink(missing_ok=True)

    def _validate_worktree_id(self, name: str | None) -> str:
        if name is None:
            stamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
            return f"wt-{stamp}-{uuid.uuid4().hex[:8]}"
        candidate = name.strip()
        if (
            not candidate
            or candidate in {".", "..", _META_DIR_NAME}
            or "/" in candidate
            or "\\" in candidate
            or ".." in candidate
            or not _SAFE_NAME_RE.match(candidate)
        ):
            raise WorktreeError(f"Invalid worktree name: {name!r}")
        return candidate

    def _copy_single_file(
        self,
        src: Path,
        repo_root: Path,
        wt_path: Path,
        copied_rel_paths: set[str],
    ) -> None:
        if src.is_symlink():
            return
        try:
            src_resolved = src.resolve()
        except OSError:
            return
        if not src_resolved.is_file() or not _is_relative_to(src_resolved, repo_root):
            return
        rel = src_resolved.relative_to(repo_root)
        if not rel.parts or rel.parts[0] == ".git":
            return
        dest = (wt_path / rel).resolve()
        if not _is_relative_to(dest, wt_path) or _same_path(dest, wt_path):
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_resolved, dest)
        copied_rel_paths.add(rel.as_posix())

    def _copy_worktree_includes(self, repo_root: Path, wt_path: Path) -> set[str]:
        copied_rel_paths: set[str] = set()
        include_file = repo_root / ".worktreeinclude"
        if include_file.is_file() and not include_file.is_symlink():
            for raw_line in include_file.read_text(encoding="utf-8").splitlines():
                pattern = raw_line.strip()
                if not pattern or pattern.startswith("#"):
                    continue
                normalized = pattern.replace("\\", "/").rstrip("/")
                if not normalized:
                    continue
                if (
                    normalized.startswith("/")
                    or Path(normalized).is_absolute()
                    or re.match(r"^[A-Za-z]:", normalized)
                    or ".." in Path(normalized).parts
                ):
                    continue
                for match in repo_root.glob(normalized):
                    if match.is_symlink():
                        continue
                    try:
                        resolved_match = match.resolve()
                    except OSError:
                        continue
                    if not _is_relative_to(resolved_match, repo_root):
                        continue
                    if resolved_match.is_file():
                        self._copy_single_file(resolved_match, repo_root, wt_path, copied_rel_paths)
                    elif resolved_match.is_dir():
                        for child in resolved_match.rglob("*"):
                            if child.is_file() and not child.is_symlink():
                                self._copy_single_file(child, repo_root, wt_path, copied_rel_paths)

        override_file = repo_root / "AGENTS.override.md"
        if override_file.is_file() and not override_file.is_symlink():
            self._copy_single_file(override_file, repo_root, wt_path, copied_rel_paths)

        return copied_rel_paths

    async def _get_tracked_paths(self, repo_root: Path, ref: str = "HEAD") -> set[str]:
        code, stdout, _ = await self._run_git("ls-tree", "-r", "--name-only", ref, cwd=repo_root)
        if code != 0:
            return set()
        return {line.strip() for line in stdout.splitlines() if line.strip()}

    async def create_worktree(
        self,
        repo_root: Path,
        *,
        name: str | None = None,
        base_ref: str = "HEAD",
    ) -> WorktreeInfo:
        """Create a detached git worktree and copy configured include files."""
        toplevel = await self._resolve_repo_root(repo_root)
        wt_id = self._validate_worktree_id(name)
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)
        wt_path = (self.worktrees_dir / wt_id).resolve()

        if not _is_relative_to(wt_path, self.worktrees_dir) or _same_path(
            wt_path, self.worktrees_dir
        ):
            raise WorktreeError(f"Worktree path escapes worktrees_dir: {wt_path}")
        if wt_path.exists():
            raise WorktreeError(f"Worktree path already exists: {wt_path}")

        hardened_env = _hardened_git_env()
        code, _, stderr = await self._run_git(
            *_hardened_git_config_args(),
            "worktree",
            "add",
            "--detach",
            str(wt_path),
            base_ref,
            cwd=toplevel,
            env=hardened_env,
        )
        if code != 0:
            raise WorktreeError(
                f"Failed to create git worktree at {wt_path}: {stderr.strip() or 'unknown error'}"
            )

        head_code, head_out, head_err = await self._run_git("rev-parse", "HEAD", cwd=wt_path)
        if head_code != 0:
            raise WorktreeError(f"Failed to resolve worktree HEAD: {head_err.strip()}")
        head_sha = head_out.strip()

        copied_rel_paths = self._copy_worktree_includes(toplevel, wt_path)
        tracked_paths = await self._get_tracked_paths(wt_path, "HEAD")
        copied_untracked_hashes: dict[str, str] = {}
        for rel_posix in sorted(copied_rel_paths):
            if rel_posix not in tracked_paths:
                copied_file = wt_path / Path(rel_posix)
                if copied_file.is_file():
                    copied_untracked_hashes[rel_posix] = _sha256_file(copied_file)

        info = WorktreeInfo(
            id=wt_id,
            path=wt_path,
            repo_root=toplevel,
            base_ref=base_ref,
            head_sha=head_sha,
            created_at=datetime.now(UTC),
        )
        self._write_metadata(info, copied_untracked_hashes)
        return info

    async def list_worktrees(self, repo_root: Path) -> list[WorktreeInfo]:
        """List managed worktrees under worktrees_dir for the given repository."""
        toplevel = await self._resolve_repo_root(repo_root)
        code, stdout, stderr = await self._run_git(
            "worktree",
            "list",
            "--porcelain",
            cwd=toplevel,
        )
        if code != 0:
            raise WorktreeError(f"Failed to list git worktrees: {stderr.strip()}")

        entries: list[dict[str, str]] = []
        current: dict[str, str] = {}
        for line in stdout.splitlines():
            if not line.strip():
                if current:
                    entries.append(current)
                    current = {}
                continue
            key, _, value = line.partition(" ")
            current[key] = value
        if current:
            entries.append(current)

        results: list[WorktreeInfo] = []
        for entry in entries:
            raw_path = entry.get("worktree")
            if not raw_path:
                continue
            wt_path = Path(raw_path).resolve()
            if not _is_relative_to(wt_path, self.worktrees_dir) or _same_path(
                wt_path, self.worktrees_dir
            ):
                continue
            if _is_relative_to(wt_path, self._meta_dir):
                continue

            wt_id = wt_path.name
            head_sha = entry.get("HEAD", "")
            meta = self._read_metadata(wt_id)

            base_ref = head_sha or "HEAD"
            created_at: datetime | None = None
            owner_thread_id: str | None = None
            if meta is not None:
                raw_base = meta.get("base_ref")
                if isinstance(raw_base, str) and raw_base:
                    base_ref = raw_base
                raw_owner = meta.get("owner_thread_id")
                if isinstance(raw_owner, str) and raw_owner:
                    owner_thread_id = raw_owner
                raw_created = meta.get("created_at")
                if isinstance(raw_created, str):
                    try:
                        created_at = datetime.fromisoformat(raw_created)
                    except ValueError:
                        created_at = None

            if created_at is None:
                try:
                    created_at = datetime.fromtimestamp(wt_path.stat().st_mtime, tz=UTC)
                except OSError:
                    created_at = datetime.now(UTC)

            results.append(
                WorktreeInfo(
                    id=wt_id,
                    path=wt_path,
                    repo_root=toplevel,
                    base_ref=base_ref,
                    head_sha=head_sha,
                    created_at=created_at,
                    owner_thread_id=owner_thread_id,
                )
            )

        results.sort(key=lambda item: (item.created_at, item.id))
        return results

    async def handoff_to_main(
        self,
        worktree_path: Path,
        target_repo: Path,
    ) -> HandoffResult:
        """Compute diff from worktree HEAD (without staging permanently) and apply cleanly."""
        wt_root = await self._resolve_repo_root(worktree_path)
        target_root = await self._resolve_repo_root(target_repo)

        meta = self._read_metadata(wt_root.name)
        copied_untracked_hashes: dict[str, str] = {}
        if meta is not None:
            raw_hashes = meta.get("copied_untracked_hashes")
            if isinstance(raw_hashes, dict):
                copied_untracked_hashes = {
                    str(k): str(v) for k, v in raw_hashes.items() if isinstance(k, str)
                }

        with tempfile.TemporaryDirectory(prefix="codex-handoff-") as tmpdir:
            tmp_path = Path(tmpdir)
            tmp_index = tmp_path / "index"
            git_env = {**os.environ, "GIT_INDEX_FILE": str(tmp_index)}

            rt_code, _, rt_err = await self._run_git(
                "read-tree",
                "HEAD",
                cwd=wt_root,
                env=git_env,
            )
            if rt_code != 0:
                raise WorktreeError(f"Failed to read HEAD into temporary index: {rt_err.strip()}")

            add_code, _, add_err = await self._run_git(
                "add",
                "-A",
                cwd=wt_root,
                env=git_env,
            )
            if add_code != 0:
                raise WorktreeError(
                    f"Failed to snapshot worktree changes in temporary index: {add_err.strip()}"
                )

            # Exclude untouched untracked files copied by .worktreeinclude / AGENTS.override.md
            for rel_posix, original_hash in copied_untracked_hashes.items():
                candidate = wt_root / Path(rel_posix)
                if candidate.is_file() and _sha256_file(candidate) == original_hash:
                    await self._run_git(
                        "rm",
                        "--cached",
                        "--quiet",
                        "--ignore-unmatch",
                        "--",
                        rel_posix,
                        cwd=wt_root,
                        env=git_env,
                    )

            diff_code, diff_bytes, diff_err_b = await self._run_git_bytes(
                "diff",
                "--cached",
                "--binary",
                "HEAD",
                cwd=wt_root,
                env=git_env,
            )
            if diff_code != 0:
                diff_err = diff_err_b.decode("utf-8", errors="replace").strip()
                raise WorktreeError(f"Failed to compute worktree diff: {diff_err}")

            names_code, names_out, names_err = await self._run_git(
                "diff",
                "--cached",
                "--name-only",
                "HEAD",
                cwd=wt_root,
                env=git_env,
            )
            if names_code != 0:
                raise WorktreeError(f"Failed to list changed files: {names_err.strip()}")

            changed_files = [line.strip() for line in names_out.splitlines() if line.strip()]
            diff_text = diff_bytes.decode("utf-8", errors="replace")

            if not diff_bytes:
                return HandoffResult(
                    applied=True,
                    changed_files=[],
                    diff="",
                    conflict_error=None,
                )

            patch_file = tmp_path / "handoff.patch"
            patch_file.write_bytes(diff_bytes)

            check_code, check_out, check_err = await self._run_git(
                "apply",
                "--check",
                str(patch_file),
                cwd=target_root,
            )
            if check_code != 0:
                error_msg = check_err.strip() or check_out.strip() or "git apply --check failed"
                return HandoffResult(
                    applied=False,
                    changed_files=changed_files,
                    diff=diff_text,
                    conflict_error=error_msg,
                )

            apply_code, apply_out, apply_err = await self._run_git(
                "apply",
                str(patch_file),
                cwd=target_root,
            )
            if apply_code != 0:
                error_msg = apply_err.strip() or apply_out.strip() or "git apply failed"
                return HandoffResult(
                    applied=False,
                    changed_files=changed_files,
                    diff=diff_text,
                    conflict_error=error_msg,
                )

            return HandoffResult(
                applied=True,
                changed_files=changed_files,
                diff=diff_text,
                conflict_error=None,
            )

    async def remove_worktree(
        self,
        repo_root: Path,
        worktree_path: Path,
        *,
        force: bool = False,
    ) -> bool:
        """Remove a git worktree, prune stale metadata, and clean up its directory."""
        toplevel = await self._resolve_repo_root(repo_root)
        wt_path = worktree_path.resolve()
        wt_id = wt_path.name

        if not wt_path.exists():
            await self._run_git("worktree", "prune", cwd=toplevel)
            self._delete_metadata(wt_id)
            return False

        args = ["worktree", "remove"]
        if force:
            args.append("--force")
        args.append(str(wt_path))

        code, _, stderr = await self._run_git(*args, cwd=toplevel)
        if code != 0:
            err_detail = stderr.strip() or "git worktree remove failed"
            raise WorktreeError(f"Failed to remove worktree {wt_path}: {err_detail}")

        if wt_path.exists():
            _force_rmtree(wt_path)
        await self._run_git("worktree", "prune", cwd=toplevel)
        self._delete_metadata(wt_id)
        return True

    async def prune_old_worktrees(self, repo_root: Path) -> int:
        """Remove oldest managed worktrees exceeding max_retention."""
        toplevel = await self._resolve_repo_root(repo_root)
        managed = await self.list_worktrees(toplevel)
        excess = len(managed) - self.max_retention
        if excess <= 0:
            return 0

        removed = 0
        for wt in managed[:excess]:
            if await self.remove_worktree(toplevel, wt.path, force=True):
                removed += 1
        return removed
