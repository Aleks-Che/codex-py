"""Prompt-level filesystem checkpoints with dirty-workspace protection.

Note: This module manages **filesystem snapshots** (`filesystem restore`) and is
explicitly distinct from conversation history rollback (`conversation revert`).
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codex_core.paths import get_codex_home

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

_SAFE_CHECKPOINT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class DirtyWorkspaceError(RuntimeError):
    """Raised when a filesystem restore would overwrite unexpected workspace edits."""

    def __init__(self, modified_paths: list[str], message: str | None = None) -> None:
        self.modified_paths: list[str] = sorted(modified_paths)
        default_msg = (
            "Workspace has unexpected edits that would be overwritten by filesystem restore: "
            + ", ".join(self.modified_paths)
        )
        super().__init__(message or default_msg)


@dataclass(slots=True)
class CheckpointRecord:
    """Metadata and file manifest for a captured filesystem checkpoint."""

    id: str
    label: str
    created_at: datetime
    file_hashes: dict[str, str]
    skipped_paths: list[str]


@dataclass(slots=True)
class RestoreResult:
    """Summary of files restored and deleted during a filesystem restore."""

    checkpoint_id: str
    restored_files: list[str]
    deleted_files: list[str]


def _is_relative_to(child: Path, parent: Path) -> bool:
    child_norm = Path(os.path.normcase(str(child.resolve())))
    parent_norm = Path(os.path.normcase(str(parent.resolve())))
    return child_norm.is_relative_to(parent_norm)


def _same_path(first: Path, second: Path) -> bool:
    return os.path.normcase(str(first.resolve())) == os.path.normcase(str(second.resolve()))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _validate_rel_posix(rel_posix: str) -> Path:
    normalized = rel_posix.replace("\\", "/")
    path = Path(normalized)
    if (
        not normalized
        or "\x00" in normalized
        or path.is_absolute()
        or normalized.startswith("/")
        or (len(normalized) >= 2 and normalized[1] == ":")
        or ".." in path.parts
        or any(part in DEFAULT_SKIP_DIRS for part in path.parts)
    ):
        raise ValueError(f"Unsafe relative checkpoint path: {rel_posix!r}")
    return path


def _assert_no_link_components(root: Path, rel_path: Path) -> Path:
    """Verify ``root / rel_path`` has no symlink/junction components via ``lstat()``.

    Checks every ancestor component inside ``root`` as well as the leaf target itself.
    Also rejects non-directory ancestors and non-regular existing leaf targets.
    """
    current = root
    parts = rel_path.parts
    for idx, part in enumerate(parts):
        current = current / part
        is_last = idx == len(parts) - 1
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            break
        if _is_link_or_junction(current, st):
            raise ValueError(
                f"Refusing checkpoint operation through symlink/junction path component: "
                f"{rel_path.as_posix()!r}"
            )
        if not is_last and not stat.S_ISDIR(st.st_mode):
            raise ValueError(
                f"Non-directory ancestor component blocks checkpoint path: {rel_path.as_posix()!r}"
            )
        if is_last and not stat.S_ISREG(st.st_mode):
            raise ValueError(
                f"Non-regular filesystem entry occupies checkpoint target: {rel_path.as_posix()!r}"
            )

    target = root / rel_path
    if not _is_relative_to(target, root) or _same_path(target, root):
        raise ValueError(f"Unsafe checkpoint path outside root: {rel_path.as_posix()!r}")
    return target


def _atomic_write_bytes(dst_path: Path, data: bytes) -> None:
    """Write ``data`` to ``dst_path`` atomically using a sibling temp file + ``os.replace``."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dst_path.parent),
        prefix=f".{dst_path.name}.",
        suffix=".codex-tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dst_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


class CheckpointManager:
    """Manages prompt-level filesystem snapshots and safe dirty-checked restores."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        storage_dir: Path | None = None,
        max_file_bytes: int = 2_097_152,
    ) -> None:
        if max_file_bytes < 0:
            raise ValueError("max_file_bytes must be non-negative")
        self.workspace_root = workspace_root.resolve()
        if storage_dir is None:
            ws_key = hashlib.sha256(str(self.workspace_root).encode("utf-8")).hexdigest()[:16]
            self.storage_dir = (get_codex_home() / "checkpoints" / ws_key).resolve()
        else:
            self.storage_dir = storage_dir.resolve()
        self.max_file_bytes = max_file_bytes

    def _checkpoint_dir(self, checkpoint_id: str) -> Path:
        if (
            not checkpoint_id
            or "/" in checkpoint_id
            or "\\" in checkpoint_id
            or ".." in checkpoint_id
            or not _SAFE_CHECKPOINT_ID_RE.match(checkpoint_id)
        ):
            raise ValueError(f"Invalid checkpoint id: {checkpoint_id!r}")
        cp_dir = (self.storage_dir / checkpoint_id).resolve()
        if not _is_relative_to(cp_dir, self.storage_dir) or _same_path(cp_dir, self.storage_dir):
            raise ValueError(f"Checkpoint path escapes storage_dir: {checkpoint_id!r}")
        return cp_dir

    def _scan_workspace(self) -> tuple[dict[str, Path], list[str]]:
        captured: dict[str, Path] = {}
        skipped: list[str] = []

        if not self.workspace_root.exists():
            return captured, skipped

        for dirpath, dirnames, filenames in os.walk(
            self.workspace_root,
            topdown=True,
            followlinks=False,
        ):
            current_dir = Path(dirpath)
            kept_dirs: list[str] = []
            for dirname in sorted(dirnames):
                if dirname in DEFAULT_SKIP_DIRS:
                    continue
                candidate_dir = current_dir / dirname
                try:
                    dir_st = os.lstat(candidate_dir)
                except OSError:
                    skipped.append(candidate_dir.relative_to(self.workspace_root).as_posix())
                    continue
                if _is_link_or_junction(candidate_dir, dir_st) or not stat.S_ISDIR(dir_st.st_mode):
                    skipped.append(candidate_dir.relative_to(self.workspace_root).as_posix())
                    continue
                if _same_path(candidate_dir, self.storage_dir):
                    continue
                kept_dirs.append(dirname)
            dirnames[:] = kept_dirs

            for filename in sorted(filenames):
                full_path = current_dir / filename
                rel_posix = full_path.relative_to(self.workspace_root).as_posix()
                try:
                    file_st = os.lstat(full_path)
                except OSError:
                    skipped.append(rel_posix)
                    continue
                if _is_link_or_junction(full_path, file_st) or not stat.S_ISREG(file_st.st_mode):
                    skipped.append(rel_posix)
                    continue
                if file_st.st_size > self.max_file_bytes:
                    skipped.append(rel_posix)
                    continue
                captured[rel_posix] = full_path

        skipped.sort()
        return captured, skipped

    def _compute_workspace_hashes(self) -> dict[str, str]:
        captured, _ = self._scan_workspace()
        hashes: dict[str, str] = {}
        for rel_posix, path in captured.items():
            try:
                st = os.lstat(path)
                if _is_link_or_junction(path, st) or not stat.S_ISREG(st.st_mode):
                    continue
                hashes[rel_posix] = _sha256_bytes(path.read_bytes())
            except OSError:
                continue
        return hashes

    def _path_has_link_or_nonregular_entry(self, rel_posix: str) -> bool:
        """Return True if ``rel_posix`` or any workspace ancestor is a link/non-regular entry."""
        rel_path = _validate_rel_posix(rel_posix)
        current = self.workspace_root
        parts = rel_path.parts
        for idx, part in enumerate(parts):
            current = current / part
            is_last = idx == len(parts) - 1
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                return False
            except OSError:
                return True
            if _is_link_or_junction(current, st):
                return True
            if not is_last and not stat.S_ISDIR(st.st_mode):
                return True
            if is_last and not stat.S_ISREG(st.st_mode):
                return True
        return False

    def _load_manifest(self, checkpoint_id: str) -> CheckpointRecord:
        cp_dir = self._checkpoint_dir(checkpoint_id)
        manifest_path = cp_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Checkpoint not found: {checkpoint_id}")
        raw: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
        file_hashes_raw = raw.get("file_hashes", {})
        skipped_raw = raw.get("skipped_paths", [])
        return CheckpointRecord(
            id=str(raw["id"]),
            label=str(raw.get("label", "")),
            created_at=datetime.fromisoformat(str(raw["created_at"])),
            file_hashes={str(k): str(v) for k, v in file_hashes_raw.items()},
            skipped_paths=[str(p) for p in skipped_raw],
        )

    def create_checkpoint(self, label: str = "") -> CheckpointRecord:
        """Snapshot workspace files into storage_dir and persist manifest.json."""
        stamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S%f")
        checkpoint_id = f"cp-{stamp}-{uuid.uuid4().hex[:8]}"
        cp_dir = self._checkpoint_dir(checkpoint_id)
        files_dir = cp_dir / "files"
        files_dir.mkdir(parents=True, exist_ok=True)

        captured, skipped_paths = self._scan_workspace()
        file_hashes: dict[str, str] = {}

        for rel_posix, src_path in captured.items():
            try:
                st = os.lstat(src_path)
                if _is_link_or_junction(src_path, st) or not stat.S_ISREG(st.st_mode):
                    skipped_paths.append(rel_posix)
                    continue
                data = src_path.read_bytes()
            except OSError:
                skipped_paths.append(rel_posix)
                continue
            file_hashes[rel_posix] = _sha256_bytes(data)
            rel_path = _validate_rel_posix(rel_posix)
            dest_path = (files_dir / rel_path).resolve()
            if not _is_relative_to(dest_path, files_dir):
                raise ValueError(f"Snapshot destination escapes files_dir: {rel_posix!r}")
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(data)

        skipped_paths.sort()
        created_at = datetime.now(UTC)
        manifest_payload = {
            "id": checkpoint_id,
            "label": label,
            "created_at": created_at.isoformat(),
            "file_hashes": file_hashes,
            "skipped_paths": skipped_paths,
        }
        (cp_dir / "manifest.json").write_text(
            json.dumps(manifest_payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        return CheckpointRecord(
            id=checkpoint_id,
            label=label,
            created_at=created_at,
            file_hashes=file_hashes,
            skipped_paths=skipped_paths,
        )

    def record_agent_state(self, checkpoint_id: str) -> None:
        """Record expected post-agent file hashes so manual edits are detected on restore."""
        cp_dir = self._checkpoint_dir(checkpoint_id)
        manifest_path = cp_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Checkpoint not found: {checkpoint_id}")

        current_hashes = self._compute_workspace_hashes()
        payload = {
            "checkpoint_id": checkpoint_id,
            "recorded_at": datetime.now(UTC).isoformat(),
            "file_hashes": current_hashes,
        }
        (cp_dir / "expected_hashes.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def restore_checkpoint(
        self,
        checkpoint_id: str,
        *,
        force: bool = False,
    ) -> RestoreResult:
        """Restore workspace files to the snapshot, protecting against unexpected manual edits."""
        record = self._load_manifest(checkpoint_id)
        cp_dir = self._checkpoint_dir(checkpoint_id)
        files_dir = cp_dir / "files"
        expected_path = cp_dir / "expected_hashes.json"

        current_hashes = self._compute_workspace_hashes()

        if not force:
            if expected_path.is_file():
                expected_raw: dict[str, Any] = json.loads(expected_path.read_text(encoding="utf-8"))
                expected_hashes = {
                    str(k): str(v) for k, v in expected_raw.get("file_hashes", {}).items()
                }
            else:
                expected_hashes = record.file_hashes

            all_paths = set(expected_hashes) | set(current_hashes) | set(record.file_hashes)
            modified_set: set[str] = set()
            for rel_posix in all_paths:
                if current_hashes.get(rel_posix) != expected_hashes.get(rel_posix):
                    modified_set.add(rel_posix)
                elif self._path_has_link_or_nonregular_entry(rel_posix):
                    # Detect symlinks/junctions or non-regular entries occupying a snapshotted
                    # or expected path (even when the agent had deleted it).
                    modified_set.add(rel_posix)
            if modified_set:
                raise DirtyWorkspaceError(sorted(modified_set))

        # ------------------------------------------------------------------
        # Preflight phase: validate EVERY destination path, symlink/junction
        # absence, payload existence, and payload SHA-256 BEFORE any mutation.
        # ------------------------------------------------------------------
        delete_plan: list[tuple[str, Path]] = []
        for rel_posix in sorted(current_hashes):
            if rel_posix not in record.file_hashes:
                rel_path = _validate_rel_posix(rel_posix)
                target = _assert_no_link_components(self.workspace_root, rel_path)
                delete_plan.append((rel_posix, target))

        restore_plan: list[tuple[str, Path, bytes]] = []
        for rel_posix, expected_digest in sorted(record.file_hashes.items()):
            rel_path = _validate_rel_posix(rel_posix)
            dst_path = _assert_no_link_components(self.workspace_root, rel_path)
            src_path = _assert_no_link_components(files_dir, rel_path)

            try:
                src_st = os.lstat(src_path)
            except FileNotFoundError as exc:
                raise FileNotFoundError(f"Missing checkpoint file payload: {rel_posix}") from exc
            if _is_link_or_junction(src_path, src_st) or not stat.S_ISREG(src_st.st_mode):
                raise FileNotFoundError(f"Missing checkpoint file payload: {rel_posix}")

            blob_bytes = src_path.read_bytes()
            actual_digest = _sha256_bytes(blob_bytes)
            if not hmac.compare_digest(actual_digest, expected_digest):
                raise ValueError(
                    f"Checkpoint payload SHA-256 mismatch for {rel_posix!r}: "
                    f"expected {expected_digest}, got {actual_digest}"
                )

            if current_hashes.get(rel_posix) == expected_digest:
                continue
            restore_plan.append((rel_posix, dst_path, blob_bytes))

        # ------------------------------------------------------------------
        # Transactional execution phase: backup original workspace state,
        # perform atomic replacements, and roll back completely on error.
        # ------------------------------------------------------------------
        with tempfile.TemporaryDirectory(
            prefix=".restore_backup_",
            dir=str(self.storage_dir),
        ) as backup_root_str:
            backup_root = Path(backup_root_str)
            backups: dict[Path, Path | None] = {}
            bak_idx = 0

            for _rel_posix, target in delete_plan:
                try:
                    st = os.lstat(target)
                except FileNotFoundError:
                    backups[target] = None
                    continue
                if _is_link_or_junction(target, st) or not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing to delete non-regular path: {target}")
                bpath = backup_root / f"bak_{bak_idx}"
                bak_idx += 1
                bpath.write_bytes(target.read_bytes())
                backups[target] = bpath

            for _rel_posix, dst_path, _data in restore_plan:
                if dst_path in backups:
                    continue
                try:
                    st = os.lstat(dst_path)
                except FileNotFoundError:
                    backups[dst_path] = None
                    continue
                if _is_link_or_junction(dst_path, st) or not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing to overwrite non-regular path: {dst_path}")
                bpath = backup_root / f"bak_{bak_idx}"
                bak_idx += 1
                bpath.write_bytes(dst_path.read_bytes())
                backups[dst_path] = bpath

            mutated_targets: list[Path] = []
            created_dirs: list[Path] = []
            deleted_files: list[str] = []
            restored_files: list[str] = []

            try:
                for rel_posix, target in delete_plan:
                    try:
                        st = os.lstat(target)
                    except FileNotFoundError:
                        continue
                    if _is_link_or_junction(target, st) or not stat.S_ISREG(st.st_mode):
                        raise ValueError(f"Refusing to delete non-regular path: {target}")
                    mutated_targets.append(target)
                    target.unlink()
                    deleted_files.append(rel_posix)

                for rel_posix, dst_path, blob_bytes in restore_plan:
                    missing_parents: list[Path] = []
                    cur = dst_path.parent
                    while (
                        not cur.exists()
                        and _is_relative_to(cur, self.workspace_root)
                        and not _same_path(cur, self.workspace_root)
                    ):
                        missing_parents.append(cur)
                        cur = cur.parent
                    for parent_dir in reversed(missing_parents):
                        parent_dir.mkdir(exist_ok=True)
                        created_dirs.append(parent_dir)

                    mutated_targets.append(dst_path)
                    _atomic_write_bytes(dst_path, blob_bytes)
                    restored_files.append(rel_posix)
            except BaseException:
                # Roll back every mutation in reverse order to leave workspace intact.
                seen_rollback: set[Path] = set()
                for target in reversed(mutated_targets):
                    if target in seen_rollback:
                        continue
                    seen_rollback.add(target)
                    rollback_backup: Path | None = backups.get(target)
                    if rollback_backup is None:
                        with contextlib.suppress(OSError):
                            os.lstat(target)
                            target.unlink()
                    else:
                        orig_bytes = rollback_backup.read_bytes()
                        with contextlib.suppress(OSError):
                            target.parent.mkdir(parents=True, exist_ok=True)
                            try:
                                _atomic_write_bytes(target, orig_bytes)
                            except OSError:
                                if not target.is_symlink():
                                    target.write_bytes(orig_bytes)
                for created_dir in reversed(created_dirs):
                    with contextlib.suppress(OSError):
                        created_dir.rmdir()
                raise

            # Prune empty parent directories only after every restore operation succeeded.
            for _rel_posix, target in delete_plan:
                self._prune_empty_parents(target.parent)

        if expected_path.exists():
            expected_path.unlink(missing_ok=True)

        return RestoreResult(
            checkpoint_id=record.id,
            restored_files=restored_files,
            deleted_files=deleted_files,
        )

    def _prune_empty_parents(self, directory: Path) -> None:
        current = directory.resolve()
        while not _same_path(current, self.workspace_root) and _is_relative_to(
            current, self.workspace_root
        ):
            if current.name in DEFAULT_SKIP_DIRS:
                break
            try:
                current.rmdir()
            except OSError:
                break
            current = current.parent

    def list_checkpoints(self) -> list[CheckpointRecord]:
        """List all persisted filesystem checkpoints ordered oldest to newest."""
        if not self.storage_dir.is_dir():
            return []

        records: list[CheckpointRecord] = []
        for entry in self.storage_dir.iterdir():
            if not entry.is_dir():
                continue
            manifest_path = entry / "manifest.json"
            if not manifest_path.is_file():
                continue
            try:
                records.append(self._load_manifest(entry.name))
            except (OSError, ValueError, KeyError, json.JSONDecodeError):
                continue

        records.sort(key=lambda rec: (rec.created_at, rec.id))
        return records
