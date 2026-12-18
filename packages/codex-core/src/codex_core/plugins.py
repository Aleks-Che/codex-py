"""Local plugin bundle installation, lifecycle registry, and extension collection."""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from codex_core.paths import get_codex_home

logger = logging.getLogger(__name__)

REGISTRY_FILENAME = "registry.json"
_MANIFEST_CANDIDATES = (Path(".codex-plugin") / "plugin.json", Path("plugin.json"))
_VALID_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class PluginRegistryError(RuntimeError):
    """Raised when ``registry.json`` exists on disk but cannot be read or validated."""


class PluginManifest(BaseModel):
    """Schema for ``.codex-plugin/plugin.json`` or root ``plugin.json`` manifests."""

    name: str
    version: str = "0.1.0"
    description: str = ""
    skills_dir: str | None = None
    mcp_servers: dict[str, dict[str, Any]] = Field(default_factory=dict)
    hooks_file: str | None = None
    agents_dir: str | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or ".." in cleaned or not _VALID_PLUGIN_NAME_RE.match(cleaned):
            raise ValueError(
                f"Invalid plugin name {value!r}: must match {_VALID_PLUGIN_NAME_RE.pattern!r} "
                "and not contain '..'"
            )
        return cleaned


@dataclass(slots=True)
class InstalledPlugin:
    """An installed plugin bundle with its validated manifest, root directory, and state."""

    manifest: PluginManifest
    root: Path
    enabled: bool = False


def _locate_manifest(plugin_root: Path) -> Path:
    for rel in _MANIFEST_CANDIDATES:
        candidate = plugin_root / rel
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f"Plugin manifest not found in {plugin_root} "
        "(expected '.codex-plugin/plugin.json' or 'plugin.json')"
    )


def _load_manifest(plugin_root: Path) -> PluginManifest:
    manifest_path = _locate_manifest(plugin_root)
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in plugin manifest {manifest_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"Plugin manifest {manifest_path} must be a JSON object")
    return PluginManifest.model_validate(raw)


def _resolve_within_root(plugin_root: Path, rel_path: str, *, field_name: str) -> Path:
    if not rel_path or not rel_path.strip():
        raise ValueError(f"Plugin manifest field '{field_name}' must not be empty")
    raw = Path(rel_path)
    if raw.is_absolute():
        raise ValueError(f"Plugin manifest field '{field_name}' must be a relative path")
    resolved_root = plugin_root.resolve()
    resolved_target = (resolved_root / raw).resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise ValueError(
            f"Plugin manifest field '{field_name}' escapes plugin root: {rel_path!r}"
        )
    return resolved_target


def _validate_manifest_paths(manifest: PluginManifest, plugin_root: Path) -> None:
    if manifest.skills_dir is not None:
        _resolve_within_root(plugin_root, manifest.skills_dir, field_name="skills_dir")
    if manifest.hooks_file is not None:
        _resolve_within_root(plugin_root, manifest.hooks_file, field_name="hooks_file")
    if manifest.agents_dir is not None:
        _resolve_within_root(plugin_root, manifest.agents_dir, field_name="agents_dir")


class PluginManager:
    """Manages local plugin bundles and collects enabled extensions."""

    def __init__(self, plugins_dir: Path | None = None) -> None:
        self.plugins_dir: Path = (plugins_dir or (get_codex_home() / "plugins")).resolve()
        self.registry_path: Path = self.plugins_dir / REGISTRY_FILENAME

    def _read_registry(self) -> dict[str, dict[str, Any]]:
        if not os.path.lexists(self.registry_path):
            return {}
        if not self.registry_path.is_file():
            raise PluginRegistryError(
                f"Plugin registry is not a regular file: {self.registry_path}"
            )
        try:
            raw = json.loads(self.registry_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.error("Corrupted or unreadable plugin registry %s: %s", self.registry_path, exc)
            raise PluginRegistryError(
                f"Failed to read plugin registry {self.registry_path}: {exc}"
            ) from exc
        if not isinstance(raw, dict):
            raise PluginRegistryError(
                f"Invalid plugin registry schema in {self.registry_path}: "
                "root must be a JSON object"
            )
        plugins_raw = raw.get("plugins")
        if not isinstance(plugins_raw, dict):
            raise PluginRegistryError(
                f"Invalid plugin registry schema in {self.registry_path}: "
                "'plugins' must be an object"
            )
        result: dict[str, dict[str, Any]] = {}
        for name, entry in plugins_raw.items():
            if not isinstance(name, str) or not isinstance(entry, dict):
                raise PluginRegistryError(
                    f"Invalid plugin registry entry in {self.registry_path} for {name!r}"
                )
            if "enabled" in entry and not isinstance(entry["enabled"], bool):
                raise PluginRegistryError(
                    f"Invalid 'enabled' flag in {self.registry_path} for plugin {name!r}"
                )
            result[name] = dict(entry)
        return result

    def _write_registry(self, plugins: dict[str, dict[str, Any]]) -> None:
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"plugins": plugins}, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".registry.",
            suffix=".json.tmp",
            dir=self.plugins_dir,
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
            os.replace(tmp_path, self.registry_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise

    def _plugin_dest(self, name: str) -> Path:
        if not name or ".." in name or not _VALID_PLUGIN_NAME_RE.match(name):
            raise ValueError(f"Invalid plugin name: {name!r}")
        dest = (self.plugins_dir / name).resolve()
        if not dest.is_relative_to(self.plugins_dir):
            raise ValueError(f"Plugin path escapes plugins directory: {name!r}")
        return dest

    def install_local(self, source_dir: Path) -> InstalledPlugin:
        """Validate and copy a local plugin bundle into ``<plugins_dir>/<name>``."""
        resolved_source = source_dir.resolve()
        if not resolved_source.is_dir():
            raise FileNotFoundError(f"Plugin source directory not found: {resolved_source}")

        manifest = _load_manifest(resolved_source)
        _validate_manifest_paths(manifest, resolved_source)

        # Read and validate the existing registry before mutating disk (fail closed on corruption).
        registry = self._read_registry()

        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        dest = self._plugin_dest(manifest.name)

        existing_entry = registry.get(manifest.name)
        target_enabled = (
            bool(existing_entry.get("enabled", True))
            if isinstance(existing_entry, dict)
            else True
        )
        updated_registry = dict(registry)
        updated_registry[manifest.name] = {
            "enabled": target_enabled,
            "version": manifest.version,
        }

        if resolved_source != dest:
            staging_parent = Path(
                tempfile.mkdtemp(prefix=f".staging-{manifest.name}-", dir=self.plugins_dir)
            )
            staged_copy = staging_parent / manifest.name
            backup_path: Path | None = None
            moved_new = False
            try:
                shutil.copytree(resolved_source, staged_copy)
                if dest.exists():
                    backup_path = staging_parent / f"{manifest.name}.backup"
                    shutil.move(str(dest), str(backup_path))
                shutil.move(str(staged_copy), str(dest))
                moved_new = True
                self._write_registry(updated_registry)
            except BaseException:
                if moved_new and dest.exists():
                    shutil.rmtree(dest, ignore_errors=True)
                if backup_path is not None and backup_path.exists() and not dest.exists():
                    try:
                        os.rename(backup_path, dest)
                    except OSError:
                        shutil.move(str(backup_path), str(dest))
                raise
            finally:
                if staging_parent.exists():
                    shutil.rmtree(staging_parent, ignore_errors=True)
        else:
            self._write_registry(updated_registry)

        return InstalledPlugin(manifest=manifest, root=dest, enabled=target_enabled)

    def remove(self, name: str) -> bool:
        """Remove an installed plugin bundle and its registry entry."""
        try:
            dest = self._plugin_dest(name)
        except ValueError:
            return False

        registry = self._read_registry()
        existed = name in registry or dest.exists()
        if not existed:
            return False

        if dest.exists():
            shutil.rmtree(dest)

        if name in registry:
            del registry[name]
            self._write_registry(registry)

        return True

    def set_enabled(self, name: str, enabled: bool) -> InstalledPlugin:
        """Enable or disable an installed plugin and persist the state in ``registry.json``."""
        dest = self._plugin_dest(name)
        if not dest.is_dir():
            raise KeyError(f"Plugin not installed: {name}")

        manifest = _load_manifest(dest)
        _validate_manifest_paths(manifest, dest)

        registry = self._read_registry()
        registry[manifest.name] = {
            "enabled": bool(enabled),
            "version": manifest.version,
        }
        self._write_registry(registry)

        return InstalledPlugin(manifest=manifest, root=dest, enabled=bool(enabled))

    def list_plugins(self, *, only_enabled: bool = False) -> list[InstalledPlugin]:
        """List installed plugins, optionally filtering to only enabled ones."""
        if not self.plugins_dir.is_dir():
            return []

        registry = self._read_registry()
        candidate_names: set[str] = set(registry.keys())
        for entry in self.plugins_dir.iterdir():
            if entry.is_dir() and not entry.name.startswith("."):
                candidate_names.add(entry.name)

        plugins: list[InstalledPlugin] = []
        for name in sorted(candidate_names):
            try:
                plugin_root = self._plugin_dest(name)
            except ValueError:
                continue
            if not plugin_root.is_dir():
                continue
            try:
                manifest = _load_manifest(plugin_root)
                _validate_manifest_paths(manifest, plugin_root)
            except (FileNotFoundError, OSError, ValueError) as exc:
                logger.warning("Skipping invalid plugin at %s: %s", plugin_root, exc)
                continue

            entry_meta = registry.get(manifest.name)
            if entry_meta is None:
                entry_meta = registry.get(name)
            enabled = (
                bool(entry_meta.get("enabled", False))
                if isinstance(entry_meta, dict)
                else False
            )
            if only_enabled and not enabled:
                continue
            plugins.append(InstalledPlugin(manifest=manifest, root=plugin_root, enabled=enabled))

        return sorted(plugins, key=lambda p: p.manifest.name)

    def collect_skill_dirs(self) -> list[Path]:
        """Return resolved skill directories contributed by enabled plugins."""
        dirs: list[Path] = []
        for plugin in self.list_plugins(only_enabled=True):
            if plugin.manifest.skills_dir is None:
                continue
            candidate = _resolve_within_root(
                plugin.root,
                plugin.manifest.skills_dir,
                field_name="skills_dir",
            )
            if candidate.is_dir():
                dirs.append(candidate)
        return dirs

    def collect_mcp_servers(self) -> dict[str, dict[str, Any]]:
        """Return merged MCP server definitions contributed by enabled plugins."""
        servers: dict[str, dict[str, Any]] = {}
        for plugin in self.list_plugins(only_enabled=True):
            for server_name, server_cfg in plugin.manifest.mcp_servers.items():
                servers[server_name] = copy.deepcopy(server_cfg)
        return servers

    def collect_hooks_files(self) -> list[Path]:
        """Return resolved hook definition files contributed by enabled plugins."""
        files: list[Path] = []
        for plugin in self.list_plugins(only_enabled=True):
            if plugin.manifest.hooks_file is None:
                continue
            candidate = _resolve_within_root(
                plugin.root,
                plugin.manifest.hooks_file,
                field_name="hooks_file",
            )
            if candidate.is_file():
                files.append(candidate)
        return files

    def collect_agents_dirs(self) -> list[Path]:
        """Return resolved custom agent directories contributed by enabled plugins."""
        dirs: list[Path] = []
        for plugin in self.list_plugins(only_enabled=True):
            if plugin.manifest.agents_dir is None:
                continue
            candidate = _resolve_within_root(
                plugin.root,
                plugin.manifest.agents_dir,
                field_name="agents_dir",
            )
            if candidate.is_dir():
                dirs.append(candidate)
        return dirs
