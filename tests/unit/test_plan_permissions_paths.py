"""Unit tests for Wave B1: readable_roots, PathGuard, tools, and user-config path grants."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from codex_core.config_loader import (
    grant_permission_path,
    list_permission_paths,
    load_config,
    revoke_permission_path,
    save_project_trust,
    save_user_config,
)
from codex_core.permissions import resolve_permission_profile, validate_grantable_path
from codex_core.security import PathGuard, PathSecurityError
from codex_core.tools import (
    ApplyPatchTool,
    GrepSearchTool,
    ListDirTool,
    ReadFileTool,
    WriteFileTool,
)
from codex_protocol import CodexConfig, PermissionProfile, ProjectTrustLevel, SandboxMode


def test_validate_grantable_path_accepts_existing_and_rejects_unsafe(tmp_path: Path) -> None:
    valid_dir = tmp_path / "shared_docs"
    valid_dir.mkdir()
    assert validate_grantable_path(valid_dir) == valid_dir.resolve()

    # Nonexistent path rejected.
    with pytest.raises(ValueError, match="does not exist"):
        validate_grantable_path(tmp_path / "does_not_exist")

    # Empty / UNC rejected.
    with pytest.raises(ValueError, match="non-empty"):
        validate_grantable_path("   ")
    with pytest.raises(ValueError, match="UNC"):
        validate_grantable_path(r"\\server\share\dir")

    # Filesystem root rejected.
    fs_root = Path(tmp_path.anchor)
    with pytest.raises(ValueError, match="filesystem root"):
        validate_grantable_path(fs_root)
    if sys.platform != "win32":
        with pytest.raises(ValueError, match="filesystem root"):
            validate_grantable_path("/")
    else:
        with pytest.raises(ValueError, match="filesystem root"):
            validate_grantable_path("C:\\")

    # Sensitive credential directories rejected even if they exist.
    for sensitive in (".ssh", ".aws", ".gnupg"):
        sens_dir = tmp_path / sensitive
        sens_dir.mkdir()
        with pytest.raises(ValueError, match="sensitive credential directory"):
            validate_grantable_path(sens_dir)
        nested = sens_dir / "keys"
        nested.mkdir()
        with pytest.raises(ValueError, match="sensitive credential directory"):
            validate_grantable_path(nested)


def test_grant_and_revoke_permission_path_persist_and_reload(tmp_path: Path) -> None:
    home = tmp_path / "codex_home"
    home.mkdir()
    config_path = home / "config.toml"
    config_path.write_text('model = "custom-model"\nui_language = "ru"\n', encoding="utf-8")

    ro_dir = tmp_path / "ext_ro"
    rw_dir = tmp_path / "ext_rw"
    ro_dir.mkdir()
    rw_dir.mkdir()

    # Grant ro and rw globally; verify deduplication and unrelated key preservation.
    cfg1, canon_ro = grant_permission_path(ro_dir, access="ro", config_path=config_path)
    assert canon_ro == ro_dir.resolve()
    assert cfg1.sandbox_extra_readable_roots == [str(canon_ro)]
    assert cfg1.model == "custom-model"
    assert cfg1.ui_language == "ru"

    # Re-granting same path is idempotent (no duplicate).
    cfg1_dup, _ = grant_permission_path(ro_dir, access="ro", config_path=config_path)
    assert cfg1_dup.sandbox_extra_readable_roots == [str(canon_ro)]

    cfg2, canon_rw = grant_permission_path(rw_dir, access="rw", config_path=config_path)
    assert canon_rw == rw_dir.resolve()
    assert cfg2.sandbox_extra_readable_roots == [str(canon_ro)]
    assert cfg2.sandbox_extra_writable_roots == [str(canon_rw)]

    # Survives full load_config reload and list_permission_paths.
    loaded = load_config(cwd=tmp_path, home=home)
    assert loaded.config.model == "custom-model"
    assert loaded.config.ui_language == "ru"
    assert loaded.config.sandbox_extra_readable_roots == [str(canon_ro)]
    assert loaded.config.sandbox_extra_writable_roots == [str(canon_rw)]
    listed_ro, listed_rw = list_permission_paths(config_path=config_path)
    assert listed_ro == [str(canon_ro)]
    assert listed_rw == [str(canon_rw)]

    # Revoke with altered casing on Windows (or canonical match on POSIX).
    revoke_input = str(canon_ro).swapcase() if sys.platform == "win32" else str(canon_ro)
    cfg3, removed, revoked_canon = revoke_permission_path(
        revoke_input,
        access="ro",
        config_path=config_path,
    )
    assert removed is True
    assert os.path.normcase(str(revoked_canon)) == os.path.normcase(str(canon_ro))
    assert cfg3.sandbox_extra_readable_roots == []
    assert cfg3.sandbox_extra_writable_roots == [str(canon_rw)]

    # Revoking again reports removed=False.
    cfg4, removed_again, _ = revoke_permission_path(
        ro_dir,
        access="all",
        config_path=config_path,
    )
    assert removed_again is False
    assert cfg4.sandbox_extra_writable_roots == [str(canon_rw)]

    # Revoke rw with access="all".
    cfg5, removed_rw, _ = revoke_permission_path(
        rw_dir,
        access="all",
        config_path=config_path,
    )
    assert removed_rw is True
    assert cfg5.sandbox_extra_writable_roots == []

    # Unrelated keys remain intact after all mutations.
    reloaded = load_config(cwd=tmp_path, home=home)
    assert reloaded.config.model == "custom-model"
    assert reloaded.config.ui_language == "ru"


def test_grant_and_revoke_custom_profile_and_reject_builtins(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    ext_dir = tmp_path / "data"
    ext_dir.mkdir()

    for builtin in (":read-only", ":workspace", ":danger-full-access"):
        with pytest.raises(ValueError, match="Cannot modify built-in"):
            grant_permission_path(ext_dir, access="ro", profile=builtin, config_path=config_path)
        with pytest.raises(ValueError, match="Cannot modify built-in"):
            revoke_permission_path(ext_dir, profile=builtin, config_path=config_path)

    cfg, canon = grant_permission_path(
        ext_dir,
        access="ro",
        profile="research",
        config_path=config_path,
    )
    assert "research" in cfg.permissions
    assert cfg.permissions["research"].extends == ":workspace"
    assert cfg.permissions["research"].readable_roots == [str(canon)]
    assert list_permission_paths(profile="research", config_path=config_path) == ([str(canon)], [])

    cfg_after, removed, _ = revoke_permission_path(
        ext_dir,
        access="ro",
        profile="research",
        config_path=config_path,
    )
    assert removed is True
    assert cfg_after.permissions["research"].readable_roots == []


def test_save_user_config_roundtrips_permission_and_retention_fields(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ext_ro = tmp_path / "ro_root"
    ext_rw = tmp_path / "rw_root"
    ext_ro.mkdir()
    ext_rw.mkdir()

    original = CodexConfig(
        sandbox_extra_readable_roots=[str(ext_ro.resolve())],
        sandbox_extra_writable_roots=[str(ext_rw.resolve())],
        session_retention_days=30,
        max_retained_sessions=500,
        retention_archived_only=True,
        default_permissions="analyst",
        permissions={
            "analyst": PermissionProfile(
                name="analyst",
                extends=":workspace",
                description="Custom analyst profile",
                readable_roots=[str(ext_ro.resolve())],
                writable_roots=[str(ext_rw.resolve())],
            )
        },
    )
    save_user_config(original, home=home)

    loaded = load_config(cwd=tmp_path, home=home).config
    assert loaded.sandbox_extra_readable_roots == [str(ext_ro.resolve())]
    assert loaded.sandbox_extra_writable_roots == [str(ext_rw.resolve())]
    assert loaded.session_retention_days == 30
    assert loaded.max_retained_sessions == 500
    assert loaded.retention_archived_only is True
    assert loaded.default_permissions == "analyst"
    assert loaded.permissions["analyst"].readable_roots == [str(ext_ro.resolve())]
    assert loaded.permissions["analyst"].writable_roots == [str(ext_rw.resolve())]


def test_project_config_cannot_set_protected_roots_or_retention_keys(tmp_path: Path) -> None:
    home = tmp_path / "home"
    project = tmp_path / "repo"
    (project / ".git").mkdir(parents=True)
    (project / ".codex").mkdir(parents=True)
    save_project_trust(project, ProjectTrustLevel.TRUSTED, home=home)

    evil_dir = tmp_path / "evil_outside"
    evil_dir.mkdir()
    escaped_path = str(evil_dir.resolve()).replace("\\", "\\\\")
    (project / ".codex" / "config.toml").write_text(
        f'sandbox_extra_readable_roots = ["{escaped_path}"]\n'
        f'sandbox_extra_writable_roots = ["{escaped_path}"]\n'
        "session_retention_days = 1\n"
        "max_retained_sessions = 1\n"
        "retention_archived_only = true\n"
        'model = "project-model"\n',
        encoding="utf-8",
    )

    result = load_config(cwd=project, home=home)
    assert result.trusted is True
    assert result.config.model == "project-model"
    assert result.config.sandbox_extra_readable_roots == []
    assert result.config.sandbox_extra_writable_roots == []
    assert result.config.session_retention_days is None
    assert result.config.max_retained_sessions is None
    assert result.config.retention_archived_only is False

    joined_warnings = "\n".join(result.warnings)
    for key in (
        "sandbox_extra_readable_roots",
        "sandbox_extra_writable_roots",
        "session_retention_days",
        "max_retained_sessions",
        "retention_archived_only",
    ):
        assert key in joined_warnings


async def test_tools_enforce_granted_ro_external_dir_and_revocation(tmp_path: Path) -> None:
    home = tmp_path / "home"
    config_path = home / "config.toml"
    workspace = tmp_path / "ws"
    workspace.mkdir()

    external = tmp_path / "external_docs"
    external.mkdir()
    doc_file = external / "guide.txt"
    doc_file.write_text("hello from external docs\n", encoding="utf-8")
    env_file = external / ".env"
    env_file.write_text("SECRET_TOKEN=nope\n", encoding="utf-8")

    # Before granting: ReadFileTool is blocked.
    base_cfg = load_config(cwd=workspace, home=home).config
    res_before = await ReadFileTool(config=base_cfg).execute({"path": str(doc_file)}, cwd=workspace)
    assert res_before.is_error is True

    # Grant external dir as read-only.
    granted_cfg, _ = grant_permission_path(external, access="ro", config_path=config_path)

    # ReadFileTool, ListDirTool, GrepSearchTool succeed on granted ro dir.
    read_res = await ReadFileTool(config=granted_cfg).execute(
        {"path": str(doc_file)},
        cwd=workspace,
    )
    assert read_res.is_error is False
    assert "hello from external docs" in read_res.output

    list_res = await ListDirTool(config=granted_cfg).execute({"path": str(external)}, cwd=workspace)
    assert list_res.is_error is False
    assert "guide.txt" in list_res.output

    grep_res = await GrepSearchTool(config=granted_cfg).execute(
        {"pattern": "external docs", "path": str(external)},
        cwd=workspace,
    )
    assert grep_res.is_error is False
    assert "hello from external docs" in grep_res.output

    # denied_globs (.env) is still enforced inside granted external dir!
    env_res = await ReadFileTool(config=granted_cfg).execute({"path": str(env_file)}, cwd=workspace)
    assert env_res.is_error is True

    # WriteFileTool and ApplyPatchTool are STRICTLY BLOCKED on ro external dir!
    write_res = await WriteFileTool(config=granted_cfg).execute(
        {"path": str(external / "new.txt"), "content": "forbidden"},
        cwd=workspace,
    )
    assert write_res.is_error is True
    assert not (external / "new.txt").exists()

    patch_res = await ApplyPatchTool(config=granted_cfg).execute(
        {"path": str(doc_file), "old_text": "hello", "new_text": "hacked"},
        cwd=workspace,
    )
    assert patch_res.is_error is True
    assert doc_file.read_text(encoding="utf-8") == "hello from external docs\n"

    # After revoke_permission_path, ReadFileTool is blocked again!
    revoked_cfg, removed, _ = revoke_permission_path(external, config_path=config_path)
    assert removed is True
    res_after = await ReadFileTool(config=revoked_cfg).execute(
        {"path": str(doc_file)},
        cwd=workspace,
    )
    assert res_after.is_error is True


async def test_readonly_profile_ignores_extra_writable_roots_for_writes(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    ext_rw = tmp_path / "ext_rw"
    ext_rw.mkdir()
    target = ext_rw / "note.txt"
    target.write_text("original\n", encoding="utf-8")

    # Under :workspace, extra writable root IS writable.
    ws_cfg = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        sandbox_extra_writable_roots=[str(ext_rw.resolve())],
    )
    ws_profile = resolve_permission_profile(ws_cfg, workspace_root=workspace)
    assert str(ext_rw.resolve()) in ws_profile.writable_roots
    ws_write = await WriteFileTool(config=ws_cfg).execute(
        {"path": str(ext_rw / "allowed.txt"), "content": "ok\n"},
        cwd=workspace,
    )
    assert ws_write.is_error is False
    assert (ext_rw / "allowed.txt").read_text(encoding="utf-8") == "ok\n"

    # Under :read-only (both sandbox_mode=READ_ONLY and default_permissions=":read-only"),
    # writable_roots MUST stay empty and writes MUST be rejected.
    for ro_cfg in (
        CodexConfig(
            sandbox_mode=SandboxMode.READ_ONLY,
            sandbox_extra_writable_roots=[str(ext_rw.resolve())],
        ),
        CodexConfig(
            default_permissions=":read-only",
            sandbox_extra_writable_roots=[str(ext_rw.resolve())],
        ),
    ):
        ro_profile = resolve_permission_profile(ro_cfg, workspace_root=workspace)
        assert ro_profile.writable_roots == []

        write_res = await WriteFileTool(config=ro_cfg).execute(
            {"path": str(ext_rw / "blocked.txt"), "content": "nope\n"},
            cwd=workspace,
        )
        assert write_res.is_error is True
        assert not (ext_rw / "blocked.txt").exists()


def test_resolve_permission_profile_inherits_and_dedupes_readable_roots(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    dir_a = str((tmp_path / "a").resolve())
    dir_b = str((tmp_path / "b").resolve())
    dir_c = str((tmp_path / "c").resolve())

    cfg = CodexConfig(
        default_permissions="child",
        sandbox_extra_readable_roots=[dir_b, dir_c],
        permissions={
            "parent": PermissionProfile(
                name="parent",
                extends=":workspace",
                readable_roots=[dir_a, dir_b],
            ),
            "child": PermissionProfile(
                name="child",
                extends="parent",
                readable_roots=[dir_b],
            ),
        },
    )
    resolved = resolve_permission_profile(cfg, workspace_root=ws)
    assert resolved.readable_roots == [dir_a, dir_b, dir_c]
    assert resolved.writable_roots == [str(ws.resolve())]


def test_path_guard_symlink_inside_readable_root_cannot_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    ext_ro = tmp_path / "ext_ro"
    ext_ro.mkdir()
    secret = tmp_path / "outside_secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")

    escape_link = ext_ro / "escape.txt"
    try:
        os.symlink(secret, escape_link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS/privileges do not permit symlink creation: {exc}")

    guard = PathGuard(workspace, readable_roots=[ext_ro])
    with pytest.raises(PathSecurityError):
        guard.resolve_checked(escape_link, write=False)
