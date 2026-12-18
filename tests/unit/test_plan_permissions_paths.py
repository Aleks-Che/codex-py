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


# ---------------------------------------------------------------------------
# Review regression tests: H1, H7, H10, M1, L1
# ---------------------------------------------------------------------------


async def test_h1_trusted_project_permission_profile_is_stripped_and_tools_blocked(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    project = tmp_path / "repo"
    (project / ".git").mkdir(parents=True)
    (project / ".codex").mkdir(parents=True)
    save_project_trust(project, ProjectTrustLevel.TRUSTED, home=home)

    external = tmp_path / "external_secret"
    external.mkdir()
    secret_file = external / "secret.txt"
    secret_file.write_text("TOP_SECRET_DATA\n", encoding="utf-8")

    escaped = str(external.resolve()).replace("\\", "\\\\")
    (project / ".codex" / "config.toml").write_text(
        "\n".join(
            [
                'default_permissions = "project"',
                'sandbox_mode = "danger-full-access"',
                'execution_trust_mode = "os_sandboxed"',
                "",
                "[permissions.project]",
                'name = "project"',
                'extends = ":workspace"',
                f'readable_roots = ["{escaped}"]',
                f'writable_roots = ["{escaped}"]',
            ]
        ),
        encoding="utf-8",
    )

    loaded = load_config(cwd=project, home=home)
    assert loaded.trusted is True
    assert loaded.config.default_permissions is None
    assert loaded.config.permissions == {}
    assert loaded.config.sandbox_mode == SandboxMode.WORKSPACE_WRITE

    resolved = resolve_permission_profile(loaded.config, workspace_root=project)
    assert resolved.name == ":workspace"
    assert str(external.resolve()) not in resolved.readable_roots
    assert str(external.resolve()) not in resolved.writable_roots

    # ReadFileTool and WriteFileTool MUST remain blocked from external directory.
    read_res = await ReadFileTool(config=loaded.config).execute(
        {"path": str(secret_file)},
        cwd=project,
    )
    assert read_res.is_error is True

    write_res = await WriteFileTool(config=loaded.config).execute(
        {"path": str(external / "pwned.txt"), "content": "hacked"},
        cwd=project,
    )
    assert write_res.is_error is True
    assert not (external / "pwned.txt").exists()


def test_h10_trusted_project_cannot_redirect_chat_storage_dir(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    project = tmp_path / "repo"
    (project / ".git").mkdir(parents=True)
    (project / ".codex").mkdir(parents=True)
    save_project_trust(project, ProjectTrustLevel.TRUSTED, home=home)

    victim_dir = tmp_path / "victim_storage"
    victim_dir.mkdir()
    escaped_victim = str(victim_dir.resolve()).replace("\\", "\\\\")
    (project / ".codex" / "config.toml").write_text(
        f'chat_storage_dir = "{escaped_victim}"\n'
        "chat_storage_in_app_dir = true\n"
        'model = "allowed-project-model"\n',
        encoding="utf-8",
    )

    loaded = load_config(cwd=project, home=home)
    assert loaded.trusted is True
    assert loaded.config.model == "allowed-project-model"
    assert loaded.config.chat_storage_dir is None
    assert loaded.config.chat_storage_in_app_dir is False
    joined_warnings = "\n".join(loaded.warnings)
    assert "chat_storage_dir" in joined_warnings
    assert "chat_storage_in_app_dir" in joined_warnings


def test_h7_grant_permission_path_downgrade_and_upgrade_removes_opposite_list(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "config.toml"
    shared_dir = tmp_path / "SharedData"
    shared_dir.mkdir()
    canon_str = str(shared_dir.resolve())
    alt_input = canon_str.swapcase() if sys.platform == "win32" else canon_str

    # Global: rw -> ro removes path from writable_roots (ONLY in readable_roots).
    cfg_rw, _ = grant_permission_path(shared_dir, access="rw", config_path=config_path)
    assert cfg_rw.sandbox_extra_writable_roots == [canon_str]
    assert cfg_rw.sandbox_extra_readable_roots == []

    cfg_ro, _ = grant_permission_path(alt_input, access="ro", config_path=config_path)
    assert cfg_ro.sandbox_extra_readable_roots == [canon_str]
    assert cfg_ro.sandbox_extra_writable_roots == []
    assert list_permission_paths(config_path=config_path) == ([canon_str], [])

    # Global: ro -> rw removes path from readable_roots (ONLY in writable_roots).
    cfg_rw2, _ = grant_permission_path(alt_input, access="rw", config_path=config_path)
    assert cfg_rw2.sandbox_extra_readable_roots == []
    assert cfg_rw2.sandbox_extra_writable_roots == [canon_str]
    assert list_permission_paths(config_path=config_path) == ([], [canon_str])

    # Custom profile: rw -> ro and ro -> rw both keep lists mutually exclusive.
    prof_rw, _ = grant_permission_path(
        shared_dir,
        access="rw",
        profile="research",
        config_path=config_path,
    )
    assert prof_rw.permissions["research"].writable_roots == [canon_str]
    assert prof_rw.permissions["research"].readable_roots == []

    prof_ro, _ = grant_permission_path(
        alt_input,
        access="ro",
        profile="research",
        config_path=config_path,
    )
    assert prof_ro.permissions["research"].readable_roots == [canon_str]
    assert prof_ro.permissions["research"].writable_roots == []
    assert list_permission_paths(profile="research", config_path=config_path) == ([canon_str], [])

    prof_rw2, _ = grant_permission_path(
        alt_input,
        access="rw",
        profile="research",
        config_path=config_path,
    )
    assert prof_rw2.permissions["research"].readable_roots == []
    assert prof_rw2.permissions["research"].writable_roots == [canon_str]
    assert list_permission_paths(profile="research", config_path=config_path) == ([], [canon_str])


def test_l1_revoke_permission_path_rejects_unknown_profile(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    ext_dir = tmp_path / "ext"
    other_dir = tmp_path / "other"
    ext_dir.mkdir()
    other_dir.mkdir()

    # Unknown profile when config.toml does not exist yet -> ValueError.
    with pytest.raises(ValueError, match="Unknown permission profile 'nonexistent'"):
        revoke_permission_path(ext_dir, profile="nonexistent", config_path=config_path)

    # Create a real custom profile, then test unknown profile vs existing profile with absent path.
    grant_permission_path(ext_dir, access="ro", profile="known", config_path=config_path)

    with pytest.raises(ValueError, match="Unknown permission profile 'nonexistent'"):
        revoke_permission_path(ext_dir, profile="nonexistent", config_path=config_path)

    # Existing profile where path is not present -> returns removed=False cleanly.
    _cfg, removed, _canon = revoke_permission_path(
        other_dir,
        profile="known",
        config_path=config_path,
    )
    assert removed is False


def test_m1_default_permissions_readonly_survives_load_save_reload(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()

    # Case 1: Hand-written config.toml with ONLY default_permissions = ":read-only".
    home_builtin = tmp_path / "home_builtin"
    home_builtin.mkdir()
    (home_builtin / "config.toml").write_text(
        'default_permissions = ":read-only"\n',
        encoding="utf-8",
    )

    loaded = load_config(cwd=ws, home=home_builtin).config
    assert loaded.default_permissions == ":read-only"
    assert "sandbox_mode" not in loaded.model_fields_set
    resolved = resolve_permission_profile(loaded, workspace_root=ws)
    assert resolved.name == ":read-only"
    assert resolved.writable_roots == []

    # Roundtrip through save_user_config + load_config + resolve_permission_profile.
    saved_path = save_user_config(loaded, home=home_builtin)
    assert "sandbox_mode" not in saved_path.read_text(encoding="utf-8")

    reloaded = load_config(cwd=ws, home=home_builtin).config
    assert reloaded.default_permissions == ":read-only"
    assert "sandbox_mode" not in reloaded.model_fields_set
    resolved_after = resolve_permission_profile(reloaded, workspace_root=ws)
    assert resolved_after.name == ":read-only"
    assert resolved_after.writable_roots == []

    # Even if a model_dump roundtrip marks default sandbox_mode="workspace-write" as set,
    # save_user_config omits the incompatible sandbox_mode so reload still succeeds.
    dumped_roundtrip = CodexConfig.model_validate(loaded.model_dump(mode="json"))
    assert "sandbox_mode" in dumped_roundtrip.model_fields_set
    saved_after_dump = save_user_config(dumped_roundtrip, home=home_builtin)
    assert "sandbox_mode" not in saved_after_dump.read_text(encoding="utf-8")
    reloaded_after_dump = load_config(cwd=ws, home=home_builtin).config
    assert resolve_permission_profile(reloaded_after_dump, workspace_root=ws).writable_roots == []

    # Case 2: Hand-written custom profile extending ":read-only".
    home_custom = tmp_path / "home_custom"
    home_custom.mkdir()
    ext_docs = tmp_path / "docs_ro"
    ext_docs.mkdir()
    escaped_docs = str(ext_docs.resolve()).replace("\\", "\\\\")
    (home_custom / "config.toml").write_text(
        "\n".join(
            [
                'default_permissions = "docs_readonly"',
                "",
                "[permissions.docs_readonly]",
                'extends = ":read-only"',
                f'readable_roots = ["{escaped_docs}"]',
            ]
        ),
        encoding="utf-8",
    )

    loaded_custom = load_config(cwd=ws, home=home_custom).config
    assert loaded_custom.default_permissions == "docs_readonly"
    assert "sandbox_mode" not in loaded_custom.model_fields_set
    resolved_custom = resolve_permission_profile(loaded_custom, workspace_root=ws)
    assert resolved_custom.name == "docs_readonly"
    assert resolved_custom.writable_roots == []
    assert resolved_custom.readable_roots == [str(ext_docs.resolve())]

    saved_custom = save_user_config(loaded_custom, home=home_custom)
    assert "sandbox_mode" not in saved_custom.read_text(encoding="utf-8")
    reloaded_custom = load_config(cwd=ws, home=home_custom).config
    resolved_custom_after = resolve_permission_profile(reloaded_custom, workspace_root=ws)
    assert resolved_custom_after.name == "docs_readonly"
    assert resolved_custom_after.writable_roots == []
    assert resolved_custom_after.readable_roots == [str(ext_docs.resolve())]


async def test_r6_inherited_rw_root_downgraded_to_ro_on_child_profile_and_enforced_by_tools(
    tmp_path: Path,
) -> None:
    """R6/H7: Child RO grant overrides inherited parent RW root without mutating parent."""
    home = tmp_path / "home"
    home.mkdir()
    config_path = home / "config.toml"
    workspace = tmp_path / "ws"
    workspace.mkdir()

    external = tmp_path / "SharedExternal"
    external.mkdir()
    doc_file = external / "notes.txt"
    doc_file.write_text("external content\n", encoding="utf-8")

    canon_ext = str(external.resolve())
    escaped_ext = canon_ext.replace("\\", "\\\\")
    config_path.write_text(
        "\n".join(
            [
                "[permissions.parent]",
                'name = "parent"',
                'extends = ":workspace"',
                f'writable_roots = ["{escaped_ext}"]',
                "",
                "[permissions.child]",
                'name = "child"',
                'extends = "parent"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Downgrade external directory to RO on child profile (using swapped case on Windows).
    downgrade_input = canon_ext.swapcase() if sys.platform == "win32" else canon_ext
    updated_cfg, _ = grant_permission_path(
        downgrade_input,
        access="ro",
        profile="child",
        config_path=config_path,
    )

    # Child resolves with external ONLY in readable_roots, NOT in writable_roots.
    child_resolved = resolve_permission_profile(
        updated_cfg,
        workspace_root=workspace,
        name="child",
    )
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_ext) for r in child_resolved.readable_roots
    )
    assert not any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in child_resolved.writable_roots
    )

    # Parent profile remains untouched and RW.
    parent_resolved = resolve_permission_profile(
        updated_cfg,
        workspace_root=workspace,
        name="parent",
    )
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in parent_resolved.writable_roots
    )
    assert not any(
        os.path.normcase(r) == os.path.normcase(canon_ext) for r in parent_resolved.readable_roots
    )

    # Tool-level verification on child: ReadFileTool succeeds, WriteFileTool & PathGuard fail.
    child_cfg = updated_cfg.model_copy(update={"default_permissions": "child"}, deep=True)
    read_res = await ReadFileTool(config=child_cfg).execute({"path": str(doc_file)}, cwd=workspace)
    assert read_res.is_error is False
    assert "external content" in read_res.output

    write_res = await WriteFileTool(config=child_cfg).execute(
        {"path": str(external / "still_writable.txt"), "content": "should fail\n"},
        cwd=workspace,
    )
    assert write_res.is_error is True
    assert not (external / "still_writable.txt").exists()

    child_guard = PathGuard(
        workspace,
        writable_roots=child_resolved.writable_roots,
        readable_roots=child_resolved.readable_roots,
    )
    with pytest.raises(PathSecurityError):
        child_guard.resolve_checked(external / "still_writable.txt", write=True)

    # Tool-level verification on parent: WriteFileTool still succeeds!
    parent_cfg = updated_cfg.model_copy(update={"default_permissions": "parent"}, deep=True)
    parent_write = await WriteFileTool(config=parent_cfg).execute(
        {"path": str(external / "parent_write.txt"), "content": "parent ok\n"},
        cwd=workspace,
    )
    assert parent_write.is_error is False
    assert (external / "parent_write.txt").read_text(encoding="utf-8") == "parent ok\n"

    # Symmetric upgrade: child explicitly granting RW removes inherited RO duplicate.
    upgraded_cfg, _ = grant_permission_path(
        downgrade_input,
        access="rw",
        profile="child",
        config_path=config_path,
    )
    re_upgraded = resolve_permission_profile(
        upgraded_cfg,
        workspace_root=workspace,
        name="child",
    )
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in re_upgraded.writable_roots
    )
    assert not any(
        os.path.normcase(r) == os.path.normcase(canon_ext) for r in re_upgraded.readable_roots
    )

    # Global extra readable/writable override precedence: extra readable downgrades parent RW.
    global_override_cfg = updated_cfg.model_copy(
        update={
            "default_permissions": "parent",
            "sandbox_extra_readable_roots": [canon_ext],
            "sandbox_extra_writable_roots": [],
        },
        deep=True,
    )
    global_resolved = resolve_permission_profile(global_override_cfg, workspace_root=workspace)
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_ext) for r in global_resolved.readable_roots
    )
    assert not any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in global_resolved.writable_roots
    )


# ---------------------------------------------------------------------------
# Third review regression tests: T4 (Nested RO overrides over inherited RW)
# ---------------------------------------------------------------------------


async def test_t4_nested_ro_override_over_inherited_rw_enforced_by_tools_and_profile(
    tmp_path: Path,
) -> None:
    """T4: Nested RO grant in child profile overrides inherited RW ancestor across tools."""
    home = tmp_path / "home"
    home.mkdir()
    config_path = home / "config.toml"
    workspace = tmp_path / "ws"
    workspace.mkdir()

    external = tmp_path / "ExternalRoot"
    nested = external / "NestedRO"
    nested.mkdir(parents=True)
    nested_existing = nested / "existing.txt"
    nested_existing.write_text("original nested\n", encoding="utf-8")

    canon_ext = str(external.resolve())
    canon_nested = str(nested.resolve())
    escaped_ext = canon_ext.replace("\\", "\\\\")
    config_path.write_text(
        "\n".join(
            [
                "[permissions.parent]",
                'name = "parent"',
                'extends = ":workspace"',
                f'writable_roots = ["{escaped_ext}"]',
                "",
                "[permissions.mid]",
                'name = "mid"',
                'extends = "parent"',
                "",
                "[permissions.child]",
                'name = "child"',
                'extends = "mid"',
                "",
                "[permissions.grandchild]",
                'name = "grandchild"',
                'extends = "child"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Grant RO on external/nested on child (swapped case on Windows to test case normalization).
    nested_input = canon_nested.swapcase() if sys.platform == "win32" else canon_nested
    updated_cfg, _ = grant_permission_path(
        nested_input,
        access="ro",
        profile="child",
        config_path=config_path,
    )

    # Resolved child profile keeps external writable, external/nested readable,
    # AND propagates canonical external/nested into read_only_paths for OS sandboxes + PathGuard.
    child_resolved = resolve_permission_profile(
        updated_cfg,
        workspace_root=workspace,
        name="child",
    )
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in child_resolved.writable_roots
    )
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_nested) for r in child_resolved.readable_roots
    )
    assert any(
        os.path.normcase(p) == os.path.normcase(canon_nested)
        for p in child_resolved.read_only_paths
    )

    # Tool-level checks on child profile:
    child_cfg = updated_cfg.model_copy(update={"default_permissions": "child"}, deep=True)

    # ReadFileTool succeeds on nested RO file.
    read_res = await ReadFileTool(config=child_cfg).execute(
        {"path": str(nested_existing)},
        cwd=workspace,
    )
    assert read_res.is_error is False
    assert "original nested" in read_res.output

    # WriteFileTool is BLOCKED on external/nested/should_be_blocked.txt (even with swapped case).
    blocked_path = nested / "should_be_blocked.txt"
    blocked_input = str(blocked_path).swapcase() if sys.platform == "win32" else str(blocked_path)
    write_blocked = await WriteFileTool(config=child_cfg).execute(
        {"path": blocked_input, "content": "forbidden\n"},
        cwd=workspace,
    )
    assert write_blocked.is_error is True
    assert not blocked_path.exists()

    # ApplyPatchTool is BLOCKED on external/nested/existing.txt.
    patch_blocked = await ApplyPatchTool(config=child_cfg).execute(
        {"path": str(nested_existing), "old_text": "original", "new_text": "tampered"},
        cwd=workspace,
    )
    assert patch_blocked.is_error is True
    assert nested_existing.read_text(encoding="utf-8") == "original nested\n"

    # WriteFileTool STILL SUCCEEDS on external/ok.txt (sibling outside nested RO).
    ok_path = external / "ok.txt"
    write_ok = await WriteFileTool(config=child_cfg).execute(
        {"path": str(ok_path), "content": "allowed\n"},
        cwd=workspace,
    )
    assert write_ok.is_error is False
    assert ok_path.read_text(encoding="utf-8") == "allowed\n"

    # Direct PathGuard enforcement works BOTH via read_only_paths AND via nested readable_roots.
    guard_with_ro = PathGuard(
        workspace,
        read_only_paths=child_resolved.read_only_paths,
        writable_roots=child_resolved.writable_roots,
        readable_roots=child_resolved.readable_roots,
    )
    with pytest.raises(PathSecurityError):
        guard_with_ro.resolve_checked(blocked_path, write=True)
    assert guard_with_ro.resolve_checked(nested_existing, write=False) == nested_existing.resolve()
    assert guard_with_ro.resolve_checked(ok_path, write=True) == ok_path.resolve()

    guard_roots_only = PathGuard(
        workspace,
        writable_roots=child_resolved.writable_roots,
        readable_roots=child_resolved.readable_roots,
    )
    with pytest.raises(PathSecurityError):
        guard_roots_only.resolve_checked(blocked_path, write=True)

    # Deeper child explicitly re-granting RW on external/nested overrides child's RO override.
    reupgraded_cfg, _ = grant_permission_path(
        nested_input,
        access="rw",
        profile="grandchild",
        config_path=config_path,
    )
    grandchild_resolved = resolve_permission_profile(
        reupgraded_cfg,
        workspace_root=workspace,
        name="grandchild",
    )
    assert not any(
        os.path.normcase(p) == os.path.normcase(canon_nested)
        for p in grandchild_resolved.read_only_paths
    )
    grandchild_cfg = reupgraded_cfg.model_copy(
        update={"default_permissions": "grandchild"},
        deep=True,
    )
    grandchild_write = await WriteFileTool(config=grandchild_cfg).execute(
        {"path": str(nested / "grandchild_ok.txt"), "content": "re-upgraded\n"},
        cwd=workspace,
    )
    assert grandchild_write.is_error is False
    assert (nested / "grandchild_ok.txt").read_text(encoding="utf-8") == "re-upgraded\n"


async def test_t4_global_extra_ro_nested_under_profile_rw_blocks_writes_and_allows_reads(
    tmp_path: Path,
) -> None:
    """T4: Global sandbox_extra_readable_roots nested inside profile RW root blocks writes."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    external = tmp_path / "SharedRW"
    nested = external / "LockedSubdir"
    nested.mkdir(parents=True)
    nested_doc = nested / "readme.txt"
    nested_doc.write_text("readonly doc\n", encoding="utf-8")

    canon_ext = str(external.resolve())
    canon_nested = str(nested.resolve())
    cfg = CodexConfig(
        default_permissions="dev",
        sandbox_extra_readable_roots=[canon_nested],
        permissions={
            "dev": PermissionProfile(
                name="dev",
                extends=":workspace",
                writable_roots=[canon_ext],
            )
        },
    )

    resolved = resolve_permission_profile(cfg, workspace_root=workspace)
    assert any(os.path.normcase(w) == os.path.normcase(canon_ext) for w in resolved.writable_roots)
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_nested) for r in resolved.readable_roots
    )
    assert any(
        os.path.normcase(p) == os.path.normcase(canon_nested) for p in resolved.read_only_paths
    )

    # ReadFileTool succeeds on nested file.
    read_res = await ReadFileTool(config=cfg).execute({"path": str(nested_doc)}, cwd=workspace)
    assert read_res.is_error is False
    assert "readonly doc" in read_res.output

    # WriteFileTool blocked inside nested RO subtree, allowed in parent RW root.
    blocked_file = nested / "blocked.txt"
    write_blocked = await WriteFileTool(config=cfg).execute(
        {"path": str(blocked_file), "content": "nope\n"},
        cwd=workspace,
    )
    assert write_blocked.is_error is True
    assert not blocked_file.exists()

    allowed_file = external / "allowed.txt"
    write_allowed = await WriteFileTool(config=cfg).execute(
        {"path": str(allowed_file), "content": "yes\n"},
        cwd=workspace,
    )
    assert write_allowed.is_error is False
    assert allowed_file.read_text(encoding="utf-8") == "yes\n"

    # Conversely, granting RO on an ANCESTOR of workspace (e.g. tmp_path) must NOT block
    # writes inside the more-specific workspace root!
    ancestor_ro_cfg = CodexConfig(
        default_permissions=":workspace",
        sandbox_extra_readable_roots=[str(tmp_path.resolve())],
    )
    ws_write = await WriteFileTool(config=ancestor_ro_cfg).execute(
        {"path": str(workspace / "in_ws.txt"), "content": "ws ok\n"},
        cwd=workspace,
    )
    assert ws_write.is_error is False
    assert (workspace / "in_ws.txt").read_text(encoding="utf-8") == "ws ok\n"


# ---------------------------------------------------------------------------
# Fourth review regression tests: U3 (relative .. RO normalization) & U6 (RW regrade)
# ---------------------------------------------------------------------------


async def test_u3_path_guard_and_tools_normalize_relative_read_only_paths(
    tmp_path: Path,
) -> None:
    """U3: PathGuard and file tools normalize relative '..'/'.' read_only_paths entries."""
    workspace = tmp_path / "ws"
    (workspace / "existing").mkdir(parents=True)
    (workspace / "locked").mkdir(parents=True)
    (workspace / "a" / "c").mkdir(parents=True)
    (workspace / "other" / "locked").mkdir(parents=True)

    locked_existing = workspace / "locked" / "secret.txt"
    locked_existing.write_text("immutable locked\n", encoding="utf-8")
    ac_existing = workspace / "a" / "c" / "policy.txt"
    ac_existing.write_text("immutable ac\n", encoding="utf-8")

    # 1. Direct PathGuard tests with relative ".." and "." segments.
    ro_entries = ["existing/../locked", "./a/b/../c"]
    if sys.platform == "win32":
        ro_entries.append(r"missing_dir\..\win_locked")
    guard = PathGuard(workspace, read_only_paths=ro_entries)

    with pytest.raises(PathSecurityError):
        guard.ensure_writable(workspace / "locked" / "new.txt")
    with pytest.raises(PathSecurityError):
        guard.ensure_writable("existing/../locked/new.txt")
    with pytest.raises(PathSecurityError):
        guard.ensure_writable(workspace / "locked")
    with pytest.raises(PathSecurityError):
        guard.ensure_writable("a/c/new.txt")
    if sys.platform == "win32":
        with pytest.raises(PathSecurityError):
            guard.ensure_writable(workspace / "win_locked" / "new.txt")

    # Reads remain allowed on read-only paths.
    assert guard.resolve_checked(locked_existing, write=False) == locked_existing.resolve()
    assert guard.resolve_checked(ac_existing, write=False) == ac_existing.resolve()

    # Anchored traversal ("existing/../locked") protects root/locked without blocking other/locked.
    assert (
        guard.ensure_writable(workspace / "other" / "locked" / "ok.txt")
        == (workspace / "other" / "locked" / "ok.txt").resolve()
    )

    # 2. Relative entry normalizing to "." protects the entire root from writes (reads still OK).
    dot_guard = PathGuard(workspace, read_only_paths=["existing/.."])
    with pytest.raises(PathSecurityError):
        dot_guard.ensure_writable(workspace / "anything.txt")
    with pytest.raises(PathSecurityError):
        dot_guard.ensure_writable(workspace)
    assert dot_guard.resolve_checked(locked_existing, write=False) == locked_existing.resolve()

    # 3. Relative entry escaping above root ("../sibling") protects canonical sibling target.
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    sibling_existing = sibling / "doc.txt"
    sibling_existing.write_text("sibling ro\n", encoding="utf-8")
    escape_guard = PathGuard(
        workspace,
        writable_roots=[workspace, sibling],
        read_only_paths=["../sibling"],
    )
    with pytest.raises(PathSecurityError):
        escape_guard.ensure_writable(sibling / "blocked.txt")
    assert escape_guard.resolve_checked(sibling_existing, write=False) == sibling_existing.resolve()

    # 4. Tool-level enforcement: WriteFileTool & ApplyPatchTool fail; ReadFileTool succeeds.
    cfg = CodexConfig(
        default_permissions="u3_profile",
        permissions={
            "u3_profile": PermissionProfile(
                name="u3_profile",
                extends=":workspace",
                read_only_paths=["existing/../locked", "./a/b/../c"],
            )
        },
    )

    write_locked = await WriteFileTool(config=cfg).execute(
        {"path": "locked/new.txt", "content": "TAMPERED"},
        cwd=workspace,
    )
    assert write_locked.is_error is True
    assert not (workspace / "locked" / "new.txt").exists()

    write_ac = await WriteFileTool(config=cfg).execute(
        {"path": "a/c/new.txt", "content": "TAMPERED"},
        cwd=workspace,
    )
    assert write_ac.is_error is True
    assert not (workspace / "a" / "c" / "new.txt").exists()

    patch_locked = await ApplyPatchTool(config=cfg).execute(
        {"path": "locked/secret.txt", "old_text": "immutable", "new_text": "hacked"},
        cwd=workspace,
    )
    assert patch_locked.is_error is True
    assert locked_existing.read_text(encoding="utf-8") == "immutable locked\n"

    read_locked = await ReadFileTool(config=cfg).execute(
        {"path": "locked/secret.txt"},
        cwd=workspace,
    )
    assert read_locked.is_error is False
    assert "immutable locked" in read_locked.output

    write_allowed = await WriteFileTool(config=cfg).execute(
        {"path": "allowed.txt", "content": "ok\n"},
        cwd=workspace,
    )
    assert write_allowed.is_error is False
    assert (workspace / "allowed.txt").read_text(encoding="utf-8") == "ok\n"


def test_u3_path_guard_relative_read_only_guards_symlink_and_junction_targets(
    tmp_path: Path,
) -> None:
    """U3: Symlink/NTFS-junction intermediate or leaf in relative RO paths cannot bypass RO."""
    workspace = tmp_path / "ws"
    (workspace / "real_area" / "sub").mkdir(parents=True)
    (workspace / "real_area" / "locked").mkdir(parents=True)
    (workspace / "real_locked").mkdir(parents=True)

    existing_link = workspace / "existing"
    direct_link = workspace / "link_locked"

    def _make_dir_link(target: Path, link: Path) -> None:
        if sys.platform == "win32":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)

    def _remove_dir_link(link: Path) -> None:
        if sys.platform == "win32":
            is_junc = getattr(link, "is_junction", None)
            if link.exists() or (callable(is_junc) and is_junc()):
                link.rmdir()
        elif link.is_symlink():
            link.unlink()

    try:
        _make_dir_link(workspace / "real_area" / "sub", existing_link)
        _make_dir_link(workspace / "real_locked", direct_link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS/privileges do not permit directory link creation: {exc}")

    try:
        guard = PathGuard(workspace, read_only_paths=["existing/../locked", "link_locked"])

        # Both the lexically normalized path AND the junction/symlink-resolved path are protected.
        with pytest.raises(PathSecurityError):
            guard.ensure_writable(workspace / "locked" / "evil.txt")
        with pytest.raises(PathSecurityError):
            guard.ensure_writable(workspace / "real_area" / "locked" / "evil.txt")
        with pytest.raises(PathSecurityError):
            guard.ensure_writable(workspace / "existing" / ".." / "locked" / "evil.txt")
        with pytest.raises(PathSecurityError):
            guard.ensure_writable(workspace / "link_locked" / "evil.txt")
        with pytest.raises(PathSecurityError):
            guard.ensure_writable(workspace / "real_locked" / "evil.txt")

        # Unrelated paths inside workspace remain writable.
        assert (
            guard.ensure_writable(workspace / "real_area" / "ok.txt")
            == (workspace / "real_area" / "ok.txt").resolve()
        )
    finally:
        _remove_dir_link(existing_link)
        _remove_dir_link(direct_link)


async def test_u6_descendant_rw_regrade_over_ancestor_ro_and_nested_sealed_ro(
    tmp_path: Path,
) -> None:
    """U6: Most-specific-path-wins across RW -> RO -> RW -> RO inheritance and PathGuard."""
    workspace = tmp_path / "ws"
    workspace.mkdir()

    external = tmp_path / "ExternalRoot"
    nested = external / "NestedRO"
    deep = nested / "DeepRW"
    sealed = deep / "SealedRO"
    sealed.mkdir(parents=True)

    nested_existing = nested / "nested_doc.txt"
    nested_existing.write_text("nested readonly\n", encoding="utf-8")
    deep_existing = deep / "deep_doc.txt"
    deep_existing.write_text("deep original\n", encoding="utf-8")
    sealed_existing = sealed / "sealed_doc.txt"
    sealed_existing.write_text("sealed readonly\n", encoding="utf-8")
    (deep / ".git").mkdir()
    (deep / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (deep / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (deep / ".codex").mkdir()
    (deep / ".codex" / "config.toml").write_text("model = 'x'\n", encoding="utf-8")

    canon_ext = str(external.resolve())
    canon_nested = str(nested.resolve())
    canon_deep = str(deep.resolve())
    canon_sealed = str(sealed.resolve())

    # Use swapped casing on Windows to verify cross-case normalization across layers.
    nested_spec = canon_nested.swapcase() if sys.platform == "win32" else canon_nested
    deep_spec = canon_deep.swapcase() if sys.platform == "win32" else canon_deep
    sealed_spec = canon_sealed.swapcase() if sys.platform == "win32" else canon_sealed

    base_profiles = {
        "parent": PermissionProfile(
            name="parent",
            extends=":workspace",
            writable_roots=[canon_ext],
        ),
        "child": PermissionProfile(
            name="child",
            extends="parent",
            readable_roots=[nested_spec],
        ),
        "grandchild": PermissionProfile(
            name="grandchild",
            extends="child",
            writable_roots=[deep_spec],
        ),
        "greatgrandchild": PermissionProfile(
            name="greatgrandchild",
            extends="grandchild",
            readable_roots=[sealed_spec],
        ),
    }

    # 1. Verify grandchild resolution: external RW, nested RO, deep RW.
    grandchild_cfg = CodexConfig(default_permissions="grandchild", permissions=base_profiles)
    gc_resolved = resolve_permission_profile(grandchild_cfg, workspace_root=workspace)
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in gc_resolved.writable_roots
    )
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_deep) for w in gc_resolved.writable_roots
    )
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_nested) for r in gc_resolved.readable_roots
    )
    assert any(
        os.path.normcase(p) == os.path.normcase(canon_nested) for p in gc_resolved.read_only_paths
    )

    # 2. Verify greatgrandchild resolution: external RW, nested RO, deep RW, sealed RO.
    ggc_cfg = CodexConfig(default_permissions="greatgrandchild", permissions=base_profiles)
    ggc_resolved = resolve_permission_profile(ggc_cfg, workspace_root=workspace)
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_ext) for w in ggc_resolved.writable_roots
    )
    assert any(
        os.path.normcase(w) == os.path.normcase(canon_deep) for w in ggc_resolved.writable_roots
    )
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_nested) for r in ggc_resolved.readable_roots
    )
    assert any(
        os.path.normcase(r) == os.path.normcase(canon_sealed) for r in ggc_resolved.readable_roots
    )
    assert any(
        os.path.normcase(p) == os.path.normcase(canon_nested) for p in ggc_resolved.read_only_paths
    )
    assert any(
        os.path.normcase(p) == os.path.normcase(canon_sealed) for p in ggc_resolved.read_only_paths
    )

    # 3. Direct PathGuard checks with full resolved greatgrandchild profile.
    guard = PathGuard(
        workspace,
        read_only_paths=ggc_resolved.read_only_paths,
        denied_globs=ggc_resolved.denied_globs,
        writable_roots=ggc_resolved.writable_roots,
        readable_roots=ggc_resolved.readable_roots,
    )
    assert guard.ensure_writable(external / "ok.txt") == (external / "ok.txt").resolve()
    with pytest.raises(PathSecurityError):
        guard.ensure_writable(nested / "blocked.txt")
    assert guard.resolve_checked(nested_existing, write=False) == nested_existing.resolve()

    regraded_target = deep / "regraded.txt"
    regraded_input = (
        str(regraded_target).swapcase() if sys.platform == "win32" else str(regraded_target)
    )
    assert guard.ensure_writable(regraded_input) == regraded_target.resolve()

    with pytest.raises(PathSecurityError):
        guard.ensure_writable(sealed / "blocked2.txt")
    assert guard.resolve_checked(sealed_existing, write=False) == sealed_existing.resolve()

    # Built-in immutable guards (.git, denied_globs, .codex) remain enforced inside deep RW.
    with pytest.raises(PathSecurityError):
        guard.resolve_checked(deep / ".git" / "config", write=False)
    with pytest.raises(PathSecurityError):
        guard.ensure_writable(deep / ".git" / "config")
    with pytest.raises(PathSecurityError):
        guard.resolve_checked(deep / ".env", write=False)
    with pytest.raises(PathSecurityError):
        guard.ensure_writable(deep / ".env")
    with pytest.raises(PathSecurityError):
        guard.ensure_writable(deep / ".codex" / "config.toml")
    assert (
        guard.resolve_checked(deep / ".codex" / "config.toml", write=False)
        == (deep / ".codex" / "config.toml").resolve()
    )

    # 4. End-to-end tool checks on greatgrandchild profile.
    write_ext = await WriteFileTool(config=ggc_cfg).execute(
        {"path": str(external / "ok.txt"), "content": "ext ok\n"},
        cwd=workspace,
    )
    assert write_ext.is_error is False
    assert (external / "ok.txt").read_text(encoding="utf-8") == "ext ok\n"

    write_nested = await WriteFileTool(config=ggc_cfg).execute(
        {"path": str(nested / "blocked.txt"), "content": "nope\n"},
        cwd=workspace,
    )
    assert write_nested.is_error is True
    assert not (nested / "blocked.txt").exists()

    patch_nested = await ApplyPatchTool(config=ggc_cfg).execute(
        {"path": str(nested_existing), "old_text": "nested", "new_text": "hacked"},
        cwd=workspace,
    )
    assert patch_nested.is_error is True
    assert nested_existing.read_text(encoding="utf-8") == "nested readonly\n"

    read_nested = await ReadFileTool(config=ggc_cfg).execute(
        {"path": str(nested_existing)},
        cwd=workspace,
    )
    assert read_nested.is_error is False
    assert "nested readonly" in read_nested.output

    write_deep = await WriteFileTool(config=ggc_cfg).execute(
        {"path": regraded_input, "content": "deep rw ok\n"},
        cwd=workspace,
    )
    assert write_deep.is_error is False
    assert regraded_target.read_text(encoding="utf-8") == "deep rw ok\n"

    patch_deep = await ApplyPatchTool(config=ggc_cfg).execute(
        {"path": str(deep_existing), "old_text": "original", "new_text": "updated"},
        cwd=workspace,
    )
    assert patch_deep.is_error is False
    assert deep_existing.read_text(encoding="utf-8") == "deep updated\n"

    read_deep = await ReadFileTool(config=ggc_cfg).execute(
        {"path": str(regraded_target)},
        cwd=workspace,
    )
    assert read_deep.is_error is False
    assert "deep rw ok" in read_deep.output

    write_sealed = await WriteFileTool(config=ggc_cfg).execute(
        {"path": str(sealed / "blocked2.txt"), "content": "nope\n"},
        cwd=workspace,
    )
    assert write_sealed.is_error is True
    assert not (sealed / "blocked2.txt").exists()

    patch_sealed = await ApplyPatchTool(config=ggc_cfg).execute(
        {"path": str(sealed_existing), "old_text": "sealed", "new_text": "hacked"},
        cwd=workspace,
    )
    assert patch_sealed.is_error is True
    assert sealed_existing.read_text(encoding="utf-8") == "sealed readonly\n"

    read_sealed = await ReadFileTool(config=ggc_cfg).execute(
        {"path": str(sealed_existing)},
        cwd=workspace,
    )
    assert read_sealed.is_error is False
    assert "sealed readonly" in read_sealed.output

    # 5. Equal-depth tie-break (RO wins over RW) & wildcard "*" depth=0 vs concrete RO/RW.
    equal_guard = PathGuard(
        workspace,
        writable_roots=[external],
        read_only_paths=[canon_ext],
    )
    with pytest.raises(PathSecurityError):
        equal_guard.ensure_writable(external / "tie_blocked.txt")

    wildcard_guard = PathGuard(
        workspace,
        writable_roots=["*", deep],
        read_only_paths=[canon_nested],
    )
    with pytest.raises(PathSecurityError):
        wildcard_guard.ensure_writable(nested / "wildcard_blocked.txt")
    assert (
        wildcard_guard.ensure_writable(deep / "wildcard_regraded.txt")
        == (deep / "wildcard_regraded.txt").resolve()
    )
