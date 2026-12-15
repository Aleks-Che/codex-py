"""Unit tests for Stage 5 Block A: SKILL.md progressive disclosure and local PluginManager."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_core.compaction import estimate_tokens
from codex_core.plugins import InstalledPlugin, PluginManager, PluginManifest
from codex_core.skills import (
    SkillMetadata,
    build_skills_index_prompt,
    discover_skills,
    load_skill_body,
    match_skills,
    parse_skill_frontmatter,
)


def _write_skill(
    root: Path,
    folder: str,
    *,
    name: str,
    description: str,
    body: str = "Detailed instructions body.",
    scripts: bool = False,
    references: bool = False,
) -> Path:
    skill_dir = root / folder
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text(
        f"---\nname: {name}\ndescription: {description}\n---\n\n{body}\n",
        encoding="utf-8",
    )
    if scripts:
        (skill_dir / "scripts").mkdir(exist_ok=True)
        (skill_dir / "scripts" / "run.py").write_text("print('ok')\n", encoding="utf-8")
    if references:
        (skill_dir / "references").mkdir(exist_ok=True)
        (skill_dir / "references" / "guide.md").write_text("# Guide\n", encoding="utf-8")
    return skill_file


def test_parse_skill_frontmatter_variants_and_validation(tmp_path: Path) -> None:
    quoted = tmp_path / "quoted.md"
    quoted.write_text(
        '---\nname: "deploy-helper"\n'
        "description: 'Safely deploy: handles \"staging\" & ''prod'''\n"
        "---\nBody\n",
        encoding="utf-8",
    )
    assert parse_skill_frontmatter(quoted) == (
        "deploy-helper",
        'Safely deploy: handles "staging" & \'prod\'',
    )

    folded = tmp_path / "folded.md"
    folded.write_text(
        "---\n"
        "# comment line\n"
        "name: sql-opt\n"
        "tags:\n"
        "  - db\n"
        "description: >-\n"
        "  Analyze slow SQL queries\n"
        "  and suggest indexes.\n"
        "\n"
        "  Supports SQLite and Postgres.\n"
        "---\n"
        "# Body should never be parsed here\n",
        encoding="utf-8",
    )
    assert parse_skill_frontmatter(folded) == (
        "sql-opt",
        "Analyze slow SQL queries and suggest indexes.\nSupports SQLite and Postgres.",
    )

    missing_desc = tmp_path / "missing_desc.md"
    missing_desc.write_text("---\nname: only-name\n---\nBody\n", encoding="utf-8")
    with pytest.raises(ValueError, match="description"):
        parse_skill_frontmatter(missing_desc)

    missing_name = tmp_path / "missing_name.md"
    missing_name.write_text("---\ndescription: only desc\n---\nBody\n", encoding="utf-8")
    with pytest.raises(ValueError, match="name"):
        parse_skill_frontmatter(missing_name)

    no_frontmatter = tmp_path / "no_fm.md"
    no_frontmatter.write_text("# Just markdown\n", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_skill_frontmatter(no_frontmatter)


def test_discover_skills_precedence_and_progressive_disclosure(tmp_path: Path) -> None:
    home = tmp_path / "home"
    plugin_skills = tmp_path / "plugin_skills"
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    nested = repo / "packages" / "sub"
    nested.mkdir(parents=True)

    # Same skill defined across plugin, user, project root, and closer project subdir.
    _write_skill(
        plugin_skills,
        "shared",
        name="shared-skill",
        description="Plugin description",
        body="PLUGIN_SECRET_BODY_MARKER",
    )
    _write_skill(
        home / "skills",
        "shared",
        name="shared-skill",
        description="User description",
        body="USER_SECRET_BODY_MARKER",
    )
    _write_skill(
        repo / ".agents" / "skills",
        "shared",
        name="shared-skill",
        description="Root project description",
        body="ROOT_SECRET_BODY_MARKER",
    )
    nested_file = _write_skill(
        nested / ".agents" / "skills",
        "shared",
        name="shared-skill",
        description="Nested project description",
        body="NESTED_SECRET_BODY_MARKER",
    )

    # Skill present in plugin and user: user should override plugin.
    _write_skill(
        plugin_skills,
        "user-wins",
        name="user-wins",
        description="Plugin version",
        body="PLUGIN_BODY",
    )
    _write_skill(
        home / "skills",
        "user-wins",
        name="user-wins",
        description="User version",
        body="USER_BODY",
    )

    # Plugin-only skill.
    _write_skill(
        plugin_skills,
        "plugin-only",
        name="plugin-only",
        description="From plugin",
        body="PLUGIN_ONLY_SECRET_BODY",
    )

    discovered = discover_skills(
        cwd=nested,
        home=home,
        extra_dirs=[(plugin_skills, "plugin")],
    )
    by_name = {skill.name: skill for skill in discovered}

    assert set(by_name) == {"shared-skill", "user-wins", "plugin-only"}
    assert by_name["shared-skill"].scope == "project"
    assert by_name["shared-skill"].description == "Nested project description"
    assert by_name["shared-skill"].path == nested_file.resolve()
    assert by_name["user-wins"].scope == "user"
    assert by_name["user-wins"].description == "User version"
    assert by_name["plugin-only"].scope == "plugin"

    # Progressive disclosure: index prompt includes names/descriptions ONLY, never bodies.
    index_prompt = build_skills_index_prompt(discovered, max_tokens=2000)
    assert "shared-skill" in index_prompt
    assert "Nested project description" in index_prompt
    assert "plugin-only" in index_prompt
    assert "NESTED_SECRET_BODY_MARKER" not in index_prompt
    assert "PLUGIN_ONLY_SECRET_BODY" not in index_prompt

    # Respects max_tokens cap strictly even with many skills.
    many_skills = [
        SkillMetadata(
            name=f"skill-{i:02d}",
            description=f"Long description number {i} explaining how this skill works in detail.",
            path=tmp_path / f"skill-{i:02d}" / "SKILL.md",
            scope="project",
        )
        for i in range(40)
    ]
    capped = build_skills_index_prompt(many_skills, max_tokens=60)
    assert capped != ""
    assert estimate_tokens(capped) <= 60
    assert "skill-00" in capped
    assert "skill-39" not in capped


def test_load_skill_body_and_resource_dirs(tmp_path: Path) -> None:
    skills_root = tmp_path / ".agents" / "skills"
    (tmp_path / ".git").mkdir()
    _write_skill(
        skills_root,
        "auditor",
        name="auditor",
        description="Run security audit steps.",
        body="# Security Audit\n\n1. Check dependencies.\n2. Run scripts/run.py.",
        scripts=True,
        references=True,
    )
    _write_skill(
        skills_root,
        "minimal",
        name="minimal",
        description="Minimal skill without resources.",
        body="Just markdown instructions.",
        scripts=False,
        references=False,
    )

    skills = {s.name: s for s in discover_skills(cwd=tmp_path, home=tmp_path / "home")}

    loaded_auditor = load_skill_body(skills["auditor"])
    assert loaded_auditor.metadata == skills["auditor"]
    assert "# Security Audit" in loaded_auditor.body
    assert "name: auditor" not in loaded_auditor.body
    assert loaded_auditor.scripts_dir == (skills_root / "auditor" / "scripts").resolve()
    assert loaded_auditor.references_dir == (skills_root / "auditor" / "references").resolve()

    loaded_minimal = load_skill_body(skills["minimal"])
    assert loaded_minimal.body == "Just markdown instructions."
    assert loaded_minimal.scripts_dir is None
    assert loaded_minimal.references_dir is None


def test_match_skills_triggers_and_boundaries(tmp_path: Path) -> None:
    skills = [
        SkillMetadata(
            name="my-skill",
            description="Base skill",
            path=tmp_path / "a" / "SKILL.md",
            scope="project",
        ),
        SkillMetadata(
            name="my-skill-v2",
            description="V2 skill",
            path=tmp_path / "b" / "SKILL.md",
            scope="project",
        ),
        SkillMetadata(
            name="review",
            description="Code review",
            path=tmp_path / "c" / "SKILL.md",
            scope="user",
        ),
    ]

    assert [s.name for s in match_skills("Please run $my-skill now.", skills)] == ["my-skill"]
    assert [s.name for s in match_skills("/my-skill check this", skills)] == ["my-skill"]
    multi = match_skills("Use /review then $my-skill and /review again", skills)
    assert [s.name for s in multi] == ["review", "my-skill"]
    assert [s.name for s in match_skills("Try $my-skill-v2 please", skills)] == ["my-skill-v2"]

    # Should NOT match file paths or URLs.
    path_prompt = "Edit /path/to/my-skill/file.py and https://example.com/review"
    assert match_skills(path_prompt, skills) == []
    assert match_skills("Open /my-skill/README.md", skills) == []


def _create_full_plugin_bundle(
    bundle_dir: Path,
    *,
    name: str = "acme-kit",
    use_dot_dir: bool = True,
) -> Path:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    manifest_data = {
        "name": name,
        "version": "1.2.3",
        "description": "Full featured test plugin",
        "skills_dir": "skills",
        "mcp_servers": {
            "acme-docs": {
                "command": "python",
                "args": ["-m", "acme_mcp"],
            }
        },
        "hooks_file": "hooks.json",
        "agents_dir": "agents",
    }
    if use_dot_dir:
        manifest_path = bundle_dir / ".codex-plugin" / "plugin.json"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        manifest_path = bundle_dir / "plugin.json"
    manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

    _write_skill(
        bundle_dir / "skills",
        "acme-deploy",
        name="acme-deploy",
        description="Deploy via Acme plugin",
        body="Acme deployment playbook.",
    )
    (bundle_dir / "hooks.json").write_text(
        json.dumps({"PreToolUse": []}),
        encoding="utf-8",
    )
    agents_dir = bundle_dir / "agents"
    agents_dir.mkdir(exist_ok=True)
    (agents_dir / "reviewer.toml").write_text('name = "reviewer"\n', encoding="utf-8")
    return bundle_dir


def test_plugin_manager_lifecycle_and_extension_collection(tmp_path: Path) -> None:
    plugins_dir = tmp_path / "plugins"
    source_bundle = _create_full_plugin_bundle(tmp_path / "src_acme", name="acme-kit")

    manager = PluginManager(plugins_dir=plugins_dir)
    installed = manager.install_local(source_bundle)

    assert isinstance(installed, InstalledPlugin)
    assert installed.manifest.name == "acme-kit"
    assert installed.manifest.version == "1.2.3"
    assert installed.enabled is True
    assert installed.root == (plugins_dir / "acme-kit").resolve()
    assert (plugins_dir / "registry.json").is_file()

    # All 4 extension types are collected when enabled.
    skill_dirs = manager.collect_skill_dirs()
    assert skill_dirs == [(installed.root / "skills").resolve()]
    mcp_servers = manager.collect_mcp_servers()
    assert mcp_servers == {"acme-docs": {"command": "python", "args": ["-m", "acme_mcp"]}}
    hooks_files = manager.collect_hooks_files()
    assert hooks_files == [(installed.root / "hooks.json").resolve()]
    agents_dirs = manager.collect_agents_dirs()
    assert agents_dirs == [(installed.root / "agents").resolve()]

    # Verify integration with discover_skills using plugin skill dirs.
    project = tmp_path / "workspace"
    project.mkdir()
    discovered = discover_skills(
        cwd=project,
        home=tmp_path / "empty_home",
        extra_dirs=[(d, "plugin") for d in skill_dirs],
    )
    assert [s.name for s in discovered] == ["acme-deploy"]
    assert discovered[0].scope == "plugin"

    # Disable plugin -> hides all 4 extension types and persists across fresh manager instance.
    disabled = manager.set_enabled("acme-kit", False)
    assert disabled.enabled is False

    reloaded = PluginManager(plugins_dir=plugins_dir)
    assert [p.manifest.name for p in reloaded.list_plugins()] == ["acme-kit"]
    assert reloaded.list_plugins(only_enabled=True) == []
    assert reloaded.collect_skill_dirs() == []
    assert reloaded.collect_mcp_servers() == {}
    assert reloaded.collect_hooks_files() == []
    assert reloaded.collect_agents_dirs() == []

    # Re-enable plugin -> restores all 4 extension types.
    reenabled = reloaded.set_enabled("acme-kit", True)
    assert reenabled.enabled is True
    assert reloaded.collect_skill_dirs() == [(installed.root / "skills").resolve()]
    assert "acme-docs" in reloaded.collect_mcp_servers()
    assert reloaded.collect_hooks_files() == [(installed.root / "hooks.json").resolve()]
    assert reloaded.collect_agents_dirs() == [(installed.root / "agents").resolve()]

    # Remove plugin -> deletes files and registry entry cleanly.
    assert reloaded.remove("acme-kit") is True
    assert not installed.root.exists()
    assert reloaded.list_plugins() == []
    assert reloaded.collect_skill_dirs() == []
    assert reloaded.remove("acme-kit") is False


def test_plugin_manager_root_manifest_and_security_validation(tmp_path: Path) -> None:
    plugins_dir = tmp_path / "plugins"
    manager = PluginManager(plugins_dir=plugins_dir)

    # Root plugin.json fallback works.
    root_bundle = _create_full_plugin_bundle(
        tmp_path / "src_root",
        name="root-plugin",
        use_dot_dir=False,
    )
    installed = manager.install_local(root_bundle)
    assert installed.manifest.name == "root-plugin"

    # Traversal in manifest path is rejected.
    bad_bundle = tmp_path / "bad_bundle"
    bad_bundle.mkdir()
    (bad_bundle / "plugin.json").write_text(
        json.dumps({"name": "bad-plugin", "skills_dir": "../outside"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="escapes plugin root"):
        manager.install_local(bad_bundle)

    # Invalid plugin name is rejected by Pydantic model validation.
    with pytest.raises(ValueError, match="Invalid plugin name"):
        PluginManifest(name="../evil")

    # Enabling unknown plugin raises KeyError.
    with pytest.raises(KeyError):
        manager.set_enabled("does-not-exist", True)
