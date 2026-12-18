"""Unit tests for Track 1A (readable_roots / path-grant RPCs) and Track 4 (retention policy)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

import codex_protocol
from codex_protocol import (
    PROTECTED_PROJECT_CONFIG_KEYS,
    CodexConfig,
    PermissionPathAccess,
    PermissionPathGrantParams,
    PermissionPathGrantResult,
    PermissionPathListParams,
    PermissionPathListResult,
    PermissionPathRevokeParams,
    PermissionPathRevokeResult,
    PermissionProfile,
    ThreadPruneParams,
    ThreadPruneResult,
)


def test_permission_profile_readable_roots_default_and_round_trip() -> None:
    profile = PermissionProfile(name="dev")
    assert profile.readable_roots == []
    assert profile.writable_roots == []
    assert ".git" in profile.read_only_paths

    profile_with_roots = PermissionProfile(
        name="custom",
        writable_roots=["/workspace"],
        readable_roots=["/shared/docs", "/opt/sdk"],
    )
    restored = PermissionProfile.model_validate_json(profile_with_roots.model_dump_json())
    assert restored == profile_with_roots
    assert restored.readable_roots == ["/shared/docs", "/opt/sdk"]
    assert restored.read_only_paths == profile.read_only_paths


def test_codex_config_sandbox_and_retention_defaults() -> None:
    cfg = CodexConfig()
    assert cfg.sandbox_extra_readable_roots == []
    assert cfg.sandbox_extra_writable_roots == []
    assert cfg.session_retention_days is None
    assert cfg.max_retained_sessions is None
    assert cfg.retention_archived_only is False


@pytest.mark.parametrize("bad_value", [0, -1, -100])
def test_codex_config_retention_validation_rejects_non_positive(bad_value: int) -> None:
    with pytest.raises(ValidationError):
        CodexConfig(session_retention_days=bad_value)
    with pytest.raises(ValidationError):
        CodexConfig(max_retained_sessions=bad_value)


def test_codex_config_retention_accepts_positive_values() -> None:
    cfg = CodexConfig(
        sandbox_extra_readable_roots=["/data/ref"],
        sandbox_extra_writable_roots=["/data/out"],
        session_retention_days=30,
        max_retained_sessions=100,
        retention_archived_only=True,
    )
    restored = CodexConfig.model_validate_json(cfg.model_dump_json())
    assert restored.sandbox_extra_readable_roots == ["/data/ref"]
    assert restored.sandbox_extra_writable_roots == ["/data/out"]
    assert restored.session_retention_days == 30
    assert restored.max_retained_sessions == 100
    assert restored.retention_archived_only is True


def test_protected_project_config_keys_include_sandbox_and_retention() -> None:
    expected = {
        "sandbox_extra_readable_roots",
        "sandbox_extra_writable_roots",
        "session_retention_days",
        "max_retained_sessions",
        "retention_archived_only",
    }
    assert expected.issubset(PROTECTED_PROJECT_CONFIG_KEYS)


def test_permission_path_grant_models_round_trip() -> None:
    access: PermissionPathAccess = "ro"
    default_params = PermissionPathGrantParams(path="/shared/ro")
    assert default_params.access == access
    assert default_params.profile is None
    assert (
        PermissionPathGrantParams.model_validate_json(default_params.model_dump_json())
        == default_params
    )

    rw_params = PermissionPathGrantParams(path="/shared/rw", access="rw", profile="work")
    assert PermissionPathGrantParams.model_validate_json(rw_params.model_dump_json()) == rw_params

    with pytest.raises(ValidationError):
        PermissionPathGrantParams.model_validate({"path": "/tmp", "access": "all"})

    result = PermissionPathGrantResult(
        path="/shared/rw",
        access="rw",
        profile="work",
        readable_roots=["/shared/ro"],
        writable_roots=["/shared/rw"],
    )
    assert PermissionPathGrantResult.model_validate_json(result.model_dump_json()) == result

    default_result = PermissionPathGrantResult(path="/shared/ro", access="ro")
    assert default_result.profile is None
    assert default_result.readable_roots == []
    assert default_result.writable_roots == []


def test_permission_path_revoke_models_round_trip() -> None:
    default_params = PermissionPathRevokeParams(path="/shared/ro")
    assert default_params.access == "all"
    assert default_params.profile is None
    assert (
        PermissionPathRevokeParams.model_validate_json(default_params.model_dump_json())
        == default_params
    )

    for mode in ("ro", "rw", "all"):
        params = PermissionPathRevokeParams.model_validate(
            {"path": "/shared", "access": mode, "profile": "dev"}
        )
        assert PermissionPathRevokeParams.model_validate_json(params.model_dump_json()) == params

    with pytest.raises(ValidationError):
        PermissionPathRevokeParams.model_validate({"path": "/tmp", "access": "none"})

    result = PermissionPathRevokeResult(
        path="/shared/ro",
        removed=True,
        profile="dev",
        readable_roots=[],
        writable_roots=["/workspace"],
    )
    assert PermissionPathRevokeResult.model_validate_json(result.model_dump_json()) == result


def test_permission_path_list_models_round_trip() -> None:
    default_params = PermissionPathListParams()
    assert default_params.profile is None
    assert (
        PermissionPathListParams.model_validate_json(default_params.model_dump_json())
        == default_params
    )

    params = PermissionPathListParams(profile="readonly")
    assert PermissionPathListParams.model_validate_json(params.model_dump_json()) == params

    default_result = PermissionPathListResult()
    assert default_result.profile is None
    assert default_result.readable_roots == []
    assert default_result.writable_roots == []

    result = PermissionPathListResult(
        profile="readonly",
        readable_roots=["/docs"],
        writable_roots=[],
    )
    assert PermissionPathListResult.model_validate_json(result.model_dump_json()) == result


def test_thread_prune_models_defaults_validation_and_round_trip() -> None:
    default_params = ThreadPruneParams()
    assert default_params.retention_days is None
    assert default_params.max_sessions is None
    assert default_params.archived_only is None
    assert default_params.dry_run is False
    assert (
        ThreadPruneParams.model_validate_json(default_params.model_dump_json()) == default_params
    )

    params = ThreadPruneParams(
        retention_days=14,
        max_sessions=50,
        archived_only=True,
        dry_run=True,
    )
    assert ThreadPruneParams.model_validate_json(params.model_dump_json()) == params

    for bad_value in (0, -1):
        with pytest.raises(ValidationError):
            ThreadPruneParams(retention_days=bad_value)
        with pytest.raises(ValidationError):
            ThreadPruneParams(max_sessions=bad_value)

    default_result = ThreadPruneResult()
    assert default_result.pruned_thread_ids == []
    assert default_result.skipped_active_ids == []
    assert default_result.freed_bytes == 0
    assert default_result.dry_run is False

    result = ThreadPruneResult(
        pruned_thread_ids=["thr_1", "thr_2"],
        skipped_active_ids=["thr_3"],
        freed_bytes=4096,
        dry_run=True,
    )
    assert ThreadPruneResult.model_validate_json(result.model_dump_json()) == result


def test_new_exports_in_protocol_all() -> None:
    expected_exports = {
        "PermissionPathAccess",
        "PermissionPathGrantParams",
        "PermissionPathGrantResult",
        "PermissionPathListParams",
        "PermissionPathListResult",
        "PermissionPathRevokeParams",
        "PermissionPathRevokeResult",
        "ThreadPruneParams",
        "ThreadPruneResult",
    }
    assert expected_exports.issubset(set(codex_protocol.__all__))
    for name in expected_exports:
        assert hasattr(codex_protocol, name)
