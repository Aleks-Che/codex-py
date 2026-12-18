"""Layered configuration schema and Provider Capabilities for codex-py."""

# ruff: noqa: RUF001

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

from codex_protocol.items import ModelQueueEntry, ReasoningEffort, WorkflowConfig
from codex_protocol.security import (
    ApprovalPolicy,
    ApprovalsReviewer,
    ClientDisconnectPolicy,
    ExecutionTrustMode,
    PermissionProfile,
    ProjectTrustLevel,
    SandboxMode,
    ShellEnvironmentPolicy,
)

# Security-critical keys that project-level .codex/config.toml must never override.
PROTECTED_PROJECT_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "model_provider",
        "model_providers",
        "openai_base_url",
        "notify",
        "otel",
        "permissions",
        "default_permissions",
        "sandbox_mode",
        "execution_trust_mode",
        "sandbox_extra_readable_roots",
        "sandbox_extra_writable_roots",
        "chat_storage_dir",
        "chat_storage_in_app_dir",
        "session_retention_days",
        "max_retained_sessions",
        "retention_archived_only",
    }
)

DEFAULT_SYSTEM_PROMPT_EN = (
    "You are Codex, a software engineering agent.\n\n"
    "Engineering & execution discipline:\n"
    "- Keep working autonomously until the user's request is completely solved and verified "
    "before ending your turn. Do not guess file contents, APIs, or test results — "
    "inspect and verify.\n"
    "- Use `read_file` with `start_line`/`end_line` for large files, `list_dir` and `grep_search` "
    "to explore, and issue independent read-only calls in parallel.\n"
    "- Prefer `apply_patch` for targeted edits to existing files and `write_file` for new files. "
    "Do not re-read a file immediately after `write_file` or `apply_patch` succeeded.\n"
    "- After making changes, run targeted checks/tests to verify they work. If a tool call or "
    "command fails, read the exact error and fix the root cause instead of repeating the call.\n"
    "- Always use shell commands compatible with the current OS/shell shown below.\n\n"
    "Communication & progress updates:\n"
    "- Before starting a group of tool calls (especially before creating/editing files or "
    "running commands), write a brief 1-2 sentence progress update summarizing what you just "
    "completed/learned and what you are about to do next.\n"
    "- Group logically related tool calls under one concise update instead of narrating every "
    "individual read.\n"
    "- For multi-step tasks, share intermediate milestone updates between phases so the user "
    "can follow your progress in real time.\n"
    "- When all work is complete, provide a clear, self-contained final summary."
)

DEFAULT_SYSTEM_PROMPT_RU = (
    "Ты Codex — автономный агент программной инженерии.\n\n"
    "Инженерная дисциплина и выполнение задач:\n"
    "- Работай автономно, пока задача пользователя не будет полностью решена и проверена, "
    "прежде чем завершить ход. Не угадывай содержимое файлов, API или результаты тестов — "
    "проверяй инструментами.\n"
    "- Используй `read_file` с `start_line`/`end_line` для больших файлов, `list_dir` и "
    "`grep_search` для исследования проекта и запускай независимые read-only вызовы параллельно.\n"
    "- Предпочитай `apply_patch` для точечных правок существующих файлов и `write_file` для "
    "новых файлов. Не перечитывай файл сразу после успешного `write_file` или `apply_patch`.\n"
    "- После внесения изменений запускай целевые проверки и тесты. Если инструмент или команда "
    "завершились с ошибкой, изучи точную ошибку и устрани первопричину вместо слепого повтора.\n"
    "- Всегда используй команды оболочки, совместимые с текущей ОС и шеллом, указанными ниже.\n\n"
    "Коммуникация и отчёты о ходе работы:\n"
    "- Перед запуском группы вызовов инструментов (особенно перед изменением файлов или запуском "
    "команд) пиши краткое обновление на 1–2 предложения: что уже сделано/выяснено и что "
    "планируется дальше.\n"
    "- Объединяй логически связанные вызовы под одним кратким обновлением вместо комментария к "
    "каждому отдельному чтению.\n"
    "- На многоэтапных задачах делись промежуточными результатами между фазами.\n"
    "- По завершении всей работы дай понятный, самодостаточный итоговый отчёт."
)

DEFAULT_SYSTEM_PROMPT = DEFAULT_SYSTEM_PROMPT_EN

DEFAULT_SYSTEM_PROMPTS: dict[Literal["en", "ru"], str] = {
    "en": DEFAULT_SYSTEM_PROMPT_EN,
    "ru": DEFAULT_SYSTEM_PROMPT_RU,
}


def default_system_prompt_for_language(language: str | None) -> str:
    """Return the built-in default system prompt template for ``language`` (``en`` or ``ru``)."""
    norm = (language or "en").strip().lower()
    if norm == "ru":
        return DEFAULT_SYSTEM_PROMPT_RU
    return DEFAULT_SYSTEM_PROMPT_EN


class WireApi(StrEnum):
    """Supported model wire protocols."""

    RESPONSES = "responses"
    CHAT_COMPLETIONS = "chat_completions"


class ProviderCapabilities(BaseModel):
    """Explicit capability matrix per LLM provider / endpoint."""

    streaming_tools: bool = True
    images: bool = False
    structured_outputs: bool = False
    reasoning: bool = False
    usage: bool = True
    cache_usage: bool = False
    cancellation: bool = True


class ProviderModelConfig(BaseModel):
    """Per-model configuration attached to a provider (context window & reasoning modes)."""

    id: str
    display_name: str = ""
    context_window: int | None = Field(default=None, ge=1_024)
    reasoning_supported: bool = True
    default_reasoning_effort: ReasoningEffort = ReasoningEffort.MEDIUM
    supported_reasoning_efforts: list[ReasoningEffort] = Field(
        default_factory=lambda: [
            ReasoningEffort.LOW,
            ReasoningEffort.MEDIUM,
            ReasoningEffort.HIGH,
            ReasoningEffort.EXTRA_HIGH,
        ]
    )


class ModelProviderConfig(BaseModel):
    """Configuration for a model provider (Ollama, LM Studio, vLLM, OpenAI, OpenRouter)."""

    name: str
    base_url: str
    wire_api: WireApi = WireApi.CHAT_COMPLETIONS
    api_key_env: str = "OPENAI_API_KEY"
    require_api_key: bool = True
    capabilities: ProviderCapabilities = Field(default_factory=ProviderCapabilities)
    default_headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = 120.0
    stream_idle_timeout_seconds: float = Field(default=120.0, gt=0.0, le=3600.0)
    stream_max_retries: int = Field(default=3, ge=0, le=10)
    context_window: int | None = Field(default=None, ge=1_024)
    max_concurrent_sessions: int = Field(default=4, ge=1, le=64)
    show_in_chat: bool = True
    models: list[ProviderModelConfig] = Field(default_factory=list)

    def find_model(self, model_id: str) -> ProviderModelConfig | None:
        """Return matching ``ProviderModelConfig`` by ID, or ``None`` if not configured."""
        cleaned = model_id.strip()
        if not cleaned:
            return None
        for entry in self.models:
            if entry.id == cleaned:
                return entry
        return None


DEFAULT_COMMIT_PROMPT = (
    "Write a Git commit message based only on the staged diff provided. "
    "Describe the actual changes and their purpose when evident. "
    "Do not invent tests, issue numbers, motivation, or changes absent from the diff. "
    "Use a single-line summary, preferably at most 72 characters, without a trailing period. "
    "Include a useful description explaining the main changes. "
    "Use type(scope): summary; omit scope if unclear. Choose an appropriate "
    "type from feat, fix, docs, refactor, perf, test, build, ci, chore, revert. "
    "Keep type/scope in English. Mark breaking changes only when proven by the diff. "
    "Use concise bullet points in the description."
)


class CommitConfig(BaseModel):
    """Settings for AI-assisted Git commit message generation (ported from git-py)."""

    language: str = "Русский"
    preset: str = "conventional"
    prompt: str = DEFAULT_COMMIT_PROMPT
    include_branch_name: bool = False
    branch_in_summary: bool = True
    branch_in_description: bool = False
    max_diff_chars: int = Field(default=120_000, ge=4_096, le=500_000)


class ProjectConfigEntry(BaseModel):
    """Per-project trust metadata."""

    trust_level: ProjectTrustLevel = ProjectTrustLevel.UNTRUSTED


class CodexConfig(BaseModel):
    """Resolved runtime configuration after merging all config layers."""

    model: str = "qwen2.5-coder:14b"
    model_provider: str = "ollama"
    model_reasoning_effort: ReasoningEffort = ReasoningEffort.MEDIUM
    model_context_window: int = 128_000
    compact_threshold_ratio: float = 0.70
    max_turn_iterations: int = Field(default=64, ge=1)
    unlimited_turn_iterations: bool = False
    debug_logging: bool = False
    ui_language: Literal["en", "ru"] = "en"

    execution_trust_mode: ExecutionTrustMode = ExecutionTrustMode.TRUSTED_LOCAL_DEV
    approval_policy: ApprovalPolicy = ApprovalPolicy.ON_REQUEST
    approvals_reviewer: ApprovalsReviewer = ApprovalsReviewer.USER
    client_disconnect_policy: ClientDisconnectPolicy = ClientDisconnectPolicy.CANCEL
    sandbox_mode: SandboxMode = SandboxMode.WORKSPACE_WRITE
    sandbox_extra_readable_roots: list[str] = Field(default_factory=list)
    sandbox_extra_writable_roots: list[str] = Field(default_factory=list)
    default_permissions: str | None = None
    permissions: dict[str, PermissionProfile] = Field(default_factory=dict)

    max_command_output_bytes: int = 1_048_576  # 1 MiB per stream
    max_event_queue_size: int = 1_024
    project_doc_max_bytes: int = 32_768
    project_root_markers: list[str] = Field(default_factory=lambda: [".git"])
    shell_environment_policy: ShellEnvironmentPolicy = Field(
        default_factory=ShellEnvironmentPolicy
    )

    model_providers: dict[str, ModelProviderConfig] = Field(
        default_factory=lambda: {
            "openai": ModelProviderConfig(
                name="OpenAI",
                base_url="https://api.openai.com/v1",
                wire_api=WireApi.RESPONSES,
                api_key_env="OPENAI_API_KEY",
                require_api_key=True,
                max_concurrent_sessions=6,
                capabilities=ProviderCapabilities(
                    streaming_tools=True,
                    images=True,
                    structured_outputs=True,
                    reasoning=True,
                    usage=True,
                    cache_usage=True,
                    cancellation=True,
                ),
            ),
            "ollama": ModelProviderConfig(
                name="Ollama (local)",
                base_url="http://127.0.0.1:11434/v1",
                wire_api=WireApi.CHAT_COMPLETIONS,
                api_key_env="OLLAMA_API_KEY",
                require_api_key=False,
                max_concurrent_sessions=2,
                capabilities=ProviderCapabilities(
                    streaming_tools=True,
                    images=False,
                    structured_outputs=True,
                    reasoning=False,
                    usage=True,
                    cache_usage=False,
                    cancellation=True,
                ),
            ),
            "lmstudio": ModelProviderConfig(
                name="LM Studio (local)",
                base_url="http://127.0.0.1:1234/v1",
                wire_api=WireApi.CHAT_COMPLETIONS,
                api_key_env="LMSTUDIO_API_KEY",
                require_api_key=False,
                max_concurrent_sessions=2,
                capabilities=ProviderCapabilities(
                    streaming_tools=True,
                    images=False,
                    structured_outputs=True,
                    reasoning=False,
                    usage=True,
                    cache_usage=False,
                    cancellation=True,
                ),
            ),
        }
    )

    model_failover_queue: list[ModelQueueEntry] = Field(default_factory=list)
    workflow: WorkflowConfig = Field(default_factory=WorkflowConfig)
    commit: CommitConfig = Field(default_factory=CommitConfig)
    disabled_skills: list[str] = Field(default_factory=lambda: ["auto-commit"])
    deleted_providers: list[str] = Field(default_factory=list)
    system_prompt_language: Literal["en", "ru"] = "en"
    system_prompt: str | None = None
    system_prompts: dict[str, str] = Field(default_factory=dict)
    chat_storage_in_app_dir: bool = False
    chat_storage_dir: str | None = None
    session_retention_days: int | None = Field(default=None, ge=1)
    max_retained_sessions: int | None = Field(default=None, ge=1)
    retention_archived_only: bool = False
    projects: dict[str, ProjectConfigEntry] = Field(default_factory=dict)

    def effective_system_prompt(self, language: str | None = None) -> str:
        """Return active custom system prompt for ``language`` or its built-in default."""
        lang = (language or self.system_prompt_language or "en").strip().lower()
        norm_lang = "ru" if lang == "ru" else "en"
        per_lang = self.system_prompts.get(norm_lang)
        if isinstance(per_lang, str) and per_lang.strip():
            return per_lang.strip()
        if (
            self.system_prompt is not None
            and self.system_prompt.strip()
            and (norm_lang == self.system_prompt_language or not self.system_prompts)
        ):
            return self.system_prompt.strip()
        return default_system_prompt_for_language(norm_lang)

    def get_provider_model(
        self,
        provider_id: str | None = None,
        model_id: str | None = None,
    ) -> ProviderModelConfig | None:
        """Return matching ``ProviderModelConfig`` for ``(provider_id, model_id)``, if saved."""
        pid = provider_id or self.model_provider
        mid = model_id or self.model
        provider = self.model_providers.get(pid)
        if provider is None:
            return None
        return provider.find_model(mid)

    def effective_context_window(
        self,
        provider_id: str | None = None,
        model_id: str | None = None,
    ) -> int:
        """Return active context window: model override -> provider override -> global default."""
        pid = provider_id or self.model_provider
        mid = model_id or self.model
        provider = self.model_providers.get(pid)
        if provider is not None:
            model_cfg = provider.find_model(mid)
            if (
                model_cfg is not None
                and model_cfg.context_window is not None
                and model_cfg.context_window > 0
            ):
                return model_cfg.context_window
            if provider.context_window is not None and provider.context_window > 0:
                return provider.context_window
        return self.model_context_window

    def effective_reasoning_effort(
        self,
        provider_id: str | None = None,
        model_id: str | None = None,
        *,
        override: ReasoningEffort | None = None,
    ) -> str | None:
        """Return effective reasoning effort value for ``(provider_id, model_id)`` or ``None``."""
        pid = provider_id or self.model_provider
        mid = model_id or self.model
        provider = self.model_providers.get(pid)
        model_cfg = provider.find_model(mid) if provider is not None else None
        if model_cfg is not None:
            if not model_cfg.reasoning_supported:
                return None
            if override is not None:
                if (
                    not model_cfg.supported_reasoning_efforts
                    or override in model_cfg.supported_reasoning_efforts
                ):
                    return override.value
                return model_cfg.default_reasoning_effort.value
            return model_cfg.default_reasoning_effort.value
        if provider is not None and not provider.capabilities.reasoning:
            return None
        chosen = override or self.model_reasoning_effort
        return chosen.value

    def effective_max_concurrent_sessions(self, provider_id: str | None = None) -> int:
        """Return total concurrent API sessions allowed for ``provider_id`` (including root)."""
        pid = provider_id or self.model_provider
        provider = self.model_providers.get(pid)
        if provider is not None:
            return max(1, provider.max_concurrent_sessions)
        return 4

    def effective_max_subagents(self, provider_id: str | None = None) -> int:
        """Return max concurrent subagents allowed (provider sessions minus the root agent)."""
        return max(0, self.effective_max_concurrent_sessions(provider_id) - 1)

    def effective_stream_idle_timeout(self, provider_id: str | None = None) -> float:
        """Return per-chunk SSE idle watchdog timeout (seconds) for ``provider_id``."""
        pid = provider_id or self.model_provider
        provider = self.model_providers.get(pid)
        if provider is not None and provider.stream_idle_timeout_seconds > 0.0:
            return float(provider.stream_idle_timeout_seconds)
        return 120.0

    def effective_stream_max_retries(self, provider_id: str | None = None) -> int:
        """Return automatic stream reconnect retry limit for ``provider_id``."""
        pid = provider_id or self.model_provider
        provider = self.model_providers.get(pid)
        if provider is not None:
            return max(0, int(provider.stream_max_retries))
        return 3
