from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk
from codex_protocol import MentionInput, TextInput


class _AttachmentReadingProvider:
    name = "attachment-reader"

    def __init__(self, attachment: Path, sibling: Path, cwd: Path) -> None:
        self._attachment = attachment
        self._sibling = sibling
        self._cwd = cwd
        self.engine: CodexEngine | None = None
        self.attachment_results: list[str] = []
        self.sibling_results: list[str] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        assert self.engine is not None
        read_tool = self.engine.tools.get("read_file")
        assert read_tool is not None
        attached = await read_tool.execute({"path": str(self._attachment)}, cwd=self._cwd)
        sibling = await read_tool.execute({"path": str(self._sibling)}, cwd=self._cwd)
        self.attachment_results.append(attached.output)
        self.sibling_results.append(sibling.output)
        yield ModelChunk(text_delta="done", finish_reason="stop")


async def test_file_attachment_grants_exact_read_access_for_follow_up_turns(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    attachment = tmp_path / "research.md"
    attachment.write_text("attached research contents", encoding="utf-8")
    sibling = tmp_path / "private.md"
    sibling.write_text("must remain inaccessible", encoding="utf-8")

    provider = _AttachmentReadingProvider(attachment, sibling, workspace)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
    )
    provider.engine = engine
    thread = await engine.start_thread(cwd=str(workspace), model="test-model")

    await engine.run_turn(
        thread_id=thread.id,
        inputs=[MentionInput(kind="file", target=str(attachment))],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Continue using the attachment")],
    )

    assert provider.attachment_results == ["attached research contents"] * 2
    assert all("Access denied" in result for result in provider.sibling_results)
    assert engine.config.sandbox_extra_readable_roots == []
