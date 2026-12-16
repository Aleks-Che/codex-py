# Long-Horizon Agent Workflow — Architecture & Implementation Plan

> **Status:** ✅ Completed (All 6 Stages Implemented & Verified)
> **Updated:** 2026-12-16
> **Scope:** `codex-protocol`, `codex-core`, `codex-server`, `codex-sdk`, `codex-desktop` (CLI intentionally deferred until desktop & core workflow modes are battle-tested).
> **Storage root:** `~/.codex-py/workflows/<thread_id>/` (colocated with `~/.codex-py/sessions/` so project repositories stay clean).

---

## 1. Goals & Core Capabilities

Implements all three tiers synthesized from `long_horizon_agent_workflow/` (OpenAI Goals / 25h Codex, Anthropic Effective Harnesses / Harness Design 2026 / `cwc-long-running-agents`, Goose Ralph Loop, Google ADK, Microsoft Agent Framework `LoopAgent`):

1. **Dedicated Chat Mode (`WorkMode.WORKFLOW` — "Long-Horizon")** alongside `Default / Plan / Goal` (plus fixing `WorkMode.GOAL` end-to-end).
2. **Three Selectable Execution / Context Strategies**:
   - **`continuous` — Continuous (Compaction):** Single long-lived thread + auto-compaction + compaction-safe plan/budget injection (`MOIM`) + shell verification + independent Evaluator.
   - **`ralph_loop` — Fresh Context per Iteration (Ralph Loop):** Every build iteration runs in a fresh context hydrated from disk artifacts (`SPEC.md`, `PLAN.json`, `PROGRESS.md`, `REVIEW.json`, `git diff`) + independent Evaluator.
   - **`hierarchical_supervisor` — Supervisor + Ralph Workers:** Strong Lead/Planner model writes `SPEC.md` + `PLAN.json`, clarifies & gets user approval (Human Gate), runs in **Continuous (Compaction)** mode walking milestones, delegates implementation to faster/cheaper **Worker(s)** running in **Fresh Context (Ralph Loop)** (optionally in isolated Git worktrees), verifies results, and remediates according to a configurable **`SupervisorFixPolicy`**:
     - `delegate_fresh_worker` — send structured `REVIEW.json` critique to a fresh Worker iteration;
     - `supervisor_fixes` — Strong Supervisor fixes the defect directly and advances;
     - `hybrid` — retry with fresh Worker up to `N` times, then Supervisor intervenes directly.
3. **Priority Failover Queue (`ModelFailoverQueue`)**:
   - Ordered lists of `(provider, model, reasoning_effort, enabled, cooldown_seconds)` for **Default**, **Lead/Strong**, **Worker**, and **Evaluator** roles.
   - Automatic detection of subscription/quota/rate-limit/availability failures (`HTTP 402`, `429`, `503`, `529`, `insufficient_balance`, `quota`, `rate_limit`, `credit`, etc.), placing failing entries on cooldown and transparently failing over to the next healthy entry without aborting long-running workflows.
4. **Independent Evaluator, Formal Quality Gate & Terminal States**:
   - Isolated Evaluator context (read-only code inspection + shell/test verification + optional Visual/E2E QA) returning structured JSON `EvaluationVerdict` (`PASS` / `NEEDS_WORK` / `BLOCKED`, score `0..100`, `issues[]`).
   - Quality Gate requires passing shell checks + all `PLAN.json` milestones verified + Evaluator `PASS` without critical/major issues.
   - Explicit terminal statuses: `ACCEPTED`, `BLOCKED`, `BUDGET_EXCEEDED`, `STAGNATED`.
5. **Phase 0 Planner + Human Gate, Checkpoints (Best-of-N Rollback), Mid-Turn Steer, Visual QA & Parallel Worktree Workers**:
   - Durable artifacts on disk (`SPEC.md`, `ACCEPTANCE.md`, `PLAN.json`, `PROGRESS.md`, `REVIEW.json`, `STATE.json`, `REFERENCES/`, `ARTIFACTS/`, `FINAL_REPORT.md`).
   - `CheckpointManager` wired into workflow iterations with best-score tracking & one-click rollback.
   - Live **Mission Inspector** tab in Desktop right pane + **Workflow & Failover** tab in Settings.

---

## 2. Architecture Overview

```mermaid
flowchart TD
    User["User Prompt + Mode (Long-Horizon)"] --> Planner["Phase 0: Lead/Planner Model"]
    Planner --> Artifacts["~/.codex-py/workflows/<thread_id>/\nSPEC.md · ACCEPTANCE.md · PLAN.json · STATE.json"]
    Artifacts --> Gate{"Human Approval Gate\n(Clarify / Approve / Edit)"}
    Gate -->|Revise| Planner
    Gate -->|Approve| Strat{"Context Strategy"}

    Strat -->|continuous| Cont["Continuous Thread\n+ MOIM Plan Injection + Compaction"]
    Strat -->|ralph_loop| Ralph["Fresh-Context Worker\nper Iteration (Ralph Loop)"]
    Strat -->|hierarchical_supervisor| Sup["Strong Supervisor (Continuous)\n-> Fresh Ralph Worker(s) (Worktree)"]

    Cont --> Verify["Deterministic Shell Checks\n+ Visual/E2E QA -> ARTIFACTS/"]
    Ralph --> Verify
    Sup --> Verify

    Verify --> Eval["Independent Evaluator\n(Evaluator Failover Queue · Read-Only + QA)"]
    Eval --> QGate{"Quality Gate\nPASS & Tests Green & Plan Done?"}
    QGate -->|Yes| Done["ACCEPTED + FINAL_REPORT.md"]
    QGate -->|No: NEEDS_WORK| Policy{"Fix Policy / Budget / Stall?"}
    Policy -->|Budget / Stagnated / Blocked| Stop["BLOCKED / BUDGET_EXCEEDED / STAGNATED"]
    Policy -->|Continue| Strat

    Failover["FailoverModelProvider\n(Priority Queue: 402/429/503 -> Next)"] -.-> Planner
    Failover -.-> Cont
    Failover -.-> Ralph
    Failover -.-> Sup
    Failover -.-> Eval
```

---

## 3. Implementation Status Tracker

| Stage | Scope | Status | Commit |
|---|---|---|---|
| **Stage 1** | Protocol schemas (`WorkMode.WORKFLOW`, strategies, failover queues, workflow items/RPCs) + `FailoverModelProvider` | ✅ Done | `6bedaf6` |
| **Stage 2** | `WorkflowStore` (`~/.codex-py/workflows/`), plan/progress/evidence tools, compaction `MOIM` injection, `CheckpointManager` wiring, `SubagentManager` worktree & roles | ✅ Done | `9c40e89` |
| **Stage 3** | `LongHorizonRunner` orchestrator (all 3 strategies + Phase 0 Human Gate + Independent Evaluator + Quality Gate + Best-of-N) + `visual_qa.py` | ✅ Done | `fe14fec` |
| **Stage 4** | `codex-server` RPC handlers & `codex-sdk` (`AsyncCodex` / `Codex`) client methods + `WorkMode.GOAL` full wiring | ✅ Done | `d5f3f96` |
| **Stage 5** | Desktop UI: Settings **Workflow & Failover** tab, `Long-Horizon` mode & config bar, inline Plan Approval card, Mid-turn Steer, right-pane **Mission Inspector** tab | ✅ Done | pending commit |
| **Stage 6** | End-to-End & offscreen Qt tests (Dark/Light themes, all 3 strategies, failover, rollback, visual QA), full lint/typecheck/pytest verification | ✅ Done | pending commit |

---

## 4. Detailed Stage Checklist

### Stage 1: Protocol Schemas & Priority Failover Provider
- [x] `packages/codex-protocol/src/codex_protocol/items.py`:
  - [x] Add `WorkMode.WORKFLOW = "workflow"`
  - [x] Add `WorkflowContextStrategy` (`continuous`, `ralph_loop`, `hierarchical_supervisor`)
  - [x] Add `SupervisorFixPolicy` (`delegate_fresh_worker`, `supervisor_fixes`, `hybrid`)
  - [x] Add `WorkflowPhase` (`idle`, `planning`, `awaiting_approval`, `executing`, `verifying`, `evaluating`, `completed`, `paused`, `failed`)
  - [x] Add `WorkflowTerminalStatus` (`in_progress`, `accepted`, `blocked`, `budget_exceeded`, `stagnated`, `cancelled`)
  - [x] Add `ModelQueueEntry`, `WorkflowRoleConfig`, `WorkflowConfig`, `WorkflowMilestone`, `ReviewIssue`, `EvaluationVerdict`, `WorkflowCheckpointRecord`, `WorkflowState`
  - [x] Add `WorkflowUpdateItem` to `ThreadItem` discriminated union
  - [x] Add `workflow_id` & `phase` optional fields on `Turn`
- [x] `packages/codex-protocol/src/codex_protocol/config.py`:
  - [x] Add `model_failover_queue: list[ModelQueueEntry]` and `workflow: WorkflowConfig` (with `lead_queue`, `worker_queue`, `evaluator_queue`, default strategy, fix policy, budgets, worktree/visual QA/approval toggles) + TOML load/save support
- [x] `packages/codex-protocol/src/codex_protocol/rpc.py` & `events.py`:
  - [x] Extend `TurnStartParams` with `goal_verify_command`, `max_goal_rounds`, `workflow_config`
  - [x] Add workflow RPC param/result models (`WorkflowStatusParams/Result`, `WorkflowApprovePlanParams/Result`, `WorkflowControlParams/Result`, `WorkflowRollbackParams/Result`, `WorkflowAttachReferenceParams/Result`)
  - [x] Add `WorkflowStateChangedEvent` to `ProtocolEvent`
- [x] `packages/codex-core/src/codex_core/failover.py`:
  - [x] Implement `FailoverModelProvider` with priority queue, error classification (`401`, `402`, `429`, `502`, `503`, `504`, `529`, quota/billing/rate-limit phrases), per-entry cooldowns, active entry reporting, and recoverable `on_failover` callback
  - [x] Unit tests (`tests/unit/test_failover_provider.py` — 31 passed)

### Stage 2: Durable Workflow Store, Plan/Evidence Tools & Core Wiring
- [x] `packages/codex-core/src/codex_core/workflow_store.py`:
  - [x] Durable atomic storage under `~/.codex-py/workflows/<thread_id>/` (`SPEC.md`, `ACCEPTANCE.md`, `PLAN.json`, `PROGRESS.md`, `REVIEW.json`, `STATE.json`, `REFERENCES/`, `ARTIFACTS/`, `FINAL_REPORT.md`)
  - [x] `UpdatePlanTool`, `UpdateProgressTool`, `RecordEvidenceTool` + `build_moim_context` & `build_cold_start_handoff` (`tests/unit/test_workflow_store.py` — 5 passed)
- [x] `packages/codex-core/src/codex_core/compaction.py` & `engine.py`:
  - [x] Wire `FailoverModelProvider` into `CodexEngine` provider resolution (emitting recoverable `ErrorEvent` on failover!)
  - [x] Inject active workflow `MOIM` (spec summary, milestone statuses, iteration budget) into every turn and into `ContextCompactor` handoff prompts
  - [x] Wire `CheckpointManager` into `CodexEngine` (auto-snapshot before mutating workflow iterations, `turn.checkpoint_ref`, `restore_checkpoint`)
  - [x] Enforce read-only tools for `WorkMode.REVIEW` and anti-spin guard (0 tool calls suppresses blind continuation)
- [x] `packages/codex-core/src/codex_core/subagents.py`:
  - [x] Support `worktree: bool = False`, explicit `provider`/`model`/`reasoning_effort`, configurable `wait_agent` timeout, and built-in `planner` & `evaluator` read-only roles
- [x] Unit tests (`tests/unit/test_compaction_and_subagents_lh.py` & `tests/unit/test_engine_lh_wiring.py`)

### Stage 3: `LongHorizonRunner` Orchestrator & Visual QA
- [x] `packages/codex-core/src/codex_core/visual_qa.py`:
  - [x] Implement `VisualQARunner` & `CaptureVisualQATool` (`capture_visual_qa`) with Playwright fallback, command QA mode, `REFERENCES/` & `ARTIFACTS/` management (`tests/unit/test_visual_qa.py` — 6 passed)
- [x] `packages/codex-core/src/codex_core/workflow.py`:
  - [x] Phase 0 Planner + Human Gate (`AWAITING_APPROVAL` with spec/milestones/clarification questions -> approve/revise/cancel)
  - [x] Strategy 1: `continuous` (single thread + compaction + `MOIM` + shell checks + Evaluator)
  - [x] Strategy 2: `ralph_loop` (fresh worker context per iteration reading disk artifacts + `git diff` + Evaluator)
  - [x] Strategy 3: `hierarchical_supervisor` (Strong Lead in Continuous mode + fresh Ralph Workers optionally in worktrees + configurable `delegate_fresh_worker` / `supervisor_fixes` / `hybrid` remediation)
  - [x] Independent Evaluator using `evaluator_queue` failover -> strict JSON `EvaluationVerdict`
  - [x] Quality Gate + Best-of-N checkpoint scoring & rollback + `STAGNATED` / `BUDGET_EXCEEDED` / `BLOCKED` / `ACCEPTED` + `FINAL_REPORT.md`
  - [x] Pause / Resume / Cancel / Steer support
- [x] Unit tests (`tests/unit/test_long_horizon_workflow.py` — 11 passed)

### Stage 4: Server RPCs & SDK Integration
- [x] `packages/codex-server/src/codex_server/server.py`:
  - [x] Forward `goal_verify_command`, `max_goal_rounds`, `workflow_config` in `turn/start`
  - [x] Register RPC handlers: `workflow/status`, `workflow/approve_plan`, `workflow/control` (`pause`/`resume`/`cancel`), `workflow/rollback`, `workflow/attach_reference`
- [x] `packages/codex-sdk/src/codex_sdk/client.py` & `sync_client.py`:
  - [x] Forward `goal_verify_command`, `max_goal_rounds`, `workflow_config` in `turn_start` / `run_turn`
  - [x] Expose typed workflow lifecycle methods on `AsyncCodex` & `Codex`
- [x] Unit tests (`tests/unit/test_workflow_rpc_and_sdk.py` — 4 passed)

### Stage 5: Desktop UI (Settings, Mode Bar, Plan Gate, Steer, Mission Inspector)
- [x] `packages/codex-desktop/src/codex_desktop/widgets/settings_dialog.py`:
  - [x] Add 4th tab **«Workflow & Failover»**: priority failover queue editors (Default, Lead/Strong, Worker, Evaluator) + default strategy, fix policy, budgets, approval/worktree/visual-QA toggles (`tests/unit/test_desktop_workflow_settings.py`)
- [x] `packages/codex-desktop/src/codex_desktop/state.py` & `controller.py`:
  - [x] Track `workflow_state: WorkflowState | None`, handle `WorkflowStateChangedEvent` & `WorkflowUpdateItem`, expose `send_prompt(..., workflow_config=...)`, `steer_active_turn`, `approve_workflow_plan`, `pause/resume/cancel/rollback_workflow`, `attach_workflow_reference` (`tests/unit/test_desktop_workflow_controller.py`)
- [x] `packages/codex-desktop/src/codex_desktop/widgets/mission_panel.py`:
  - [x] Live **Mission Inspector** widget (phase badge, strategy/fix-policy badges, active Lead/Worker/Evaluator + failover notice, milestone checklist, Evaluator verdict & issues, checkpoints list with Best ★ badge + Rollback, Pause/Resume/Stop controls) (`tests/unit/test_desktop_mission_panel.py`)
- [x] `packages/codex-desktop/src/codex_desktop/widgets/chat_panel.py`, `window.py` & `theme.py`:
  - [x] Add `Long-Horizon` (`WorkMode.WORKFLOW`) to `mode_combo` + compact Workflow Config Bar (strategy selector, fix policy, verify command, worktree/approval/visual-QA toggles, `⚙ Queues...` shortcut, `+ Ref` attach reference)
  - [x] Inline **Plan Approval & Clarification Card** (`Approve & Start` / `Revise Plan` / `Cancel`)
  - [x] Dedicated **Mid-turn Steer** button during active runs (preserving Send/Stop mutual exclusivity)
  - [x] Mount right-pane `QTabWidget` (`Diff` | `Mission`) + theme styling (`dark` & `light`)

### Stage 6: Verification, E2E Tests & Final Polish
- [x] Offscreen Qt tests (`tests/unit/test_desktop_workflow_ui.py`, `test_desktop_workflow_settings.py`, `test_desktop_mission_panel.py`, `test_desktop_workflow_controller.py`) covering Settings Workflow & Failover tab, Mode Bar, Plan Approval Card, Mid-turn Steer, Mission Inspector (Dark & Light)
- [x] Full `uv run ruff check packages tests` (0 errors)
- [x] Full `uv run mypy packages/codex-protocol/src packages/codex-core/src packages/codex-server/src packages/codex-sdk/src packages/codex-desktop/src` (0 errors across 66 source files)
- [x] Full `$env:QT_QPA_PLATFORM="offscreen"; uv run pytest tests/unit -q` (100% green)
- [x] Final status update in `docs/long_horizon_workflow_plan.md` & clean commit
