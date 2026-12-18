# Technical Spike #1: Cross-Platform OS Sandbox & Native Windows Helper Prototype

**Status**: Completed (Stage 1/2 Technical Spike)  
**Scope**: Empirical prototype of `native/codex-win-sandbox` (zero-dependency Rust + Win32 FFI) and honest cross-platform OS sandbox capability matrix & Stage 4 integration architecture for Windows, Linux, and macOS.

---

## 1. Prototype Summary (`native/codex-win-sandbox`)

To avoid heavy native build graphs, CMake toolchains, or fragile `ctypes` wrappers for complex Win32 process/security APIs, we built a standalone Rust binary with **zero external crates** (pure `std` + direct `extern "system"` FFI against `kernel32.dll`, `advapi32.dll`, and dynamic `LoadLibraryW`/`GetProcAddress` probing of `userenv.dll`):

- Manifest: `native/codex-win-sandbox/Cargo.toml` (`codex-win-sandbox = 0.1.0`, `edition = "2021"`, `[dependencies]` empty)
- Source: `native/codex-win-sandbox/src/main.rs`
- CLI Modes:
  1. `codex-win-sandbox --probe` — runs live Win32 capability checks (creates a configured Job Object, creates a Restricted Token with `DISABLE_MAX_PRIVILEGE` and `DISABLE_MAX_PRIVILEGE | LUA_TOKEN`, and probes `userenv.dll` AppContainer exports + `DeriveAppContainerSidFromAppContainerName`) and prints a structured JSON report to `stdout`.
  2. `codex-win-sandbox --cwd <dir> --mode <read-only|workspace-write> [--timeout-ms <ms>] [--allow-fallback] -- <program> [args...]` — executes a child process **fail-closed by default** inside:
     - a **Win32 Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` + `JobObjectBasicUIRestrictions` blocking clipboard read/write, display settings, system parameters, desktop switching, and ExitWindows);
     - a **Restricted Token** (`CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)`) spawned via `CreateProcessAsUserW` with `CREATE_SUSPENDED`, bound via `AssignProcessToJobObject` *before* `ResumeThread` (eliminating grandchild escape races), and terminated via `TerminateJobObject` on timeout (exit code `124`) or completion.
     - Fallback to `CreateProcessW` (still inside the Job Object) is **disabled by default** and only permitted when `--allow-fallback` is explicitly passed for diagnostics.
  3. On non-Windows hosts (`#[cfg(not(windows))]`), emits a structured JSON error explaining the binary is Windows-only and exits with code `2`.

---

## 2. Empirical Results on Reference Windows Host

**Host Environment**:
- OS: `Microsoft Windows NT 10.0.19045.0` (Windows 10 x64, standard UAC-split interactive session)
- Toolchain: `rustc 1.97.0 (2d8144b78 2026-07-07)`, `cargo 1.97.0 (c980f4866 2026-06-30)`
- Build time: `1.29s` cold test compile, `0.66s` dev binary compile (zero network / crates.io dependency)
- Static analysis: `cargo clippy --manifest-path native/codex-win-sandbox/Cargo.toml --all-targets -- -D warnings` — **0 warnings**

### 2.1 `cargo test` Output

```text
$ cargo test --manifest-path native/codex-win-sandbox/Cargo.toml
running 9 tests
test tests::json_escaping_and_probe_serialization ... ok
test tests::parse_run_command_with_all_options ... ok
test tests::windows_argument_quoting_rules ... ok
test tests::parse_rejects_invalid_combinations_and_values ... ok
test tests::parse_probe_command ... ok
test tests::win32_probe_reports_real_capabilities ... ok
test tests::win32_job_object_and_restricted_token_creation_succeed ... ok
test tests::win32_run_sandboxed_propagates_exit_code_fail_closed ... ok
test tests::win32_run_sandboxed_enforces_timeout_and_kills_job ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.31s
```

Key verified behaviors:
- `win32_run_sandboxed_propagates_exit_code_fail_closed`: spawns real `cmd.exe /C exit 0` and `cmd.exe /C exit 7` via `CreateProcessAsUserW` with `allow_fallback = false`, confirming `CreateProcessAsUserW` works for a restricted copy of the caller's own token **without** requiring `SeAssignPrimaryTokenPrivilege` or elevation.
- `win32_run_sandboxed_enforces_timeout_and_kills_job`: spawns a 2-level process tree (`cmd.exe` -> `ping -n 10 127.0.0.1`) with `--timeout-ms 300`, confirming `WaitForSingleObject` timeout triggers `TerminateJobObject` and returns exit code `124` in ~300 ms with zero orphaned grandchildren.

### 2.2 `codex-win-sandbox --probe` Output

```json
{
  "os": "windows",
  "job_objects": true,
  "restricted_token": true,
  "appcontainer_available": true,
  "notes": [
    "Job Object created with KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION + BasicUIRestrictions",
    "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) succeeded",
    "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN) succeeded",
    "userenv.dll AppContainer exports present and DeriveAppContainerSidFromAppContainerName succeeded (S_OK)",
    "Prototype enforces token privilege drop + Job Object process-tree/UI isolation; full FS ACL & network isolation requires AppContainer in Stage 4"
  ]
}
```

### 2.3 Empirical Token Privilege & Group Comparison (`whoami`)

Running `C:\Windows\System32\whoami.exe /priv` directly vs inside `codex-win-sandbox --mode read-only`:

| Privilege | Unsandboxed Token | Sandboxed Token (`DISABLE_MAX_PRIVILEGE \| LUA_TOKEN`) |
| --- | --- | --- |
| `SeLockMemoryPrivilege` | Present (Disabled) | **Stripped** |
| `SeShutdownPrivilege` | Present (Disabled) | **Stripped** |
| `SeUndockPrivilege` | Present (Disabled) | **Stripped** |
| `SeIncreaseWorkingSetPrivilege` | Present (Disabled) | **Stripped** |
| `SeTimeZonePrivilege` | Present (Disabled) | **Stripped** |
| `SeChangeNotifyPrivilege` | Enabled | Enabled *(preserved by Win32 for path traversal)* |

**Critical empirical finding from `whoami /groups`**:
- The restricted token retains **Medium Mandatory Integrity Level** (`S-1-16-8192`) and non-admin user group memberships (e.g., `docker-users`, `Hyper-V Administrators`, `BUILTIN\Users`).
- `BUILTIN\Administrators` (`S-1-5-32-544`) is already `Group used for deny only` in a standard UAC-split session and remains deny-only in the restricted token.
- Therefore, `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)` alone is **not** a complete filesystem or network boundary against an untrusted child process.

---

## 3. Honest Security Boundary Analysis (Windows Prototype vs Stage 4 AppContainer)

### What `CreateRestrictedToken + JobObject` (Current Prototype) DOES Enforce
1. **Privilege Removal**: Strips all removable privileges (including admin/elevation privileges if the parent was elevated, via `DISABLE_MAX_PRIVILEGE | LUA_TOKEN`).
2. **Deterministic Process-Tree Containment**: `CREATE_SUSPENDED` + `AssignProcessToJobObject` before `ResumeThread` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` guarantees every child and grandchild is terminated on timeout, cancellation, or parent crash (0 orphans).
3. **Crash / Dialog Suppression**: `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` prevents Windows Error Reporting popups from hanging headless runs.
4. **UI & Clipboard Isolation**: `JobObjectBasicUIRestrictions` blocks clipboard read/write (`READCLIPBOARD | WRITECLIPBOARD`), display/system parameter mutation, desktop switching, and `ExitWindows`.
5. **Fail-Closed Execution Semantics**: Refuses to silently fall back to `CreateProcessW` unless `--allow-fallback` is explicitly requested.
6. **Extensibility for Resource Caps**: The same `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` structure trivially supports `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (fork-bomb protection) and `JOB_OBJECT_LIMIT_JOB_MEMORY` in Stage 4.

### What It Does NOT Enforce (Requires Stage 4 **AppContainer + Workspace DACLs**)
1. **Filesystem Read/Write Isolation**: Because the token still carries the user SID (`Medium` integrity), an arbitrary shell command executed inside the prototype can still read/write files owned by the current user outside the workspace (e.g., `%USERPROFILE%\.ssh`, `%USERPROFILE%\.aws`, browser profiles, other git repos) even when `--mode read-only` is passed.
   - *Note*: `codex-core`'s `PathGuard` in `packages/codex-core/src/codex_core/security.py` protects built-in file tools (`read_file`, `write_file`, `apply_patch`), **not** arbitrary child processes invoked by `run_command`.
2. **Strict Read-Only Mode for Arbitrary Processes**: Enforcing OS-level read-only access to the workspace requires running under an **AppContainer SID** (`S-1-15-2-*`) whose default DACL denies access to the entire user profile, and granting explicit `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` ACEs (for `read-only`) or `FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE` ACEs (for `workspace-write`) solely on the canonical workspace root and scratch/temp directory, with explicit Deny ACEs on `.git`/`.codex`/`.env` if needed.
3. **Network Blocking**: Restricted tokens do not block outbound TCP/UDP sockets or local named pipes (`docker-users`). **AppContainer** blocks *all* outbound network connections by default unless `INTERNET_CLIENT` / `PRIVATE_NETWORK_CLIENT_SERVER` capabilities are explicitly granted in `SECURITY_CAPABILITIES`, and blocks access to non-AppContainer named pipes and IPC objects.
4. **Known AppContainer Caveats to Plan for in Stage 4**:
   - **ACL Propagation Latency**: Adding/removing an AppContainer SID ACE recursively across a large repo with 50k files can be slow unless scoped to a dedicated per-workspace AppContainer moniker with inherited ACEs applied once (or using `SetNamedSecurityInfoW` + explicit cleanup tracking) and tested against read-only `.git` / junctions.
   - **Toolchain Compatibility**: Some Windows dev tools (Python venvs, Node.js, Git, Cargo) require read+execute access to their installation directories (`%LOCALAPPDATA%\Programs`, `C:\Program Files`, `C:\Users\<user>\.rustup`, `%TEMP%`), which must be explicitly granted read-only ACEs (or staged into an AppContainer-readable location).
   - **Loopback Proxy Exemption**: Routing sandboxed network traffic through Stage 4's local HTTP/SOCKS5 proxy on `127.0.0.1` requires either `CheckNetIsolation` / `NetworkIsolationSetAppContainerConfig` loopback exemption (requires elevation once) or a **named-pipe / Unix-domain-socket bridge** accessible to the AppContainer SID (preferred — works **without** admin privileges!).

---

## 4. Cross-Platform OS Sandbox Capability Matrix

| Capability | Windows: Stage 1/2 Prototype (`RestrictedToken + JobObject`) | Windows: Stage 4 Target (`AppContainer + JobObject + Workspace DACLs`) | Windows: WSL2 / Docker (Optional Heavyweight) | Linux: `bwrap` + `seccomp-bpf` + NetNS Proxy | macOS: `sandbox-exec` (Seatbelt SBPL) |
| --- | --- | --- | --- | --- | --- |
| **Root / Admin Required?** | No | No *(for profile creation & user-owned workspace ACLs; loopback proxy best done via pipe/UDS)* | Yes (Docker/WSL2 setup & daemon) | No *(unprivileged user namespaces; check AppArmor `unprivileged_userns_clone` on Ubuntu 24.04+)* | No |
| **Startup Latency** | ~15–40 ms | ~40–120 ms *(after one-time workspace ACE setup)* | ~300–2000 ms | ~5–20 ms | ~10–30 ms |
| **FS Read Isolation (deny `$HOME`, `.ssh`, `.aws`)** | **No** *(user SID retains access)* | **Yes** *(default-deny outside granted ACEs)* | **Yes** *(bind-mount only workspace)* | **Yes** *(minimal mount NS: `--ro-bind /usr ...`, `--tmpfs /home`, `--bind` workspace)* | **Yes** *(SBPL `(deny default)` + explicit `(allow file-read* ...)`)* |
| **FS Write Isolation (`read-only` vs `workspace-write`)** | **No** *(app-level `PathGuard` only)* | **Yes** *(RO vs RW ACEs per workspace + temp dir)* | **Yes** *(`:ro` vs `:rw` mounts)* | **Yes** *(`--ro-bind` vs `--bind` + `--ro-bind` overlay on `.git`)* | **Yes** *(SBPL `(allow file-write* (subpath ...))` + `(deny file-write* .../.git)`)* |
| **Network Isolation (Zero Direct Egress)** | **No** | **Yes** *(omit `INTERNET_CLIENT` & `PRIVATE_NETWORK` capabilities)* | **Yes** *(`--network=none` + proxy socket)* | **Yes** *(`--unshare-net` + Unix socket proxy bridge)* | **Yes** *(SBPL `(deny network*)`, allow only localhost proxy port/UDS)* |
| **Process-Tree Kill / Zero Orphans** | **Yes** *(Job Object `KILL_ON_JOB_CLOSE`)* | **Yes** *(Job Object `KILL_ON_JOB_CLOSE`)* | **Yes** *(container PID 1 reap)* | **Yes** *(`--unshare-pid` + `--die-with-parent`)* | **Partial** *(requires `-pgid` / `killpg` + process group tracking)* |
| **Syscall / UI / Privilege Hardening** | **Yes** *(stripped privs + `BasicUIRestrictions`)* | **Yes** *(AppContainer LowBox + Job UI/mem/proc limits)* | **Yes** *(seccomp + caps drop)* | **Yes** *(`--seccomp <fd>` + `--cap-drop ALL` + `--new-session`)* | **Medium** *(Seatbelt MAC policy; no custom BPF seccomp)* |
| **Platform Deprecation / Ops Risks** | None (stable Win32 since Vista) | Low (stable since Win 8; ACL hygiene & toolchain paths need care) | Heavy dependency; unavailable on many corporate laptops | Ubuntu 24.04+ AppArmor restricts unprivileged `bwrap` unless profile installed -> must detect & fail-closed | **`sandbox-exec` is marked deprecated by Apple** since macOS 10.15; still ships and functions on macOS 14/15/Apple Silicon, but has undocumented SBPL internals & could break in future macOS releases -> **mandatory startup probe + fail-closed** |

---

## 5. Platform-Specific Caveats & Mitigations

### Linux (`bwrap` + `seccomp-bpf`)
- **Unprivileged User Namespaces**: Ubuntu 24.04+ enables `kernel.apparmor_restrict_unprivileged_userns = 1`, which blocks unprivileged `bwrap` unless an AppArmor profile for `bwrap` is present. Our Stage 4 probe MUST run a quick `bwrap --ro-bind / / --unshare-user --unshare-net -- /bin/true` check and report an actionable diagnostic (`codex-py doctor`) while failing closed for sandboxed profiles.
- **Network Proxy Wiring**: Inside `--unshare-net`, loopback TCP (`127.0.0.1`) belongs to the isolated netns and cannot reach the host proxy. Bind-mount a host Unix domain socket (e.g., `--bind /run/user/$UID/codex-proxy.sock /tmp/codex-proxy.sock`) and run a tiny lightweight shim (or `socat`/helper) inside the sandbox, or use `slirp4netns` / `pasta` when HTTP proxy env vars are insufficient.
- **Symlink / `.git` Protection**: Overlay `.git` and `.codex` as read-only (`--ro-bind <ws>/.git <ws>/.git`) *after* `--bind <ws> <ws>` so even in `workspace-write` mode a sandboxed command cannot rewrite git hooks or config.

### macOS (`sandbox-exec` / Seatbelt)
- **Deprecation Status**: Apple deprecated the `sandbox-exec` CLI and `sandbox_init(3)` API (replaced for signed apps by App Sandbox entitlements, which cannot dynamically parameterize per-workspace paths for arbitrary developer CLI subprocesses). Despite deprecation, `sandbox-exec` remains widely used (including by Bazel, Nix, and Codex CLI) and works on current macOS releases.
- **Canonical Path Resolution**: `/var`, `/tmp`, and `/etc` are symlinks to `/private/var`, `/private/tmp`, and `/private/etc`. All SBPL `(subpath ...)` rules MUST use `os.path.realpath()` paths, otherwise Seatbelt silently denies valid workspace access.
- **Verification & Fail-Closed**: On startup/doctor, execute a live `sandbox-exec` probe verifying that (a) reading a temp file outside the allowed path fails with `EPERM`, and (b) writing inside an allowed temp directory succeeds. If a future macOS release removes or breaks `sandbox-exec`, refuse sandboxed runs fail-closed and direct the user to a container/VM backend or explicit `danger-full-access`.

### Windows (`codex-win-sandbox`)
- **Path & Binary Search Order**: Empirical testing showed `CreateProcessAsUserW` with `lpApplicationName = NULL` searches `C:\Windows\System32` before user `PATH` entries (e.g., picking `System32\whoami.exe` over an older `PATH` binary). In Stage 4, `codex-core` should resolve the executable path explicitly (via `shutil.which` / `COMSPEC`) before passing `<program>` to `codex-win-sandbox`.
- **Stage 4 AppContainer Upgrade Path**: Extend `native/codex-win-sandbox` (still pure `std` + Win32 FFI, zero external crates!) to add:
  1. `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName` (with deterministic per-workspace profile moniker).
  2. `InitializeProcThreadAttributeList` + `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES)` + `EXTENDED_STARTUPINFO_PRESENT` (`STARTUPINFOEXW`).
  3. Scoped workspace DACL management (`GetNamedSecurityInfoW` / `SetEntriesInAclW` / `SetNamedSecurityInfoW`) for `read-only` vs `workspace-write` + read-only grants for system/runtime directories.
  4. Active process limit (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`) and job memory limit (`JOB_OBJECT_LIMIT_JOB_MEMORY`).

---

## 6. Stage 4 Integration Plan for Python `codex-core`

### 6.1 Architecture & Module Boundaries
Currently, `packages/codex-core/src/codex_core/process.py` runs commands via `asyncio.create_subprocess_exec` (with Win32 Job Object / POSIX `-pgid` process-tree cleanup and bounded streaming output), and `security.py` enforces `PathGuard` + `sanitize_environment`.

In Stage 4, introduce `packages/codex-core/src/codex_core/sandbox.py` with a clean backend protocol consumed by `process.py` / `tools.py`:

```python
class SandboxBackend(Protocol):
    async def probe(self) -> SandboxCapabilities: ...
    def wrap_command(
        self,
        program: str,
        args: Sequence[str],
        *,
        cwd: Path,
        policy: SandboxPolicy,
        timeout_ms: int | None,
    ) -> WrappedCommand: ...
```

Concrete backend dispatch by `sys.platform`:
- **`win32` -> `WindowsSandboxBackend`**:
  - Locates `codex-win-sandbox.exe` (bundled alongside the wheel/package data or `CODEX_WIN_SANDBOX_BIN` override; falls back to `native/codex-win-sandbox/target/release/codex-win-sandbox.exe` in dev checkouts).
  - Runs `codex-win-sandbox.exe --probe` during `codex-py doctor` and caches capability status.
  - Wraps execution as:
    `codex-win-sandbox.exe --cwd <cwd> --mode <read-only|workspace-write> [--timeout-ms <ms>] -- <program> [args...]`
  - Never passes `--allow-fallback` in production profiles.
- **`linux` -> `BubblewrapSandboxBackend`**:
  - Invokes `bwrap` with `--unshare-all`, `--die-with-parent`, `--new-session`, read-only system mounts, workspace mount (`--ro-bind` or `--bind` + `--ro-bind` on `.git`/`.codex`), optional `--seccomp <fd>`, and proxy socket bind if network allowlist is configured.
- **`darwin` -> `SeatbeltSandboxBackend`**:
  - Generates an ephemeral SBPL profile using `realpath`-normalized workspace/system/temp paths and invokes `/usr/bin/sandbox-exec -f <profile> -- <program> [args...]`.

### 6.2 Strict Fail-Closed Contract
1. For any sandboxed profile (`read-only`, `workspace-write`, or custom `[permissions.<name>]` without `danger-full-access`):
   - If the platform backend binary is missing, `--probe` fails, or sandbox initialization returns an error, `codex-core` **MUST abort the tool call** with a structured `SandboxUnavailableError` (never silently executing unsandboxed).
   - Stage 6 Automations (scheduled background tasks) MUST enforce an active OS sandbox and refuse to run under `danger-full-access`.
2. Unsandboxed local execution is permitted **only** when the user explicitly selects `danger-full-access` (or Stage 1–3 Trusted Local Development Mode with explicit `on-request` approvals).
3. `codex-core`'s existing `process.py` streaming truncation, `sanitize_environment()`, and parent-side cancellation remain active *around* the sandbox wrapper as defense-in-depth.

### 6.3 Build & Packaging Plan
- Because `codex-win-sandbox` has **zero external crates** and compiles in `< 1.5s`, Windows CI (`windows-latest`) can build `cargo build --release --manifest-path native/codex-win-sandbox/Cargo.toml` with zero crates.io network flakiness and bundle the resulting standalone `< 250 KB` `.exe` directly into:
  - the Windows Python wheel (`codex_core/_bin/codex-win-sandbox.exe`), and
  - the Stage 3/6 PySide6 desktop installer bundle (signed alongside the main executable).

---

## 7. Stage 4 Final Implementation Update (AppContainer + Scoped DACLs + Named Pipe Proxy)

The Stage 1/2 `RestrictedToken + JobObject` prototype described above has been upgraded in `native/codex-win-sandbox/src/main.rs` (still pure `std` + Win32 FFI, **0 external crates**) to full **AppContainer LowBox** enforcement:

- **AppContainer Process Isolation**: Spawns child processes via `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT` + `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (zero network capabilities by default, blocking all outbound TCP/UDP and non-AppContainer named pipes), suspended and attached to a Win32 Job Object (`KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, optional `ACTIVE_PROCESS` & `JOB_MEMORY`, `BasicUIRestrictions`) before `ResumeThread`.
- **Strict Scoped DACLs & Lossless Cleanup**: Grants AppContainer SID access strictly to `cwd`, explicit `--readable-root` (RO), explicit `--writable-root` (RW+DELETE), and an isolated per-run `TEMP`/`TMP` directory (zero automatic grants to `%USERPROFILE%`, Python, or Git). Uses `SE_DACL_PROTECTED` scoping for `--read-only-path` (`.git`, `.codex`) and `--deny-path` (materialized `denied_globs` like `.env`), with RAII `AclGuard` revoking AppContainer ACEs and restoring prior inheritance cleanly on exit (verified zero stale ACEs via `icacls`).
- **Live Negative `--probe` & `--derive-sid`**: `--probe` executes real AppContainer checks verifying `fs_outside_read_blocked`, `fs_readonly_write_blocked`, `fs_workspace_write_ok`, and `network_blocked` (`appcontainer_enforced: true`). `--derive-sid <name>` outputs the deterministic `S-1-15-2-...` SID so `codex_core.network_proxy.NamedPipeProxyBridge` can grant per-run proxy pipe access to that exact AppContainer SID without admin privileges.
- **Verification**: 21/21 native Rust tests (`cargo test` + `cargo clippy --all-targets -- -D warnings`) and 8/8 live Python OS-sandbox negative integration tests (`tests/integration/test_os_sandbox_negative.py`) pass on Windows 10.
