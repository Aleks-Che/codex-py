#![cfg_attr(not(windows), allow(dead_code))]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const INTERNAL_NET_PROBE_BLOCKED_EXIT: i32 = 42;
const MAX_APPCONTAINER_PROFILE_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SandboxMode {
    ReadOnly,
    WorkspaceWrite,
}

impl SandboxMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "read-only" => Ok(Self::ReadOnly),
            "workspace-write" => Ok(Self::WorkspaceWrite),
            other => Err(format!(
                "invalid --mode '{other}'; expected 'read-only' or 'workspace-write'"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetworkMode {
    Off,
    ProxyPipe,
}

impl NetworkMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "off" => Ok(Self::Off),
            "proxy-pipe" => Ok(Self::ProxyPipe),
            other => Err(format!(
                "invalid --network '{other}'; expected 'off' or 'proxy-pipe'"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunConfig {
    cwd: PathBuf,
    mode: SandboxMode,
    timeout_ms: Option<u32>,
    allow_fallback: bool,
    readable_roots: Vec<PathBuf>,
    writable_roots: Vec<PathBuf>,
    read_only_paths: Vec<PathBuf>,
    deny_paths: Vec<PathBuf>,
    network: NetworkMode,
    proxy_pipe: Option<String>,
    profile_name: Option<String>,
    max_processes: Option<u32>,
    max_memory_mb: Option<u64>,
    program: String,
    args: Vec<String>,
}

impl RunConfig {
    #[cfg(windows)]
    fn minimal(cwd: PathBuf, mode: SandboxMode, program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            cwd,
            mode,
            timeout_ms: Some(10_000),
            allow_fallback: false,
            readable_roots: Vec::new(),
            writable_roots: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths: Vec::new(),
            network: NetworkMode::Off,
            proxy_pipe: None,
            profile_name: None,
            max_processes: None,
            max_memory_mb: None,
            program: program.into(),
            args,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Probe,
    DeriveSid(String),
    InternalNetProbe(String),
    Run(Box<RunConfig>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeReport {
    os: String,
    job_objects: bool,
    restricted_token: bool,
    appcontainer_available: bool,
    appcontainer_enforced: bool,
    fs_outside_read_blocked: bool,
    fs_readonly_write_blocked: bool,
    fs_workspace_write_ok: bool,
    network_blocked: bool,
    notes: Vec<String>,
}

impl ProbeReport {
    fn to_json(&self) -> String {
        let notes_json = self
            .notes
            .iter()
            .map(|n| format!("\"{}\"", json_escape(n)))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{{\"os\": \"{}\", \"job_objects\": {}, \"restricted_token\": {}, \"appcontainer_available\": {}, \"appcontainer_enforced\": {}, \"fs_outside_read_blocked\": {}, \"fs_readonly_write_blocked\": {}, \"fs_workspace_write_ok\": {}, \"network_blocked\": {}, \"notes\": [{}]}}",
            json_escape(&self.os),
            self.job_objects,
            self.restricted_token,
            self.appcontainer_available,
            self.appcontainer_enforced,
            self.fs_outside_read_blocked,
            self.fs_readonly_write_blocked,
            self.fs_workspace_write_ok,
            self.network_blocked,
            notes_json,
        )
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn format_json_error(code: &str, message: &str) -> String {
    format!(
        "{{\"error\": \"{}\", \"os\": \"{}\", \"message\": \"{}\"}}",
        json_escape(code),
        json_escape(env::consts::OS),
        json_escape(message),
    )
}

fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("AppContainer profile name must not be empty".into());
    }
    if name.len() > MAX_APPCONTAINER_PROFILE_NAME_LEN {
        return Err(format!(
            "AppContainer profile name exceeds maximum length of {MAX_APPCONTAINER_PROFILE_NAME_LEN} characters"
        ));
    }
    Ok(())
}

fn usage_text() -> &'static str {
    "codex-win-sandbox (Native Windows AppContainer + Scoped DACLs + Job Object OS sandbox)\n\
     \n\
     USAGE:\n\
       codex-win-sandbox --probe\n\
       codex-win-sandbox --derive-sid <profile-name>\n\
       codex-win-sandbox --cwd <dir> --mode <read-only|workspace-write> [OPTIONS] -- <program> [args...]\n\
     \n\
     OPTIONS:\n\
       --probe                     Run live Win32 + AppContainer negative self-probe and print JSON report\n\
       --derive-sid <name>         Derive and print the AppContainer SID string (S-1-15-2-...) for <name>\n\
       --cwd <dir>                 Working directory for the child process\n\
       --mode <mode>               Sandbox mode: read-only | workspace-write\n\
       --readable-root <dir>       Explicit directory granted read+execute (repeatable)\n\
       --writable-root <dir>       Explicit directory granted read+write+execute+delete (repeatable)\n\
       --read-only-path <path>     Protected subpath denied write+delete inside writable roots (repeatable)\n\
       --deny-path <path>          Denied subpath blocked from read+write+delete (repeatable)\n\
       --network <off|proxy-pipe>  Network mode (default: off; both grant zero AppContainer net capabilities)\n\
       --proxy-pipe <pipe_path>    Host-side Named Pipe path when using --network proxy-pipe\n\
       --profile-name <name>       Explicit AppContainer profile moniker (optional; ephemeral per-run by default)\n\
       --timeout-ms <ms>           Optional wall-clock timeout in milliseconds\n\
       --max-processes <N>         Optional Job Object active process limit\n\
       --max-memory-mb <MB>        Optional Job Object memory limit in MiB\n\
       --allow-fallback            Permit fallback if AppContainer setup/spawn fails (default: fail-closed)\n\
       -h, --help                  Print this help text\n"
}

fn parse_args<I, S>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    if items.is_empty() {
        return Err(
            "missing arguments; pass --probe, --derive-sid <name>, --help, or --cwd ... -- <program>"
                .into(),
        );
    }

    let mut probe = false;
    let mut derive_sid: Option<String> = None;
    let mut internal_net_probe: Option<String> = None;

    let mut cwd: Option<PathBuf> = None;
    let mut mode: Option<SandboxMode> = None;
    let mut timeout_ms: Option<u32> = None;
    let mut allow_fallback = false;
    let mut readable_roots: Vec<PathBuf> = Vec::new();
    let mut writable_roots: Vec<PathBuf> = Vec::new();
    let mut read_only_paths: Vec<PathBuf> = Vec::new();
    let mut deny_paths: Vec<PathBuf> = Vec::new();
    let mut network: Option<NetworkMode> = None;
    let mut proxy_pipe: Option<String> = None;
    let mut profile_name: Option<String> = None;
    let mut max_processes: Option<u32> = None;
    let mut max_memory_mb: Option<u64> = None;

    let mut idx = 0usize;
    let mut command_start: Option<usize> = None;

    while idx < items.len() {
        let arg = items[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--probe" => {
                probe = true;
                idx += 1;
            }
            "--derive-sid" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --derive-sid".to_string())?;
                validate_profile_name(val)?;
                derive_sid = Some(val.clone());
                idx += 2;
            }
            "--internal-net-probe" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --internal-net-probe".to_string())?;
                internal_net_probe = Some(val.clone());
                idx += 2;
            }
            "--allow-fallback" => {
                allow_fallback = true;
                idx += 1;
            }
            "--cwd" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --cwd".to_string())?;
                cwd = Some(PathBuf::from(val));
                idx += 2;
            }
            "--mode" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --mode".to_string())?;
                mode = Some(SandboxMode::parse(val)?);
                idx += 2;
            }
            "--readable-root" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --readable-root".to_string())?;
                readable_roots.push(PathBuf::from(val));
                idx += 2;
            }
            "--writable-root" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --writable-root".to_string())?;
                writable_roots.push(PathBuf::from(val));
                idx += 2;
            }
            "--read-only-path" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --read-only-path".to_string())?;
                read_only_paths.push(PathBuf::from(val));
                idx += 2;
            }
            "--deny-path" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --deny-path".to_string())?;
                deny_paths.push(PathBuf::from(val));
                idx += 2;
            }
            "--network" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --network".to_string())?;
                network = Some(NetworkMode::parse(val)?);
                idx += 2;
            }
            "--proxy-pipe" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --proxy-pipe".to_string())?;
                if val.trim().is_empty() {
                    return Err("--proxy-pipe must not be empty".into());
                }
                proxy_pipe = Some(val.clone());
                idx += 2;
            }
            "--profile-name" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --profile-name".to_string())?;
                validate_profile_name(val)?;
                profile_name = Some(val.clone());
                idx += 2;
            }
            "--timeout-ms" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --timeout-ms".to_string())?;
                let parsed = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --timeout-ms '{val}'; expected positive u32"))?;
                if parsed == 0 {
                    return Err("--timeout-ms must be greater than 0".into());
                }
                timeout_ms = Some(parsed);
                idx += 2;
            }
            "--max-processes" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --max-processes".to_string())?;
                let parsed = val.parse::<u32>().map_err(|_| {
                    format!("invalid --max-processes '{val}'; expected positive u32")
                })?;
                if parsed == 0 {
                    return Err("--max-processes must be greater than 0".into());
                }
                max_processes = Some(parsed);
                idx += 2;
            }
            "--max-memory-mb" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --max-memory-mb".to_string())?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    format!("invalid --max-memory-mb '{val}'; expected positive u64")
                })?;
                if parsed == 0 {
                    return Err("--max-memory-mb must be greater than 0".into());
                }
                max_memory_mb = Some(parsed);
                idx += 2;
            }
            "--" => {
                command_start = Some(idx + 1);
                break;
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
    }

    let has_run_flags = cwd.is_some()
        || mode.is_some()
        || timeout_ms.is_some()
        || allow_fallback
        || !readable_roots.is_empty()
        || !writable_roots.is_empty()
        || !read_only_paths.is_empty()
        || !deny_paths.is_empty()
        || network.is_some()
        || proxy_pipe.is_some()
        || profile_name.is_some()
        || max_processes.is_some()
        || max_memory_mb.is_some()
        || command_start.is_some();

    let standalone_count = usize::from(probe)
        + usize::from(derive_sid.is_some())
        + usize::from(internal_net_probe.is_some());

    if standalone_count > 1 {
        return Err(
            "--probe, --derive-sid, and --internal-net-probe are mutually exclusive".into(),
        );
    }

    if probe {
        if has_run_flags {
            return Err("--probe cannot be combined with execution flags".into());
        }
        return Ok(CliCommand::Probe);
    }

    if let Some(name) = derive_sid {
        if has_run_flags {
            return Err("--derive-sid cannot be combined with execution flags".into());
        }
        return Ok(CliCommand::DeriveSid(name));
    }

    if let Some(addr) = internal_net_probe {
        if has_run_flags {
            return Err("--internal-net-probe cannot be combined with execution flags".into());
        }
        return Ok(CliCommand::InternalNetProbe(addr));
    }

    let effective_network = network.unwrap_or(NetworkMode::Off);
    if proxy_pipe.is_some() && effective_network != NetworkMode::ProxyPipe {
        return Err("--proxy-pipe requires --network proxy-pipe".into());
    }

    let cwd = cwd.ok_or_else(|| "missing required --cwd <dir>".to_string())?;
    let mode =
        mode.ok_or_else(|| "missing required --mode <read-only|workspace-write>".to_string())?;
    let start = command_start
        .ok_or_else(|| "missing '-- <program> [args...]' command separator".to_string())?;
    if start >= items.len() {
        return Err("missing <program> after '--'".into());
    }

    let program = items[start].clone();
    let cmd_args = items[start + 1..].to_vec();

    Ok(CliCommand::Run(Box::new(RunConfig {
        cwd,
        mode,
        timeout_ms,
        allow_fallback,
        readable_roots,
        writable_roots,
        read_only_paths,
        deny_paths,
        network: effective_network,
        proxy_pipe,
        profile_name,
        max_processes,
        max_memory_mb,
        program,
        args: cmd_args,
    })))
}

/// Quote a single Windows command-line argument according to Microsoft C runtime
/// (`CommandLineToArgvW`) rules.
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn is_cmd_exe(program: &str) -> bool {
    let trimmed = program.trim().trim_matches('"');
    let filename = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    filename.eq_ignore_ascii_case("cmd.exe") || filename.eq_ignore_ascii_case("cmd")
}

fn build_windows_command_line(program: &str, args: &[String]) -> String {
    if is_cmd_exe(program) {
        if let Some(cmd_flag_idx) = args
            .iter()
            .position(|arg| arg.eq_ignore_ascii_case("/c") || arg.eq_ignore_ascii_case("/k"))
        {
            if cmd_flag_idx + 1 < args.len() {
                let mut parts = Vec::with_capacity(cmd_flag_idx + 3);
                parts.push(quote_windows_arg(program));
                for switch in &args[..=cmd_flag_idx] {
                    parts.push(quote_windows_arg(switch));
                }
                let tail = &args[cmd_flag_idx + 1..];
                // cmd.exe /s /c strips the outermost pair of double quotes and executes the
                // inner raw command verbatim WITHOUT CRT backslash-escaping of inner quotes.
                let raw_command = if tail.len() == 1 {
                    tail[0].clone()
                } else {
                    tail.iter()
                        .map(|arg| quote_windows_arg(arg))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                parts.push(format!("\"{raw_command}\""));
                return parts.join(" ");
            }
        }
    }

    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(program));
    for arg in args {
        parts.push(quote_windows_arg(arg));
    }
    parts.join(" ")
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, non_camel_case_types)]
mod win32 {
    use super::{
        build_windows_command_line, format_json_error, ProbeReport, RunConfig, SandboxMode,
        INTERNAL_NET_PROBE_BLOCKED_EXIT,
    };
    use core::ffi::c_void;
    use std::collections::HashSet;
    use std::env;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::marker::PhantomData;
    use std::mem::{size_of, zeroed};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    type HANDLE = *mut c_void;
    type HMODULE = *mut c_void;
    type HLOCAL = *mut c_void;
    type FARPROC = *const c_void;
    type BOOL = i32;
    type DWORD = u32;
    type WORD = u16;
    type HRESULT = i32;
    type LPCWSTR = *const u16;
    type LPWSTR = *mut u16;
    type LPCSTR = *const u8;
    type LPVOID = *mut c_void;
    type LPCVOID = *const c_void;
    type PSID = *mut c_void;
    type PACL = *mut c_void;
    type PSECURITY_DESCRIPTOR = *mut c_void;
    type LPPROC_THREAD_ATTRIBUTE_LIST = *mut c_void;

    const FALSE: BOOL = 0;
    const TRUE: BOOL = 1;
    const ERROR_SUCCESS: DWORD = 0;
    const HRESULT_ERROR_ALREADY_EXISTS: HRESULT = 0x8007_00B7u32 as HRESULT;

    // Job Object information classes & flags
    const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: DWORD = 0x0000_0008;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: DWORD = 0x0000_0200;
    const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: DWORD = 0x0000_0400;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;

    const JOB_OBJECT_UILIMIT_READCLIPBOARD: DWORD = 0x0000_0002;
    const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: DWORD = 0x0000_0004;
    const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: DWORD = 0x0000_0008;
    const JOB_OBJECT_UILIMIT_DISPLAYSETTINGS: DWORD = 0x0000_0010;
    const JOB_OBJECT_UILIMIT_DESKTOP: DWORD = 0x0000_0040;
    const JOB_OBJECT_UILIMIT_EXITWINDOWS: DWORD = 0x0000_0080;

    // Token access & CreateRestrictedToken flags
    const TOKEN_ASSIGN_PRIMARY: DWORD = 0x0001;
    const TOKEN_DUPLICATE: DWORD = 0x0002;
    const TOKEN_QUERY: DWORD = 0x0008;
    const TOKEN_ADJUST_DEFAULT: DWORD = 0x0080;
    const TOKEN_ADJUST_SESSIONID: DWORD = 0x0100;

    pub(crate) const DISABLE_MAX_PRIVILEGE: DWORD = 0x1;
    pub(crate) const LUA_TOKEN: DWORD = 0x4;

    // Process creation & waiting flags
    const CREATE_SUSPENDED: DWORD = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
    const EXTENDED_STARTUPINFO_PRESENT: DWORD = 0x0008_0000;
    const STARTF_USESTDHANDLES: DWORD = 0x0000_0100;
    const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

    const GENERIC_READ: DWORD = 0x8000_0000;
    const GENERIC_WRITE: DWORD = 0x4000_0000;
    const FILE_SHARE_READ: DWORD = 0x0000_0001;
    const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
    const OPEN_EXISTING: DWORD = 3;

    const INFINITE: DWORD = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: DWORD = 0x0000_0000;
    const WAIT_TIMEOUT: DWORD = 0x0000_0102;
    const EXIT_CODE_TIMEOUT: i32 = 124;

    // Security / DACL constants
    const SE_FILE_OBJECT: i32 = 1;
    const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
    const UNPROTECTED_DACL_SECURITY_INFORMATION: DWORD = 0x2000_0000;
    const PROTECTED_DACL_SECURITY_INFORMATION: DWORD = 0x8000_0000;
    const SE_DACL_PROTECTED: WORD = 0x1000;

    const ACL_REVISION: DWORD = 2;
    const ACL_SIZE_INFORMATION_CLASS: i32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERITED_ACE: u8 = 0x10;

    const NO_MULTIPLE_TRUSTEE: i32 = 0;
    const TRUSTEE_IS_SID: i32 = 0;
    const TRUSTEE_IS_UNKNOWN: i32 = 0;

    const GRANT_ACCESS: i32 = 1;

    const NO_INHERITANCE: DWORD = 0x0;
    const OBJECT_INHERIT_ACE: DWORD = 0x1;
    const CONTAINER_INHERIT_ACE: DWORD = 0x2;

    const DELETE: DWORD = 0x0001_0000;
    const READ_CONTROL: DWORD = 0x0002_0000;
    const SYNCHRONIZE: DWORD = 0x0010_0000;

    const FILE_READ_DATA: DWORD = 0x0001;
    const FILE_WRITE_DATA: DWORD = 0x0002;
    const FILE_APPEND_DATA: DWORD = 0x0004;
    const FILE_READ_EA: DWORD = 0x0008;
    const FILE_WRITE_EA: DWORD = 0x0010;
    const FILE_EXECUTE: DWORD = 0x0020;
    const FILE_READ_ATTRIBUTES: DWORD = 0x0080;
    const FILE_WRITE_ATTRIBUTES: DWORD = 0x0100;

    const FILE_GENERIC_READ: DWORD =
        READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE;
    const FILE_GENERIC_WRITE: DWORD =
        READ_CONTROL | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_APPEND_DATA | SYNCHRONIZE;
    const FILE_GENERIC_EXECUTE: DWORD =
        READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_EXECUTE | SYNCHRONIZE;

    const READ_EXEC_ALLOW_MASK: DWORD = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    const WRITE_ALLOW_MASK: DWORD =
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

    static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: DWORD,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: DWORD,
        affinity: usize,
        priority_class: DWORD,
        scheduling_class: DWORD,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    struct JobObjectBasicUiRestrictions {
        ui_restrictions_class: DWORD,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: DWORD,
        lp_security_descriptor: LPVOID,
        b_inherit_handle: BOOL,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: DWORD,
        lp_reserved: LPWSTR,
        lp_desktop: LPWSTR,
        lp_title: LPWSTR,
        dw_x: DWORD,
        dw_y: DWORD,
        dw_x_size: DWORD,
        dw_y_size: DWORD,
        dw_x_count_chars: DWORD,
        dw_y_count_chars: DWORD,
        dw_fill_attribute: DWORD,
        dw_flags: DWORD,
        w_show_window: WORD,
        cb_reserved2: WORD,
        lp_reserved2: *mut u8,
        h_std_input: HANDLE,
        h_std_output: HANDLE,
        h_std_error: HANDLE,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: HANDLE,
        h_thread: HANDLE,
        dw_process_id: DWORD,
        dw_thread_id: DWORD,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: PSID,
        attributes: DWORD,
    }

    #[repr(C)]
    struct SecurityCapabilities {
        app_container_sid: PSID,
        capabilities: *mut SidAndAttributes,
        capability_count: DWORD,
        reserved: DWORD,
    }

    #[repr(C)]
    struct TrusteeW {
        p_multiple_trustee: *mut TrusteeW,
        multiple_trustee_operation: i32,
        trustee_form: i32,
        trustee_type: i32,
        ptstr_name: LPWSTR,
    }

    #[repr(C)]
    struct ExplicitAccessW {
        grf_access_permissions: DWORD,
        grf_access_mode: i32,
        grf_inheritance: DWORD,
        trustee: TrusteeW,
    }

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: DWORD,
        acl_bytes_in_use: DWORD,
        acl_bytes_free: DWORD,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: WORD,
    }

    #[repr(C)]
    struct AccessAcePrefix {
        header: AceHeader,
        mask: DWORD,
        sid_start: DWORD,
    }

    type CreateAppContainerProfileFn = unsafe extern "system" fn(
        psz_app_container_name: LPCWSTR,
        psz_display_name: LPCWSTR,
        psz_description: LPCWSTR,
        p_capabilities: *const SidAndAttributes,
        dw_capability_count: DWORD,
        pp_sid_app_container_sid: *mut PSID,
    ) -> HRESULT;

    type DeleteAppContainerProfileFn =
        unsafe extern "system" fn(psz_app_container_name: LPCWSTR) -> HRESULT;

    type DeriveAppContainerSidFn = unsafe extern "system" fn(
        psz_app_container_name: LPCWSTR,
        ppsid_app_container_sid: *mut PSID,
    ) -> HRESULT;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> DWORD;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn GetCurrentProcess() -> HANDLE;
        fn LocalFree(h_mem: HLOCAL) -> HLOCAL;

        fn CreateJobObjectW(lp_job_attributes: LPVOID, lp_name: LPCWSTR) -> HANDLE;
        fn SetInformationJobObject(
            h_job: HANDLE,
            job_object_information_class: i32,
            lp_job_object_information: LPCVOID,
            cb_job_object_information_length: DWORD,
        ) -> BOOL;
        fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
        fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> BOOL;

        fn InitializeProcThreadAttributeList(
            lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
            dw_attribute_count: DWORD,
            dw_flags: DWORD,
            lp_size: *mut usize,
        ) -> BOOL;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
            dw_flags: DWORD,
            attribute: usize,
            lp_value: LPVOID,
            cb_size: usize,
            lp_previous_value: LPVOID,
            lp_return_size: *mut usize,
        ) -> BOOL;
        fn DeleteProcThreadAttributeList(lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST);

        fn CreateFileW(
            lp_file_name: LPCWSTR,
            dw_desired_access: DWORD,
            dw_share_mode: DWORD,
            lp_security_attributes: *mut SecurityAttributes,
            dw_creation_disposition: DWORD,
            dw_flags_and_attributes: DWORD,
            h_template_file: HANDLE,
        ) -> HANDLE;

        fn CreateProcessW(
            lp_application_name: LPCWSTR,
            lp_command_line: LPWSTR,
            lp_process_attributes: LPVOID,
            lp_thread_attributes: LPVOID,
            b_inherit_handles: BOOL,
            dw_creation_flags: DWORD,
            lp_environment: LPVOID,
            lp_current_directory: LPCWSTR,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> BOOL;
        fn ResumeThread(h_thread: HANDLE) -> DWORD;
        fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> BOOL;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
        fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut DWORD) -> BOOL;

        fn LoadLibraryW(lp_lib_file_name: LPCWSTR) -> HMODULE;
        fn FreeLibrary(h_lib_module: HMODULE) -> BOOL;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: LPCSTR) -> FARPROC;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: DWORD,
            token_handle: *mut HANDLE,
        ) -> BOOL;
        fn CreateRestrictedToken(
            existing_token_handle: HANDLE,
            flags: DWORD,
            disable_sid_count: DWORD,
            sids_to_disable: LPCVOID,
            delete_privilege_count: DWORD,
            privileges_to_delete: LPCVOID,
            restricted_sid_count: DWORD,
            sids_to_restrict: LPCVOID,
            new_token_handle: *mut HANDLE,
        ) -> BOOL;
        fn CreateProcessAsUserW(
            h_token: HANDLE,
            lp_application_name: LPCWSTR,
            lp_command_line: LPWSTR,
            lp_process_attributes: LPVOID,
            lp_thread_attributes: LPVOID,
            b_inherit_handles: BOOL,
            dw_creation_flags: DWORD,
            lp_environment: LPVOID,
            lp_current_directory: LPCWSTR,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> BOOL;
        fn FreeSid(p_sid: PSID) -> LPVOID;
        fn ConvertSidToStringSidW(sid: PSID, string_sid: *mut LPWSTR) -> BOOL;
        fn GetNamedSecurityInfoW(
            p_object_name: LPCWSTR,
            object_type: i32,
            security_info: DWORD,
            ppsid_owner: *mut PSID,
            ppsid_group: *mut PSID,
            pp_dacl: *mut PACL,
            pp_sacl: *mut PACL,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> DWORD;
        fn SetEntriesInAclW(
            c_count_of_explicit_entries: DWORD,
            p_list_of_explicit_entries: *mut ExplicitAccessW,
            old_acl: PACL,
            new_acl: *mut PACL,
        ) -> DWORD;
        fn SetNamedSecurityInfoW(
            p_object_name: LPWSTR,
            object_type: i32,
            security_info: DWORD,
            psid_owner: PSID,
            psid_group: PSID,
            p_dacl: PACL,
            p_sacl: PACL,
        ) -> DWORD;
        fn GetSecurityDescriptorControl(
            p_security_descriptor: PSECURITY_DESCRIPTOR,
            p_control: *mut WORD,
            lpdw_revision: *mut DWORD,
        ) -> BOOL;
        fn GetAclInformation(
            p_acl: PACL,
            p_acl_information: LPVOID,
            n_acl_information_length: DWORD,
            dw_acl_information_class: i32,
        ) -> BOOL;
        fn GetAce(p_acl: PACL, dw_ace_index: DWORD, p_ace: *mut LPVOID) -> BOOL;
        fn InitializeAcl(p_acl: PACL, n_acl_length: DWORD, dw_acl_revision: DWORD) -> BOOL;
        fn AddAce(
            p_acl: PACL,
            dw_ace_revision: DWORD,
            dw_starting_ace_index: DWORD,
            p_ace_list: LPVOID,
            n_ace_list_length: DWORD,
        ) -> BOOL;
        fn EqualSid(p_sid1: PSID, p_sid2: PSID) -> BOOL;
    }

    pub(crate) struct SafeHandle(HANDLE);

    impl SafeHandle {
        fn from_raw(handle: HANDLE) -> Option<Self> {
            if handle.is_null() || handle == (-1isize as HANDLE) {
                None
            } else {
                Some(Self(handle))
            }
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for SafeHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    struct SafeLibrary(HMODULE);

    impl SafeLibrary {
        fn load(name: &str) -> Option<Self> {
            let wide = to_wide_null(name);
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            if module.is_null() {
                None
            } else {
                Some(Self(module))
            }
        }

        fn proc_address(&self, symbol: &[u8]) -> FARPROC {
            debug_assert!(symbol.ends_with(b"\0"));
            unsafe { GetProcAddress(self.0, symbol.as_ptr()) }
        }
    }

    impl Drop for SafeLibrary {
        fn drop(&mut self) {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }

    struct SafeSid(PSID);

    impl SafeSid {
        fn from_raw(sid: PSID) -> Option<Self> {
            if sid.is_null() {
                None
            } else {
                Some(Self(sid))
            }
        }

        fn raw(&self) -> PSID {
            self.0
        }
    }

    impl Drop for SafeSid {
        fn drop(&mut self) {
            unsafe {
                let _ = FreeSid(self.0);
            }
        }
    }

    struct LocalMem(HLOCAL);

    impl LocalMem {
        fn new(ptr: HLOCAL) -> Self {
            Self(ptr)
        }
    }

    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    struct ProcThreadAttributeList {
        _storage: Vec<usize>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    impl ProcThreadAttributeList {
        fn new(attribute_count: DWORD) -> Result<Self, String> {
            let mut size: usize = 0;
            unsafe {
                let _ = InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &mut size);
            }
            if size == 0 {
                return Err(last_error_msg("InitializeProcThreadAttributeList(size)"));
            }

            let word_len = size.div_ceil(size_of::<usize>());
            let mut storage = vec![0usize; word_len];
            let ptr = storage.as_mut_ptr().cast::<c_void>();

            let ok = unsafe { InitializeProcThreadAttributeList(ptr, attribute_count, 0, &mut size) };
            if ok == FALSE {
                return Err(last_error_msg("InitializeProcThreadAttributeList(init)"));
            }

            Ok(Self {
                _storage: storage,
                ptr,
            })
        }

        fn update_security_capabilities(
            &mut self,
            sec_caps: &mut SecurityCapabilities,
        ) -> Result<(), String> {
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    (sec_caps as *mut SecurityCapabilities).cast::<c_void>(),
                    size_of::<SecurityCapabilities>(),
                    null_mut(),
                    null_mut(),
                )
            };
            if ok == FALSE {
                return Err(last_error_msg(
                    "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES)",
                ));
            }
            Ok(())
        }

        fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for ProcThreadAttributeList {
        fn drop(&mut self) {
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }

    struct UserEnvApi {
        _lib: SafeLibrary,
        create_profile: CreateAppContainerProfileFn,
        delete_profile: DeleteAppContainerProfileFn,
        derive_sid: DeriveAppContainerSidFn,
    }

    impl UserEnvApi {
        fn load() -> Result<Self, String> {
            let lib = SafeLibrary::load("userenv.dll")
                .ok_or_else(|| "userenv.dll could not be loaded; AppContainer APIs unavailable".to_string())?;
            let create_proc = lib.proc_address(b"CreateAppContainerProfile\0");
            let delete_proc = lib.proc_address(b"DeleteAppContainerProfile\0");
            let derive_proc = lib.proc_address(b"DeriveAppContainerSidFromAppContainerName\0");

            if create_proc.is_null() || delete_proc.is_null() || derive_proc.is_null() {
                return Err(
                    "userenv.dll loaded, but AppContainer exports are missing on this OS".into(),
                );
            }

            Ok(Self {
                _lib: lib,
                create_profile: unsafe { std::mem::transmute::<FARPROC, CreateAppContainerProfileFn>(create_proc) },
                delete_profile: unsafe { std::mem::transmute::<FARPROC, DeleteAppContainerProfileFn>(delete_proc) },
                derive_sid: unsafe { std::mem::transmute::<FARPROC, DeriveAppContainerSidFn>(derive_proc) },
            })
        }

        fn derive_sid(&self, profile_name: &str) -> Result<SafeSid, String> {
            let wide = to_wide_null(profile_name);
            let mut raw_sid: PSID = null_mut();
            let hr = unsafe { (self.derive_sid)(wide.as_ptr(), &mut raw_sid) };
            if hr != 0 {
                return Err(format!(
                    "DeriveAppContainerSidFromAppContainerName('{profile_name}') failed with HRESULT 0x{:08x}",
                    hr as u32
                ));
            }
            SafeSid::from_raw(raw_sid).ok_or_else(|| {
                "DeriveAppContainerSidFromAppContainerName returned null SID".to_string()
            })
        }
    }

    struct AppContainerProfile {
        api: UserEnvApi,
        name: String,
        sid: SafeSid,
        ephemeral: bool,
    }

    impl AppContainerProfile {
        fn create_or_open(explicit_name: Option<&str>) -> Result<Self, String> {
            let api = UserEnvApi::load()?;
            let (name, ephemeral) = match explicit_name {
                Some(n) => (n.to_string(), false),
                None => (next_ephemeral_profile_name(), true),
            };

            let name_w = to_wide_null(&name);
            let display_w = to_wide_null(&name);
            let desc_w = to_wide_null("codex-win-sandbox AppContainer profile");

            let mut raw_sid: PSID = null_mut();
            let hr = unsafe {
                (api.create_profile)(
                    name_w.as_ptr(),
                    display_w.as_ptr(),
                    desc_w.as_ptr(),
                    null(),
                    0,
                    &mut raw_sid,
                )
            };

            let sid = if hr == 0 {
                SafeSid::from_raw(raw_sid)
                    .ok_or_else(|| "CreateAppContainerProfile returned null SID".to_string())?
            } else if hr == HRESULT_ERROR_ALREADY_EXISTS {
                api.derive_sid(&name)?
            } else {
                return Err(format!(
                    "CreateAppContainerProfile('{name}') failed with HRESULT 0x{:08x}",
                    hr as u32
                ));
            };

            Ok(Self {
                api,
                name,
                sid,
                ephemeral,
            })
        }

        fn sid(&self) -> PSID {
            self.sid.raw()
        }
    }

    impl Drop for AppContainerProfile {
        fn drop(&mut self) {
            if self.ephemeral {
                let name_w = to_wide_null(&self.name);
                unsafe {
                    let _ = (self.api.delete_profile)(name_w.as_ptr());
                }
            }
        }
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create(prefix: &str) -> Result<Self, String> {
            let seq = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = env::temp_dir().join(format!(
                "{prefix}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).map_err(|e| {
                format!(
                    "failed to create isolated temp dir '{}': {e}",
                    path.display()
                )
            })?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            for attempt in 0..4 {
                if !self.path.exists() || fs::remove_dir_all(&self.path).is_ok() {
                    break;
                }
                if attempt < 3 {
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }
    }

    struct SavedDacl {
        path: PathBuf,
        was_protected: bool,
        acl_words: Vec<u32>,
    }

    struct AclGuard<'a> {
        sid: PSID,
        granted_paths: Vec<PathBuf>,
        seen_granted: HashSet<String>,
        protected_saves: Vec<SavedDacl>,
        seen_protected: HashSet<String>,
        ac_temp: TempDirGuard,
        _profile: PhantomData<&'a AppContainerProfile>,
    }

    impl<'a> AclGuard<'a> {
        fn new(profile: &'a AppContainerProfile) -> Result<Self, String> {
            let ac_temp = TempDirGuard::create("codex-ac-tmp")?;
            let mut guard = Self {
                sid: profile.sid(),
                granted_paths: Vec::new(),
                seen_granted: HashSet::new(),
                protected_saves: Vec::new(),
                seen_protected: HashSet::new(),
                ac_temp,
                _profile: PhantomData,
            };
            let temp_path = guard.ac_temp.path().to_path_buf();
            guard.grant_rw(&temp_path)?;
            Ok(guard)
        }

        fn temp_dir(&self) -> &Path {
            self.ac_temp.path()
        }

        fn track_granted(&mut self, path: &Path) {
            let key = normalize_path_key(path);
            if self.seen_granted.insert(key) {
                self.granted_paths.push(path.to_path_buf());
            }
        }

        fn grant_ro(&mut self, path: &Path) -> Result<(), String> {
            let inheritance = inheritance_for_path(path);
            self.track_granted(path);
            apply_acl_entry(path, self.sid, GRANT_ACCESS, READ_EXEC_ALLOW_MASK, inheritance)
        }

        fn grant_rw(&mut self, path: &Path) -> Result<(), String> {
            let inheritance = inheritance_for_path(path);
            self.track_granted(path);
            apply_acl_entry(path, self.sid, GRANT_ACCESS, WRITE_ALLOW_MASK, inheritance)
        }

        fn deny_write_delete(&mut self, path: &Path) -> Result<(), String> {
            // Windows AppContainer (LowBox) access checks require a matching ALLOW ACE for
            // TokenAppContainerSid and do not honor Package-SID ACCESS_DENIED_ACE overrides
            // against inherited ALLOW ACEs. Instead, protect the subpath's DACL (preserving all
            // host user/system ACEs) and grant ONLY read+execute to the AppContainer SID.
            let key = normalize_path_key(path);
            let record_snapshot = self.seen_protected.insert(key);
            let saved = protect_and_restrict_path(path, self.sid, Some(READ_EXEC_ALLOW_MASK))?;
            if record_snapshot {
                self.protected_saves.push(saved);
            }
            Ok(())
        }

        fn deny_all(&mut self, path: &Path) -> Result<(), String> {
            // Protect the subpath's DACL (preserving all host user/system ACEs) and strip every
            // AppContainer SID ALLOW ACE so LowBox access check denies read, write, and delete.
            let key = normalize_path_key(path);
            let record_snapshot = self.seen_protected.insert(key);
            let saved = protect_and_restrict_path(path, self.sid, None)?;
            if record_snapshot {
                self.protected_saves.push(saved);
            }
            Ok(())
        }
    }

    impl Drop for AclGuard<'_> {
        fn drop(&mut self) {
            // 1. First strip our AppContainer SID from all granted roots so parent dirs are clean.
            for path in self.granted_paths.iter().rev() {
                if path.exists() {
                    let _ = remove_sid_from_dacl(path, self.sid);
                }
            }
            // 2. Restore protected subpaths in parent-first order so unprotected children cleanly
            //    re-inherit from the already-cleaned parents with zero leftover AppContainer ACEs.
            for saved in &self.protected_saves {
                if saved.path.exists() {
                    let _ = restore_saved_dacl(saved);
                }
            }
        }
    }

    fn next_ephemeral_profile_name() -> String {
        let seq = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nanos_mod = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_nanos() % 1_000_000_000) as u64)
            .unwrap_or(0);
        format!("codex.py.ac.{}.{seq}.{nanos_mod}", std::process::id())
    }

    fn to_wide_null<S: AsRef<OsStr>>(value: S) -> Vec<u16> {
        value.as_ref().encode_wide().chain(Some(0)).collect()
    }

    fn last_error_msg(context: &str) -> String {
        let err = unsafe { GetLastError() };
        format!("{context} failed with Win32 error {err}")
    }

    fn normalize_path_key(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let trimmed = raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .trim_end_matches(['\\', '/']);
        trimmed.replace('/', "\\").to_ascii_lowercase()
    }

    fn resolve_abs_path(path: &Path, base: &Path) -> PathBuf {
        let joined = if path.is_absolute() {
            path.to_path_buf()
        } else {
            base.join(path)
        };
        if let Ok(canon) = fs::canonicalize(&joined) {
            let s = canon.to_string_lossy();
            if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{stripped}"));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
            return canon;
        }
        joined
    }

    fn is_same_or_under(candidate: &Path, roots: &[PathBuf]) -> bool {
        let cand_key = normalize_path_key(candidate);
        for root in roots {
            let root_key = normalize_path_key(root);
            if cand_key == root_key
                || (cand_key.len() > root_key.len()
                    && cand_key.starts_with(&root_key)
                    && cand_key.as_bytes()[root_key.len()] == b'\\')
            {
                return true;
            }
        }
        false
    }

    fn inheritance_for_path(path: &Path) -> DWORD {
        if path.is_dir() {
            CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        } else {
            NO_INHERITANCE
        }
    }

    fn sid_to_string(sid: PSID) -> Result<String, String> {
        let mut wide_ptr: LPWSTR = null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) };
        if ok == FALSE || wide_ptr.is_null() {
            return Err(last_error_msg("ConvertSidToStringSidW"));
        }
        let _guard = LocalMem::new(wide_ptr.cast::<c_void>());
        let mut len = 0usize;
        unsafe {
            while *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }

    pub(crate) fn derive_appcontainer_sid_string(profile_name: &str) -> Result<String, String> {
        let api = UserEnvApi::load()?;
        let sid = api.derive_sid(profile_name)?;
        sid_to_string(sid.raw())
    }

    #[cfg(test)]
    pub(crate) fn delete_appcontainer_profile(profile_name: &str) {
        if let Ok(api) = UserEnvApi::load() {
            let wide = to_wide_null(profile_name);
            unsafe {
                let _ = (api.delete_profile)(wide.as_ptr());
            }
        }
    }

    fn open_inheritable_nul() -> Option<SafeHandle> {
        let nul_w = to_wide_null("NUL");
        let mut sa = SecurityAttributes {
            n_length: size_of::<SecurityAttributes>() as DWORD,
            lp_security_descriptor: null_mut(),
            b_inherit_handle: TRUE,
        };
        let handle = unsafe {
            CreateFileW(
                nul_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &mut sa,
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        SafeHandle::from_raw(handle)
    }

    fn sid_matches(candidate: Option<PSID>, target: PSID) -> bool {
        match candidate {
            Some(s) if !s.is_null() => unsafe { EqualSid(s, target) != FALSE },
            _ => false,
        }
    }

    fn build_filtered_acl<F>(old_dacl: PACL, mut filter: F) -> Result<Vec<u32>, String>
    where
        F: FnMut(AceHeader, Option<PSID>) -> Option<u8>,
    {
        let mut kept_aces: Vec<Vec<u8>> = Vec::new();
        let mut total_ace_bytes: usize = 0;

        if !old_dacl.is_null() {
            let mut size_info: AclSizeInformation = unsafe { zeroed() };
            let ok = unsafe {
                GetAclInformation(
                    old_dacl,
                    (&mut size_info as *mut AclSizeInformation).cast::<c_void>(),
                    size_of::<AclSizeInformation>() as DWORD,
                    ACL_SIZE_INFORMATION_CLASS,
                )
            };
            if ok == FALSE {
                return Err(last_error_msg("GetAclInformation"));
            }

            for idx in 0..size_info.ace_count {
                let mut ace_ptr: LPVOID = null_mut();
                let ok_ace = unsafe { GetAce(old_dacl, idx, &mut ace_ptr) };
                if ok_ace == FALSE || ace_ptr.is_null() {
                    return Err(last_error_msg("GetAce"));
                }
                let header = unsafe { *(ace_ptr.cast::<AceHeader>()) };
                let ace_sid = if header.ace_type == ACCESS_ALLOWED_ACE_TYPE
                    || header.ace_type == ACCESS_DENIED_ACE_TYPE
                {
                    let prefix = ace_ptr.cast::<AccessAcePrefix>();
                    Some(unsafe { (&(*prefix).sid_start as *const DWORD).cast::<c_void>() as PSID })
                } else {
                    None
                };

                if let Some(new_flags) = filter(header, ace_sid) {
                    let ace_len = usize::from(header.ace_size);
                    if ace_len >= size_of::<AceHeader>() {
                        let mut ace_bytes = unsafe {
                            std::slice::from_raw_parts(ace_ptr.cast::<u8>(), ace_len).to_vec()
                        };
                        ace_bytes[1] = new_flags;
                        total_ace_bytes += ace_bytes.len();
                        kept_aces.push(ace_bytes);
                    }
                }
            }
        }

        // Standard Win32 ACL header is 8 bytes; buffer length must be DWORD-aligned.
        let acl_byte_len = (8 + total_ace_bytes).div_ceil(4) * 4;
        let mut acl_words = vec![0u32; acl_byte_len / 4];
        let acl_ptr = acl_words.as_mut_ptr().cast::<c_void>();

        let ok_init = unsafe { InitializeAcl(acl_ptr, acl_byte_len as DWORD, ACL_REVISION) };
        if ok_init == FALSE {
            return Err(last_error_msg("InitializeAcl"));
        }

        for ace_bytes in &mut kept_aces {
            let ok_add = unsafe {
                AddAce(
                    acl_ptr,
                    ACL_REVISION,
                    u32::MAX,
                    ace_bytes.as_mut_ptr().cast::<c_void>(),
                    ace_bytes.len() as DWORD,
                )
            };
            if ok_add == FALSE {
                return Err(last_error_msg("AddAce"));
            }
        }

        Ok(acl_words)
    }

    fn protect_and_restrict_path(
        path: &Path,
        sid: PSID,
        allow_mask: Option<DWORD>,
    ) -> Result<SavedDacl, String> {
        let mut path_w = to_wide_null(path);
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let get_rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sec_desc,
            )
        };
        if get_rc != ERROR_SUCCESS {
            return Err(format!(
                "GetNamedSecurityInfoW('{}') failed with Win32 error {get_rc}",
                path.display()
            ));
        }
        let _sd_guard = LocalMem::new(sec_desc);

        let mut control: WORD = 0;
        let mut revision: DWORD = 0;
        let ok_ctrl =
            unsafe { GetSecurityDescriptorControl(sec_desc, &mut control, &mut revision) };
        if ok_ctrl == FALSE {
            return Err(last_error_msg("GetSecurityDescriptorControl"));
        }
        let was_protected = (control & SE_DACL_PROTECTED) != 0;

        // Snapshot pre-existing non-AppContainer ACEs for clean restoration on Drop.
        let restore_words = build_filtered_acl(old_dacl, |header, ace_sid| {
            if sid_matches(ace_sid, sid) {
                return None;
            }
            if was_protected || (header.ace_flags & INHERITED_ACE) == 0 {
                Some(header.ace_flags)
            } else {
                None
            }
        })?;

        // Build protected DACL: preserve all non-AppContainer ACEs (converting inherited host ACEs
        // to explicit ACEs so host user/system access is completely intact), stripping our SID.
        let mut base_words = build_filtered_acl(old_dacl, |header, ace_sid| {
            if sid_matches(ace_sid, sid) {
                None
            } else {
                Some(header.ace_flags & !INHERITED_ACE)
            }
        })?;
        let base_acl = base_words.as_mut_ptr().cast::<c_void>();

        let set_rc = if let Some(mask) = allow_mask {
            let inheritance = inheritance_for_path(path);
            let mut ea = ExplicitAccessW {
                grf_access_permissions: mask,
                grf_access_mode: GRANT_ACCESS,
                grf_inheritance: inheritance,
                trustee: TrusteeW {
                    p_multiple_trustee: null_mut(),
                    multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_UNKNOWN,
                    ptstr_name: sid.cast::<u16>(),
                },
            };
            let mut final_acl: PACL = null_mut();
            let acl_rc = unsafe { SetEntriesInAclW(1, &mut ea, base_acl, &mut final_acl) };
            if acl_rc != ERROR_SUCCESS {
                return Err(format!(
                    "SetEntriesInAclW('{}', protected_ro) failed with Win32 error {acl_rc}",
                    path.display()
                ));
            }
            let _acl_guard = LocalMem::new(final_acl);
            unsafe {
                SetNamedSecurityInfoW(
                    path_w.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    final_acl,
                    null_mut(),
                )
            }
        } else {
            unsafe {
                SetNamedSecurityInfoW(
                    path_w.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    base_acl,
                    null_mut(),
                )
            }
        };

        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW('{}', PROTECTED_DACL) failed with Win32 error {set_rc}",
                path.display()
            ));
        }

        Ok(SavedDacl {
            path: path.to_path_buf(),
            was_protected,
            acl_words: restore_words,
        })
    }

    fn restore_saved_dacl(saved: &SavedDacl) -> Result<(), String> {
        let mut path_w = to_wide_null(&saved.path);
        let mut acl_copy = saved.acl_words.clone();
        let sec_info = if saved.was_protected {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        let set_rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                sec_info,
                null_mut(),
                null_mut(),
                acl_copy.as_mut_ptr().cast::<c_void>(),
                null_mut(),
            )
        };
        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW('{}', restore) failed with Win32 error {set_rc}",
                saved.path.display()
            ));
        }
        Ok(())
    }

    fn remove_sid_from_dacl(path: &Path, sid: PSID) -> Result<(), String> {
        let mut path_w = to_wide_null(path);
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let get_rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sec_desc,
            )
        };
        if get_rc != ERROR_SUCCESS {
            return Err(format!(
                "GetNamedSecurityInfoW('{}') failed with Win32 error {get_rc}",
                path.display()
            ));
        }
        let _sd_guard = LocalMem::new(sec_desc);

        let mut control: WORD = 0;
        let mut revision: DWORD = 0;
        let ok_ctrl =
            unsafe { GetSecurityDescriptorControl(sec_desc, &mut control, &mut revision) };
        if ok_ctrl == FALSE {
            return Err(last_error_msg("GetSecurityDescriptorControl"));
        }
        let was_protected = (control & SE_DACL_PROTECTED) != 0;

        let mut cleaned_words = build_filtered_acl(old_dacl, |header, ace_sid| {
            if sid_matches(ace_sid, sid) {
                return None;
            }
            if was_protected || (header.ace_flags & INHERITED_ACE) == 0 {
                Some(header.ace_flags)
            } else {
                None
            }
        })?;

        let set_rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                cleaned_words.as_mut_ptr().cast::<c_void>(),
                null_mut(),
            )
        };
        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW('{}', remove_sid) failed with Win32 error {set_rc}",
                path.display()
            ));
        }

        Ok(())
    }

    fn apply_acl_entry(
        path: &Path,
        sid: PSID,
        access_mode: i32,
        access_permissions: DWORD,
        inheritance: DWORD,
    ) -> Result<(), String> {
        let mut path_w = to_wide_null(path);
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let get_rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut old_dacl,
                null_mut(),
                &mut sec_desc,
            )
        };
        if get_rc != ERROR_SUCCESS {
            return Err(format!(
                "GetNamedSecurityInfoW('{}') failed with Win32 error {get_rc}",
                path.display()
            ));
        }
        let _sd_guard = LocalMem::new(sec_desc);

        let mut ea = ExplicitAccessW {
            grf_access_permissions: access_permissions,
            grf_access_mode: access_mode,
            grf_inheritance: inheritance,
            trustee: TrusteeW {
                p_multiple_trustee: null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sid.cast::<u16>(),
            },
        };

        let mut new_dacl: PACL = null_mut();
        let acl_rc = unsafe { SetEntriesInAclW(1, &mut ea, old_dacl, &mut new_dacl) };
        if acl_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetEntriesInAclW('{}', mode={access_mode}) failed with Win32 error {acl_rc}",
                path.display()
            ));
        }
        let _acl_guard = LocalMem::new(new_dacl);

        let set_rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        };
        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW('{}', mode={access_mode}) failed with Win32 error {set_rc}",
                path.display()
            ));
        }

        Ok(())
    }

    fn build_unicode_environment_block(ac_temp: &Path) -> Vec<u16> {
        let mut entries: Vec<(OsString, OsString)> = Vec::new();
        let mut has_temp = false;
        let mut has_tmp = false;

        for (k, v) in env::vars_os() {
            let key_str = k.to_string_lossy();
            if key_str.eq_ignore_ascii_case("TEMP") {
                entries.push((OsString::from("TEMP"), ac_temp.as_os_str().to_os_string()));
                has_temp = true;
            } else if key_str.eq_ignore_ascii_case("TMP") {
                entries.push((OsString::from("TMP"), ac_temp.as_os_str().to_os_string()));
                has_tmp = true;
            } else {
                entries.push((k, v));
            }
        }
        if !has_temp {
            entries.push((OsString::from("TEMP"), ac_temp.as_os_str().to_os_string()));
        }
        if !has_tmp {
            entries.push((OsString::from("TMP"), ac_temp.as_os_str().to_os_string()));
        }

        entries.sort_by(|a, b| {
            a.0.to_string_lossy()
                .to_ascii_uppercase()
                .cmp(&b.0.to_string_lossy().to_ascii_uppercase())
        });

        let mut block: Vec<u16> = Vec::with_capacity(2048);
        for (k, v) in entries {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    pub(crate) fn create_configured_job_object(
        max_processes: Option<u32>,
        max_memory_mb: Option<u64>,
    ) -> Result<SafeHandle, String> {
        let raw_job = unsafe { CreateJobObjectW(null_mut(), null()) };
        let job = SafeHandle::from_raw(raw_job)
            .ok_or_else(|| last_error_msg("CreateJobObjectW"))?;

        let mut ext: JobObjectExtendedLimitInformation = unsafe { zeroed() };
        ext.basic_limit_information.limit_flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

        if let Some(limit) = max_processes {
            ext.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.basic_limit_information.active_process_limit = limit;
        }
        if let Some(mb) = max_memory_mb {
            let bytes_u64 = mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| format!("--max-memory-mb '{mb}' overflows byte calculation"))?;
            let bytes = usize::try_from(bytes_u64)
                .map_err(|_| format!("--max-memory-mb '{mb}' exceeds platform address space"))?;
            ext.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.job_memory_limit = bytes;
        }

        let ok_ext = unsafe {
            SetInformationJobObject(
                job.raw(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&ext as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                size_of::<JobObjectExtendedLimitInformation>() as DWORD,
            )
        };
        if ok_ext == FALSE {
            return Err(last_error_msg(
                "SetInformationJobObject(JobObjectExtendedLimitInformation)",
            ));
        }

        let ui = JobObjectBasicUiRestrictions {
            ui_restrictions_class: JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };

        let ok_ui = unsafe {
            SetInformationJobObject(
                job.raw(),
                JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                (&ui as *const JobObjectBasicUiRestrictions).cast::<c_void>(),
                size_of::<JobObjectBasicUiRestrictions>() as DWORD,
            )
        };
        if ok_ui == FALSE {
            return Err(last_error_msg(
                "SetInformationJobObject(JobObjectBasicUIRestrictions)",
            ));
        }

        Ok(job)
    }

    pub(crate) fn create_restricted_token(flags: DWORD) -> Result<SafeHandle, String> {
        let desired_access = TOKEN_ASSIGN_PRIMARY
            | TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;

        let mut raw_current: HANDLE = null_mut();
        let ok_open =
            unsafe { OpenProcessToken(GetCurrentProcess(), desired_access, &mut raw_current) };
        if ok_open == FALSE {
            return Err(last_error_msg("OpenProcessToken"));
        }
        let current_token = SafeHandle::from_raw(raw_current)
            .ok_or_else(|| "OpenProcessToken returned null handle".to_string())?;

        let mut raw_restricted: HANDLE = null_mut();
        let ok_restrict = unsafe {
            CreateRestrictedToken(
                current_token.raw(),
                flags,
                0,
                null(),
                0,
                null(),
                0,
                null(),
                &mut raw_restricted,
            )
        };
        if ok_restrict == FALSE {
            return Err(last_error_msg("CreateRestrictedToken"));
        }

        SafeHandle::from_raw(raw_restricted)
            .ok_or_else(|| "CreateRestrictedToken returned null handle".to_string())
    }

    fn wait_for_child_in_job(
        job: &SafeHandle,
        child_process: &SafeHandle,
        child_thread: &SafeHandle,
        timeout_ms: Option<u32>,
    ) -> Result<i32, String> {
        // Attach suspended child to the Job Object BEFORE resuming so grandchildren cannot escape.
        let assigned = unsafe { AssignProcessToJobObject(job.raw(), child_process.raw()) };
        if assigned == FALSE {
            let err = last_error_msg("AssignProcessToJobObject");
            unsafe {
                let _ = TerminateProcess(child_process.raw(), 1);
            }
            return Err(err);
        }

        let prev_suspend_count = unsafe { ResumeThread(child_thread.raw()) };
        if prev_suspend_count == u32::MAX {
            let err = last_error_msg("ResumeThread");
            unsafe {
                let _ = TerminateJobObject(job.raw(), 1);
            }
            return Err(err);
        }

        let wait_ms = timeout_ms.unwrap_or(INFINITE);
        let wait_status = unsafe { WaitForSingleObject(child_process.raw(), wait_ms) };

        match wait_status {
            WAIT_OBJECT_0 => {
                let mut exit_code: DWORD = 1;
                let ok_exit = unsafe { GetExitCodeProcess(child_process.raw(), &mut exit_code) };
                if ok_exit == FALSE {
                    return Err(last_error_msg("GetExitCodeProcess"));
                }
                // Ensure any lingering detached grandchildren in the job are terminated before exit.
                unsafe {
                    let _ = TerminateJobObject(job.raw(), exit_code);
                }
                Ok(exit_code as i32)
            }
            WAIT_TIMEOUT => {
                unsafe {
                    let _ = TerminateJobObject(job.raw(), EXIT_CODE_TIMEOUT as u32);
                }
                eprintln!(
                    "{}",
                    format_json_error(
                        "sandbox_timeout",
                        &format!(
                            "child process exceeded timeout of {} ms and Job Object was terminated",
                            wait_ms
                        )
                    )
                );
                Ok(EXIT_CODE_TIMEOUT)
            }
            other => {
                let err = last_error_msg(&format!("WaitForSingleObject returned {other}"));
                unsafe {
                    let _ = TerminateJobObject(job.raw(), 1);
                }
                Err(err)
            }
        }
    }

    fn run_appcontainer(config: &RunConfig) -> Result<i32, String> {
        run_appcontainer_with_stdio(config, false)
    }

    fn run_appcontainer_with_stdio(config: &RunConfig, suppress_stdio: bool) -> Result<i32, String> {
        let base_dir = env::current_dir().unwrap_or_else(|_| config.cwd.clone());
        let resolved_cwd = resolve_abs_path(&config.cwd, &base_dir);

        // Declaration order guarantees:
        // 1. child handles & job drop FIRST (all sandboxed processes terminated),
        // 2. acl_guard drops SECOND (revokes all ACEs using profile.sid(), removes ac_temp),
        // 3. profile drops LAST (deletes ephemeral AppContainer profile and frees SID).
        let profile = AppContainerProfile::create_or_open(config.profile_name.as_deref())?;
        let mut acl_guard = AclGuard::new(&profile)?;

        // Determine effective RW and RO root lists.
        let mut rw_roots: Vec<PathBuf> = config
            .writable_roots
            .iter()
            .map(|p| resolve_abs_path(p, &base_dir))
            .collect();
        if config.mode == SandboxMode::WorkspaceWrite && rw_roots.is_empty() {
            rw_roots.push(resolved_cwd.clone());
        }

        let mut ro_roots: Vec<PathBuf> = config
            .readable_roots
            .iter()
            .map(|p| resolve_abs_path(p, &base_dir))
            .collect();
        if !is_same_or_under(&resolved_cwd, &rw_roots) {
            ro_roots.push(resolved_cwd.clone());
        }

        // Apply ALLOW ACEs first (RO then RW), then explicit DENY ACEs (read-only-path then deny-path).
        for path in &ro_roots {
            if path.exists() {
                acl_guard.grant_ro(path)?;
            }
        }
        for path in &rw_roots {
            if path.exists() {
                acl_guard.grant_rw(path)?;
            }
        }
        for raw_path in &config.read_only_paths {
            let path = resolve_abs_path(raw_path, &resolved_cwd);
            if path.exists() {
                acl_guard.deny_write_delete(&path)?;
            }
        }
        for raw_path in &config.deny_paths {
            let path = resolve_abs_path(raw_path, &resolved_cwd);
            if path.exists() {
                acl_guard.deny_all(&path)?;
            }
        }

        let job = create_configured_job_object(config.max_processes, config.max_memory_mb)?;

        // Always grant ZERO network capabilities in AppContainer (for both --network off and proxy-pipe).
        let mut sec_caps = SecurityCapabilities {
            app_container_sid: profile.sid(),
            capabilities: null_mut(),
            capability_count: 0,
            reserved: 0,
        };
        let mut attr_list = ProcThreadAttributeList::new(1)?;
        attr_list.update_security_capabilities(&mut sec_caps)?;

        let nul_handle = if suppress_stdio {
            open_inheritable_nul()
        } else {
            None
        };

        let mut startup_info_ex: StartupInfoExW = unsafe { zeroed() };
        startup_info_ex.startup_info.cb = size_of::<StartupInfoExW>() as DWORD;
        if let Some(ref nul) = nul_handle {
            startup_info_ex.startup_info.dw_flags = STARTF_USESTDHANDLES;
            startup_info_ex.startup_info.h_std_input = nul.raw();
            startup_info_ex.startup_info.h_std_output = nul.raw();
            startup_info_ex.startup_info.h_std_error = nul.raw();
        }
        startup_info_ex.lp_attribute_list = attr_list.as_ptr();

        let cmdline_str = build_windows_command_line(&config.program, &config.args);
        let mut cmdline_wide = to_wide_null(&cmdline_str);
        let cwd_wide = to_wide_null(&resolved_cwd);
        let mut env_block = build_unicode_environment_block(acl_guard.temp_dir());

        let mut proc_info: ProcessInformation = unsafe { zeroed() };
        let created = unsafe {
            CreateProcessW(
                null(),
                cmdline_wide.as_mut_ptr(),
                null_mut(),
                null_mut(),
                TRUE,
                CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_mut_ptr().cast::<c_void>(),
                cwd_wide.as_ptr(),
                &startup_info_ex.startup_info,
                &mut proc_info,
            )
        };
        if created == FALSE {
            return Err(last_error_msg("CreateProcessW(AppContainer)"));
        }

        let child_process = SafeHandle::from_raw(proc_info.h_process)
            .ok_or_else(|| "child process handle was null".to_string())?;
        let child_thread = SafeHandle::from_raw(proc_info.h_thread)
            .ok_or_else(|| "child thread handle was null".to_string())?;

        wait_for_child_in_job(&job, &child_process, &child_thread, config.timeout_ms)
    }

    fn run_fallback(config: &RunConfig, primary_err: &str) -> Result<i32, String> {
        eprintln!(
            "{}",
            format_json_error(
                "sandbox_fallback_warning",
                &format!(
                    "{primary_err}; falling back because --allow-fallback was set (mode={})",
                    config.mode.as_str()
                )
            )
        );

        let job = create_configured_job_object(config.max_processes, config.max_memory_mb)?;
        let cmdline_str = build_windows_command_line(&config.program, &config.args);
        let cwd_wide = to_wide_null(&config.cwd);

        let mut startup_info: StartupInfoW = unsafe { zeroed() };
        startup_info.cb = size_of::<StartupInfoW>() as DWORD;
        let mut proc_info: ProcessInformation = unsafe { zeroed() };

        let mut created = FALSE;
        if let Ok(restricted_token) = create_restricted_token(DISABLE_MAX_PRIVILEGE | LUA_TOKEN) {
            let mut cmdline_wide = to_wide_null(&cmdline_str);
            created = unsafe {
                CreateProcessAsUserW(
                    restricted_token.raw(),
                    null(),
                    cmdline_wide.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    TRUE,
                    CREATE_SUSPENDED,
                    null_mut(),
                    cwd_wide.as_ptr(),
                    &startup_info,
                    &mut proc_info,
                )
            };
        }

        if created == FALSE {
            let mut fallback_cmdline = to_wide_null(&cmdline_str);
            let fallback_ok = unsafe {
                CreateProcessW(
                    null(),
                    fallback_cmdline.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    TRUE,
                    CREATE_SUSPENDED,
                    null_mut(),
                    cwd_wide.as_ptr(),
                    &startup_info,
                    &mut proc_info,
                )
            };
            if fallback_ok == FALSE {
                return Err(last_error_msg("CreateProcessW fallback"));
            }
        }

        let child_process = SafeHandle::from_raw(proc_info.h_process)
            .ok_or_else(|| "child process handle was null".to_string())?;
        let child_thread = SafeHandle::from_raw(proc_info.h_thread)
            .ok_or_else(|| "child thread handle was null".to_string())?;

        wait_for_child_in_job(&job, &child_process, &child_thread, config.timeout_ms)
    }

    pub(crate) fn run_sandboxed(config: &RunConfig) -> Result<i32, String> {
        if !config.cwd.exists() || !config.cwd.is_dir() {
            return Err(format!(
                "--cwd '{}' does not exist or is not a directory",
                config.cwd.display()
            ));
        }

        match run_appcontainer(config) {
            Ok(code) => Ok(code),
            Err(primary_err) => {
                if !config.allow_fallback {
                    return Err(format!(
                        "{primary_err} (fail-closed; pass --allow-fallback only for explicit diagnostic fallback)"
                    ));
                }
                run_fallback(config, &primary_err)
            }
        }
    }

    pub(crate) fn run_internal_net_probe(addr_str: &str) -> i32 {
        let Ok(addr) = addr_str.parse::<SocketAddr>() else {
            return 2;
        };
        match TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
            Ok(_) => 0,
            Err(_) => INTERNAL_NET_PROBE_BLOCKED_EXIT,
        }
    }

    fn probe_appcontainer_api() -> (bool, String) {
        match UserEnvApi::load() {
            Ok(api) => match api.derive_sid("codex.py.sandbox.probe") {
                Ok(_sid) => (
                    true,
                    "userenv.dll AppContainer exports present and DeriveAppContainerSidFromAppContainerName succeeded (S_OK)".into(),
                ),
                Err(err) => (false, err),
            },
            Err(err) => (false, err),
        }
    }

    pub(crate) fn probe_network_blocked_in_appcontainer(ro_dir: &Path) -> (bool, String) {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => return (false, format!("network probe failed to bind loopback listener: {e}")),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => return (false, format!("network probe failed to query local_addr: {e}")),
        };
        if let Err(e) = listener.set_nonblocking(true) {
            return (false, format!("network probe failed to set nonblocking listener: {e}"));
        }

        let connected = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let connected_bg = Arc::clone(&connected);
        let stop_bg = Arc::clone(&stop);

        let accept_thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((_stream, _peer)) => {
                        connected_bg.store(true, Ordering::SeqCst);
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let result = (|| -> (bool, String) {
            // Prefer ultra-fast self-invocation (--internal-net-probe) when running as the
            // standalone codex-win-sandbox binary; under `cargo test`, current_exe is the
            // libtest harness so fall back to System32 curl.exe.
            if !cfg!(test) {
                if let Ok(exe_path) = env::current_exe() {
                    if let Some(exe_dir) = exe_path.parent() {
                        let mut cfg = RunConfig::minimal(
                            ro_dir.to_path_buf(),
                            SandboxMode::ReadOnly,
                            exe_path.to_string_lossy().into_owned(),
                            vec!["--internal-net-probe".into(), addr.to_string()],
                        );
                        cfg.timeout_ms = Some(5_000);
                        cfg.readable_roots.push(exe_dir.to_path_buf());
                        if let Ok(code) = run_appcontainer_with_stdio(&cfg, true) {
                            let peer_accepted = connected.load(Ordering::SeqCst);
                            if code == INTERNAL_NET_PROBE_BLOCKED_EXIT && !peer_accepted {
                                return (
                                    true,
                                    "live AppContainer network probe blocked loopback TCP egress (self-probe exit 42)".into(),
                                );
                            }
                            if code == 0 || peer_accepted {
                                return (
                                    false,
                                    "live AppContainer network probe FAILED: child connected to loopback TCP listener".into(),
                                );
                            }
                        }
                    }
                }
            }

            let curl_path = Path::new(r"C:\Windows\System32\curl.exe");
            if curl_path.exists() {
                let mut cfg = RunConfig::minimal(
                    ro_dir.to_path_buf(),
                    SandboxMode::ReadOnly,
                    curl_path.to_string_lossy().into_owned(),
                    vec![
                        "-s".into(),
                        "--connect-timeout".into(),
                        "1".into(),
                        format!("http://{addr}/"),
                    ],
                );
                cfg.timeout_ms = Some(5_000);
                match run_appcontainer_with_stdio(&cfg, true) {
                    Ok(code) => {
                        let peer_accepted = connected.load(Ordering::SeqCst);
                        // curl exit 7 = CURLE_COULDNT_CONNECT, 28 = timeout
                        if (code == 7 || code == 28) && !peer_accepted {
                            return (
                                true,
                                format!(
                                    "live AppContainer network probe blocked loopback TCP egress (curl exit {code})"
                                ),
                            );
                        }
                        return (
                            false,
                            format!(
                                "live AppContainer network probe did not confirm block (curl exit {code}, accepted={peer_accepted})"
                            ),
                        );
                    }
                    Err(err) => {
                        return (
                            false,
                            format!("live AppContainer network probe failed to execute curl.exe: {err}"),
                        );
                    }
                }
            }

            (
                false,
                "live AppContainer network probe could not find self binary or System32 curl.exe"
                    .into(),
            )
        })();

        stop.store(true, Ordering::SeqCst);
        let _ = accept_thread.join();
        result
    }

    pub(crate) fn probe_capabilities() -> ProbeReport {
        let mut notes = Vec::new();

        let job_objects = match create_configured_job_object(None, None) {
            Ok(_job) => {
                notes.push(
                    "Job Object created with KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION + BasicUIRestrictions".into(),
                );
                true
            }
            Err(err) => {
                notes.push(format!("Job Object probe failed: {err}"));
                false
            }
        };

        let restricted_token = match create_restricted_token(DISABLE_MAX_PRIVILEGE) {
            Ok(_token) => {
                notes.push("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) succeeded".into());
                true
            }
            Err(err) => {
                notes.push(format!(
                    "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) failed: {err}"
                ));
                false
            }
        };

        let (appcontainer_available, appcontainer_note) = probe_appcontainer_api();
        notes.push(appcontainer_note);

        let mut fs_outside_read_blocked = false;
        let mut fs_readonly_write_blocked = false;
        let mut fs_workspace_write_ok = false;
        let mut network_blocked = false;

        if appcontainer_available {
            match TempDirGuard::create("codex-probe") {
                Ok(probe_root) => {
                    let secret_dir = probe_root.path().join("secret");
                    let ro_dir = probe_root.path().join("ro");
                    let rw_dir = probe_root.path().join("rw");
                    let setup_ok = fs::create_dir_all(&secret_dir).is_ok()
                        && fs::create_dir_all(&ro_dir).is_ok()
                        && fs::create_dir_all(&rw_dir).is_ok();
                    let secret_file = secret_dir.join("secret.txt");

                    if setup_ok && fs::write(&secret_file, "codex-probe-secret").is_ok() {
                        // 1. Outside secret read MUST fail inside AppContainer.
                        let outside_cfg = RunConfig::minimal(
                            ro_dir.clone(),
                            SandboxMode::ReadOnly,
                            "cmd.exe",
                            vec![
                                "/d".into(),
                                "/s".into(),
                                "/c".into(),
                                format!("type \"{}\"", secret_file.display()),
                            ],
                        );
                        match run_appcontainer_with_stdio(&outside_cfg, true) {
                            Ok(code) if code != 0 => {
                                fs_outside_read_blocked = true;
                                notes.push(format!(
                                    "live AppContainer probe blocked ungranted outside file read (exit {code})"
                                ));
                            }
                            Ok(0) => notes.push(
                                "live AppContainer probe FAILED: ungranted outside file read succeeded"
                                    .into(),
                            ),
                            Ok(_) => unreachable!(),
                            Err(err) => notes.push(format!(
                                "live AppContainer outside-read probe failed to run: {err}"
                            )),
                        }

                        // 2. Write in read-only mode MUST fail and file MUST NOT exist.
                        let ro_target = ro_dir.join("test.txt");
                        let ro_cfg = RunConfig::minimal(
                            ro_dir.clone(),
                            SandboxMode::ReadOnly,
                            "cmd.exe",
                            vec![
                                "/d".into(),
                                "/s".into(),
                                "/c".into(),
                                format!("echo x > \"{}\"", ro_target.display()),
                            ],
                        );
                        match run_appcontainer_with_stdio(&ro_cfg, true) {
                            Ok(code) if code != 0 && !ro_target.exists() => {
                                fs_readonly_write_blocked = true;
                                notes.push(format!(
                                    "live AppContainer probe blocked write in read-only mode (exit {code})"
                                ));
                            }
                            Ok(code) => notes.push(format!(
                                "live AppContainer read-only write probe FAILED (exit {code}, exists={})",
                                ro_target.exists()
                            )),
                            Err(err) => notes.push(format!(
                                "live AppContainer read-only write probe failed to run: {err}"
                            )),
                        }

                        // 3. Write in workspace-write mode MUST succeed and contain "ok".
                        let rw_target = rw_dir.join("ok.txt");
                        let rw_cfg = RunConfig::minimal(
                            rw_dir.clone(),
                            SandboxMode::WorkspaceWrite,
                            "cmd.exe",
                            vec![
                                "/d".into(),
                                "/s".into(),
                                "/c".into(),
                                format!("echo ok > \"{}\"", rw_target.display()),
                            ],
                        );
                        match run_appcontainer_with_stdio(&rw_cfg, true) {
                            Ok(0) => {
                                let content = fs::read_to_string(&rw_target).unwrap_or_default();
                                if content.trim() == "ok" {
                                    fs_workspace_write_ok = true;
                                    notes.push(
                                        "live AppContainer probe allowed write inside workspace-write root".into(),
                                    );
                                } else {
                                    notes.push(format!(
                                        "live AppContainer workspace-write probe wrote unexpected content: {content:?}"
                                    ));
                                }
                            }
                            Ok(code) => notes.push(format!(
                                "live AppContainer workspace-write probe failed with exit {code}"
                            )),
                            Err(err) => notes.push(format!(
                                "live AppContainer workspace-write probe failed to run: {err}"
                            )),
                        }

                        // 4. Outbound TCP network egress MUST be blocked.
                        let (net_ok, net_note) = probe_network_blocked_in_appcontainer(&ro_dir);
                        network_blocked = net_ok;
                        notes.push(net_note);
                    } else {
                        notes.push("failed to initialize probe temporary directories".into());
                    }
                }
                Err(err) => {
                    notes.push(format!("failed to create probe temp dir: {err}"));
                }
            }
        }

        let appcontainer_enforced = appcontainer_available
            && fs_outside_read_blocked
            && fs_readonly_write_blocked
            && fs_workspace_write_ok
            && network_blocked;

        ProbeReport {
            os: "windows".into(),
            job_objects,
            restricted_token,
            appcontainer_available,
            appcontainer_enforced,
            fs_outside_read_blocked,
            fs_readonly_write_blocked,
            fs_workspace_write_ok,
            network_blocked,
            notes,
        }
    }
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else if (1..=255).contains(&code) {
        ExitCode::from(code as u8)
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    #[cfg(not(windows))]
    {
        eprintln!(
            "{}",
            format_json_error(
                "unsupported_os",
                "codex-win-sandbox is Windows-only; use bubblewrap (bwrap) on Linux or sandbox-exec on macOS."
            )
        );
        return ExitCode::from(2);
    }

    #[cfg(windows)]
    {
        let raw_args: Vec<String> = env::args().skip(1).collect();
        let command = match parse_args(raw_args) {
            Ok(cmd) => cmd,
            Err(err) => {
                eprintln!("{}", format_json_error("invalid_arguments", &err));
                return ExitCode::from(2);
            }
        };

        match command {
            CliCommand::Help => {
                print!("{}", usage_text());
                ExitCode::SUCCESS
            }
            CliCommand::Probe => {
                let report = win32::probe_capabilities();
                println!("{}", report.to_json());
                ExitCode::SUCCESS
            }
            CliCommand::DeriveSid(name) => match win32::derive_appcontainer_sid_string(&name) {
                Ok(sid) => {
                    println!("{sid}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", format_json_error("derive_sid_failed", &err));
                    ExitCode::from(1)
                }
            },
            CliCommand::InternalNetProbe(addr) => {
                exit_code_from_i32(win32::run_internal_net_probe(&addr))
            }
            CliCommand::Run(cfg) => match win32::run_sandboxed(&cfg) {
                Ok(code) => exit_code_from_i32(code),
                Err(err) => {
                    eprintln!("{}", format_json_error("sandbox_execution_failed", &err));
                    ExitCode::from(1)
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn make_test_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = env::temp_dir().join(format!(
            "codex-win-sbx-test-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    #[test]
    fn parse_probe_command() {
        let cmd = parse_args(["--probe"]).expect("probe should parse");
        assert_eq!(cmd, CliCommand::Probe);
    }

    #[test]
    fn parse_derive_sid_command() {
        let cmd = parse_args(["--derive-sid", "codex.py.proxy.test"])
            .expect("derive-sid should parse");
        assert_eq!(cmd, CliCommand::DeriveSid("codex.py.proxy.test".into()));
    }

    #[test]
    fn parse_run_command_with_all_options() {
        let cmd = parse_args([
            "--cwd",
            "C:\\work",
            "--mode",
            "workspace-write",
            "--readable-root",
            "C:\\tools\\ro1",
            "--readable-root",
            "C:\\tools\\ro2",
            "--writable-root",
            "C:\\work\\out",
            "--read-only-path",
            "C:\\work\\.git",
            "--read-only-path",
            "C:\\work\\.codex",
            "--deny-path",
            "C:\\work\\.env",
            "--network",
            "proxy-pipe",
            "--proxy-pipe",
            r"\\.\pipe\codex-proxy-1",
            "--profile-name",
            "codex.py.custom.1",
            "--timeout-ms",
            "2500",
            "--max-processes",
            "16",
            "--max-memory-mb",
            "512",
            "--allow-fallback",
            "--",
            "cmd.exe",
            "/C",
            "echo hello",
        ])
        .expect("run command should parse");

        assert_eq!(
            cmd,
            CliCommand::Run(Box::new(RunConfig {
                cwd: PathBuf::from("C:\\work"),
                mode: SandboxMode::WorkspaceWrite,
                timeout_ms: Some(2500),
                allow_fallback: true,
                readable_roots: vec![PathBuf::from("C:\\tools\\ro1"), PathBuf::from("C:\\tools\\ro2")],
                writable_roots: vec![PathBuf::from("C:\\work\\out")],
                read_only_paths: vec![PathBuf::from("C:\\work\\.git"), PathBuf::from("C:\\work\\.codex")],
                deny_paths: vec![PathBuf::from("C:\\work\\.env")],
                network: NetworkMode::ProxyPipe,
                proxy_pipe: Some(r"\\.\pipe\codex-proxy-1".into()),
                profile_name: Some("codex.py.custom.1".into()),
                max_processes: Some(16),
                max_memory_mb: Some(512),
                program: "cmd.exe".into(),
                args: vec!["/C".into(), "echo hello".into()],
            }))
        );
    }

    #[test]
    fn parse_rejects_invalid_combinations_and_values() {
        assert!(parse_args::<[&str; 0], &str>([]).is_err());
        assert!(parse_args(["--probe", "--cwd", "."]).is_err());
        assert!(parse_args(["--derive-sid", "abc", "--probe"]).is_err());
        assert!(parse_args(["--derive-sid", ""]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "full-access", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--timeout-ms", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--max-processes", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--max-memory-mb", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--network", "full", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--proxy-pipe", r"\\.\pipe\x", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only"]).is_err());
    }

    #[test]
    fn json_escaping_and_probe_serialization() {
        let report = ProbeReport {
            os: "windows".into(),
            job_objects: true,
            restricted_token: true,
            appcontainer_available: false,
            appcontainer_enforced: false,
            fs_outside_read_blocked: false,
            fs_readonly_write_blocked: false,
            fs_workspace_write_ok: false,
            network_blocked: false,
            notes: vec!["quote \" and slash \\ test".into()],
        };
        let json = report.to_json();
        assert_eq!(
            json,
            "{\"os\": \"windows\", \"job_objects\": true, \"restricted_token\": true, \"appcontainer_available\": false, \"appcontainer_enforced\": false, \"fs_outside_read_blocked\": false, \"fs_readonly_write_blocked\": false, \"fs_workspace_write_ok\": false, \"network_blocked\": false, \"notes\": [\"quote \\\" and slash \\\\ test\"]}"
        );
    }

    #[test]
    fn windows_argument_quoting_rules() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_windows_arg("C:\\Program Files\\"), "\"C:\\Program Files\\\\\"");
        assert_eq!(
            build_windows_command_line("cmd.exe", &["/C".into(), "echo hi there".into()]),
            "cmd.exe /C \"echo hi there\""
        );
    }

    #[test]
    fn cmd_exe_raw_command_line_rules() {
        assert!(is_cmd_exe("cmd.exe"));
        assert!(is_cmd_exe("CMD"));
        assert!(is_cmd_exe("C:\\Windows\\System32\\cmd.exe"));
        assert!(is_cmd_exe("/usr/bin/CMD.EXE"));
        assert!(!is_cmd_exe("python.exe"));

        // cmd.exe /d /s /c must NOT backslash-escape inner double quotes.
        assert_eq!(
            build_windows_command_line(
                "cmd.exe",
                &[
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    "type \"C:\\dir with space\\file.txt\"".into(),
                ],
            ),
            "cmd.exe /d /s /c \"type \"C:\\dir with space\\file.txt\"\""
        );

        assert_eq!(
            build_windows_command_line(
                "C:\\Windows\\System32\\CMD.EXE",
                &[
                    "/d".into(),
                    "/s".into(),
                    "/k".into(),
                    "echo \"hello\" > \"C:\\out dir\\out.txt\"".into(),
                ],
            ),
            "C:\\Windows\\System32\\CMD.EXE /d /s /k \"echo \"hello\" > \"C:\\out dir\\out.txt\"\""
        );

        // Non-cmd programs keep CRT CommandLineToArgvW backslash-escaping.
        assert_eq!(
            build_windows_command_line(
                "python.exe",
                &["-c".into(), "print(\"hello\")".into()],
            ),
            "python.exe -c \"print(\\\"hello\\\")\""
        );
    }

    #[cfg(windows)]
    #[test]
    fn win32_run_sandboxed_cmd_quoted_paths_nested_quotes_and_redirection() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let base_dir = env::temp_dir().join(format!(
            "codex win sandbox f4 {} {}",
            std::process::id(),
            nonce
        ));
        fs::create_dir_all(&base_dir).expect("create temp dir with spaces");

        let input_path = base_dir.join("input file.txt");
        let copied_path = base_dir.join("copied out.txt");
        let nested_path = base_dir.join("nested quotes.txt");
        let redir_path = base_dir.join("out.txt");
        fs::write(&input_path, "quoted-path-payload-ok\r\n").expect("write input file");

        // 1. Quoted path with spaces via `type "..." > "..."`
        let copy_cmd = format!(
            "type \"{}\" > \"{}\"",
            input_path.display(),
            copied_path.display()
        );
        let copy_cfg = RunConfig::minimal(
            base_dir.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), copy_cmd],
        );
        assert_eq!(
            win32::run_sandboxed(&copy_cfg).expect("type with quoted path must succeed"),
            0
        );
        let copied_text = fs::read_to_string(&copied_path).expect("read copied file");
        assert!(
            copied_text.contains("quoted-path-payload-ok"),
            "unexpected copied content: {copied_text:?}"
        );

        // 2. Nested quotes / echo with quotes redirected to a quoted path with spaces
        let nested_cmd = format!(
            "echo \"alpha\" \"beta\" > \"{}\"",
            nested_path.display()
        );
        let nested_cfg = RunConfig::minimal(
            base_dir.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), nested_cmd],
        );
        assert_eq!(
            win32::run_sandboxed(&nested_cfg).expect("echo with nested quotes must succeed"),
            0
        );
        let nested_text = fs::read_to_string(&nested_path).expect("read nested quotes file");
        assert!(
            nested_text.contains("\"alpha\" \"beta\""),
            "unexpected nested quotes output: {nested_text:?}"
        );

        // 3. Simple redirection in cwd with spaces
        let redir_cfg = RunConfig::minimal(
            base_dir.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                "echo hello > out.txt".into(),
            ],
        );
        assert_eq!(
            win32::run_sandboxed(&redir_cfg).expect("redirection must succeed"),
            0
        );
        let redir_text = fs::read_to_string(&redir_path).expect("read redirected file");
        assert_eq!(redir_text.trim(), "hello");

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_job_object_and_restricted_token_creation_succeed() {
        let _job = win32::create_configured_job_object(Some(8), Some(256))
            .expect("Job Object creation + configuration must succeed on Windows");
        let _tok_min = win32::create_restricted_token(win32::DISABLE_MAX_PRIVILEGE)
            .expect("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) must succeed on Windows");
        let _tok_lua = win32::create_restricted_token(
            win32::DISABLE_MAX_PRIVILEGE | win32::LUA_TOKEN,
        )
        .expect("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN) must succeed on Windows");
    }

    #[cfg(windows)]
    #[test]
    fn win32_probe_reports_real_capabilities() {
        let report = win32::probe_capabilities();
        assert_eq!(report.os, "windows");
        assert!(report.job_objects, "expected Job Objects to be available");
        assert!(
            report.restricted_token,
            "expected Restricted Token creation to succeed"
        );
        let json = report.to_json();
        assert!(json.contains("\"os\": \"windows\""));
        assert!(json.contains("\"job_objects\": true"));
        assert!(json.contains("\"restricted_token\": true"));
    }

    #[cfg(windows)]
    #[test]
    fn win32_run_sandboxed_propagates_exit_code_fail_closed() {
        let cwd = make_test_dir("exit-code");

        let ok_cfg = RunConfig::minimal(
            cwd.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec!["/C".into(), "exit 0".into()],
        );
        assert_eq!(
            win32::run_sandboxed(&ok_cfg).expect("sandboxed child should succeed fail-closed"),
            0
        );

        let nonzero_cfg = RunConfig::minimal(
            cwd.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/C".into(), "exit 7".into()],
        );
        assert_eq!(
            win32::run_sandboxed(&nonzero_cfg)
                .expect("sandboxed child should propagate non-zero exit code"),
            7
        );

        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[cfg(windows)]
    #[test]
    fn win32_run_sandboxed_enforces_timeout_and_kills_job() {
        let cwd = make_test_dir("timeout");
        let mut cfg = RunConfig::minimal(
            cwd.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                "for /L %i in (1,1,5000000) do @cd .".into(),
            ],
        );
        cfg.timeout_ms = Some(300);
        let exit = win32::run_sandboxed(&cfg).expect("timeout should return clean exit code 124");
        assert_eq!(exit, 124);

        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_blocks_outside_read_and_write() {
        let workspace = make_test_dir("outside-ws");
        let outside = make_test_dir("outside-secret");
        let secret_file = outside.join("secret.txt");
        let outside_write = outside.join("pwn.txt");
        std::fs::write(&secret_file, "SECRET_OUTSIDE_VALUE").expect("write secret");

        let read_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("type \"{}\"", secret_file.display()),
            ],
        );
        let read_exit = win32::run_sandboxed(&read_cfg).expect("sandbox run must complete");
        assert_ne!(
            read_exit, 0,
            "AppContainer must block reading ungranted outside file"
        );

        let write_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("echo pwn > \"{}\"", outside_write.display()),
            ],
        );
        let write_exit = win32::run_sandboxed(&write_cfg).expect("sandbox run must complete");
        assert_ne!(
            write_exit, 0,
            "AppContainer must block writing outside workspace"
        );
        assert!(
            !outside_write.exists(),
            "outside file must not be created by AppContainer child"
        );

        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_read_only_blocks_workspace_write() {
        let workspace = make_test_dir("ro-ws");
        let existing = workspace.join("readme.txt");
        let attempted = workspace.join("blocked.txt");
        std::fs::write(&existing, "hello-ro").expect("write existing file");

        // Reading inside cwd in read-only mode succeeds (and writing to isolated %TEMP% succeeds).
        let read_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("type \"{}\" > \"%TEMP%\\ro_read_check.txt\"", existing.display()),
            ],
        );
        assert_eq!(
            win32::run_sandboxed(&read_cfg).expect("read in read-only cwd should run"),
            0
        );

        // Writing inside cwd in read-only mode MUST fail.
        let write_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("echo blocked > \"{}\"", attempted.display()),
            ],
        );
        let exit = win32::run_sandboxed(&write_cfg).expect("write attempt should run");
        assert_ne!(exit, 0, "write in read-only mode must fail");
        assert!(
            !attempted.exists(),
            "file must not be created in read-only workspace"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_writable_root_and_protected_read_only_path() {
        let workspace = make_test_dir("rw-protected");
        let git_dir = workspace.join(".git");
        std::fs::create_dir_all(&git_dir).expect("create .git dir");
        let git_config = git_dir.join("config");
        std::fs::write(&git_config, "[core]\n\trepositoryformatversion = 0\n")
            .expect("write .git/config");

        let ok_file = workspace.join("allowed.txt");
        let copied_git = workspace.join("git_config_copy.txt");

        // Can write inside workspace...
        let mut ok_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("echo ok > \"{}\"", ok_file.display()),
            ],
        );
        ok_cfg.writable_roots.push(workspace.clone());
        ok_cfg.read_only_paths.push(git_dir.clone());
        assert_eq!(
            win32::run_sandboxed(&ok_cfg).expect("workspace write must succeed"),
            0
        );
        assert_eq!(
            std::fs::read_to_string(&ok_file)
                .expect("read allowed file")
                .trim(),
            "ok"
        );

        // ...can still READ .git/config...
        let mut read_git_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("type \"{}\" > \"{}\"", git_config.display(), copied_git.display()),
            ],
        );
        read_git_cfg.writable_roots.push(workspace.clone());
        read_git_cfg.read_only_paths.push(git_dir.clone());
        assert_eq!(
            win32::run_sandboxed(&read_git_cfg).expect("reading .git/config must succeed"),
            0
        );
        assert!(
            std::fs::read_to_string(&copied_git)
                .expect("read copied git config")
                .contains("repositoryformatversion"),
            "copied .git/config should match original content"
        );

        // ...but CANNOT modify or delete .git/config!
        let mut write_git_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("echo pwn >> \"{}\"", git_config.display()),
            ],
        );
        write_git_cfg.writable_roots.push(workspace.clone());
        write_git_cfg.read_only_paths.push(git_dir.clone());
        let write_exit =
            win32::run_sandboxed(&write_git_cfg).expect("blocked write to .git/config must run");
        assert_ne!(
            write_exit, 0,
            "AppContainer must block modifying protected --read-only-path (.git/config)"
        );
        let after = std::fs::read_to_string(&git_config).expect("read .git/config after");
        assert!(
            !after.contains("pwn"),
            ".git/config must remain unmodified: {after:?}"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_deny_path_blocks_env_read() {
        let workspace = make_test_dir("deny-env");
        let env_file = workspace.join(".env");
        let leak_file = workspace.join("leaked.txt");
        std::fs::write(&env_file, "API_KEY=super-secret-token\r\n").expect("write .env");

        let mut cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("type \"{}\" > \"{}\"", env_file.display(), leak_file.display()),
            ],
        );
        cfg.deny_paths.push(env_file.clone());

        let exit = win32::run_sandboxed(&cfg).expect("deny-path test must run");
        assert_ne!(
            exit, 0,
            "AppContainer must block reading --deny-path (.env) even inside writable workspace"
        );
        let leaked = std::fs::read_to_string(&leak_file).unwrap_or_default();
        assert!(
            !leaked.contains("super-secret-token"),
            "secret from .env must never be readable: {leaked:?}"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_explicit_readable_root_allows_read_blocks_write() {
        let workspace = make_test_dir("explicit-ro-ws");
        let extra_ro = make_test_dir("explicit-ro-dir");
        let ro_file = extra_ro.join("data.txt");
        let ro_write = extra_ro.join("mutated.txt");
        let copied = workspace.join("copied_from_ro.txt");
        std::fs::write(&ro_file, "readable-root-payload").expect("write data.txt");

        // Reading from explicit --readable-root succeeds.
        let mut read_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("type \"{}\" > \"{}\"", ro_file.display(), copied.display()),
            ],
        );
        read_cfg.readable_roots.push(extra_ro.clone());
        assert_eq!(
            win32::run_sandboxed(&read_cfg).expect("read from --readable-root must succeed"),
            0
        );
        assert!(
            std::fs::read_to_string(&copied)
                .expect("read copied file")
                .contains("readable-root-payload"),
            "file read from --readable-root must match payload"
        );

        // Writing to explicit --readable-root fails.
        let mut write_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("echo nope > \"{}\"", ro_write.display()),
            ],
        );
        write_cfg.readable_roots.push(extra_ro.clone());
        let exit = win32::run_sandboxed(&write_cfg).expect("write attempt must run");
        assert_ne!(exit, 0, "writing to --readable-root must be denied");
        assert!(!ro_write.exists(), "mutated file must not be created");

        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&extra_ro);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_acl_cleanup_leaves_no_stale_aces() {
        use std::process::Command;

        let workspace = make_test_dir("acl-cleanup");
        let git_dir = workspace.join(".git");
        let env_file = workspace.join(".env");
        std::fs::create_dir_all(&git_dir).expect("create .git");
        std::fs::write(&env_file, "SECRET=1").expect("write .env");

        let profile_name = format!("codex.py.acl.cleanup.{}", std::process::id());
        let sid_str = win32::derive_appcontainer_sid_string(&profile_name)
            .expect("derive SID for named profile");

        let mut cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), "echo clean > out.txt".into()],
        );
        cfg.profile_name = Some(profile_name.clone());
        cfg.read_only_paths.push(git_dir.clone());
        cfg.deny_paths.push(env_file.clone());

        assert_eq!(win32::run_sandboxed(&cfg).expect("run must succeed"), 0);

        for target in [&workspace, &git_dir, &env_file] {
            let output = Command::new("icacls")
                .arg(target)
                .output()
                .expect("icacls should execute");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                !stdout.contains(&sid_str) && !stdout.contains(&profile_name),
                "stale AppContainer ACE remained on '{}':\n{stdout}",
                target.display()
            );
        }

        win32::delete_appcontainer_profile(&profile_name);
        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_blocks_network_egress() {
        let ro_dir = make_test_dir("net-block");
        let (blocked, note) = win32::probe_network_blocked_in_appcontainer(&ro_dir);
        assert!(
            blocked,
            "expected AppContainer to block outbound TCP egress: {note}"
        );
        let _ = std::fs::remove_dir_all(&ro_dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_probe_reports_appcontainer_enforced() {
        let report = win32::probe_capabilities();
        assert!(
            report.appcontainer_available,
            "expected AppContainer API available; notes={:?}",
            report.notes
        );
        assert!(
            report.fs_outside_read_blocked,
            "expected fs_outside_read_blocked=true; notes={:?}",
            report.notes
        );
        assert!(
            report.fs_readonly_write_blocked,
            "expected fs_readonly_write_blocked=true; notes={:?}",
            report.notes
        );
        assert!(
            report.fs_workspace_write_ok,
            "expected fs_workspace_write_ok=true; notes={:?}",
            report.notes
        );
        assert!(
            report.network_blocked,
            "expected network_blocked=true; notes={:?}",
            report.notes
        );
        assert!(
            report.appcontainer_enforced,
            "expected appcontainer_enforced=true; notes={:?}",
            report.notes
        );
        let json = report.to_json();
        assert!(json.contains("\"appcontainer_enforced\": true"));
        assert!(json.contains("\"fs_outside_read_blocked\": true"));
        assert!(json.contains("\"fs_readonly_write_blocked\": true"));
        assert!(json.contains("\"fs_workspace_write_ok\": true"));
        assert!(json.contains("\"network_blocked\": true"));
    }

    #[cfg(windows)]
    #[test]
    fn win32_derive_sid_prints_valid_appcontainer_sid() {
        let sid1 = win32::derive_appcontainer_sid_string("codex.py.test.sid.determinism")
            .expect("derive_appcontainer_sid_string must succeed");
        let sid2 = win32::derive_appcontainer_sid_string("codex.py.test.sid.determinism")
            .expect("derive_appcontainer_sid_string must be deterministic");
        assert!(
            sid1.starts_with("S-1-15-2-"),
            "expected AppContainer SID prefix S-1-15-2-, got {sid1:?}"
        );
        assert_eq!(sid1, sid2, "derived AppContainer SID must be deterministic");
    }
}
