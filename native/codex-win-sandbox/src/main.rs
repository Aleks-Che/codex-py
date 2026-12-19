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
    lock_timeout_ms: Option<u64>,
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
    status_file: Option<PathBuf>,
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
            lock_timeout_ms: None,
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
            status_file: None,
            program: program.into(),
            args,
        }
    }
}

const DEFAULT_ACL_LOCK_TIMEOUT_MS_U64: u64 = 30_000;

fn effective_lock_timeout_ms(config: &RunConfig) -> u64 {
    if let Some(explicit) = config.lock_timeout_ms {
        return explicit;
    }
    let child_ms = config.timeout_ms.map(u64::from).unwrap_or(0);
    child_ms
        .saturating_mul(3)
        .max(DEFAULT_ACL_LOCK_TIMEOUT_MS_U64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Probe,
    DeriveSid(String),
    RecoverAclJournal {
        reconcile_pending: bool,
    },
    InternalNetProbe(String),
    InternalPipeProxyShim {
        pipe_path: String,
        program: String,
        args: Vec<String>,
    },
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

fn format_status_file_json(
    exit_code: i32,
    timed_out: bool,
    lock_timed_out: bool,
    error: Option<&str>,
) -> String {
    match error {
        Some(err) => format!(
            "{{\"exit_code\": {exit_code}, \"timed_out\": {timed_out}, \"lock_timed_out\": {lock_timed_out}, \"error\": \"{}\"}}",
            json_escape(err),
        ),
        None => format!(
            "{{\"exit_code\": {exit_code}, \"timed_out\": {timed_out}, \"lock_timed_out\": {lock_timed_out}}}"
        ),
    }
}

fn format_status_fallback_line(
    exit_code: i32,
    timed_out: bool,
    lock_timed_out: bool,
    status_file_error: &str,
) -> String {
    format!(
        "CODEX_SANDBOX_STATUS:{{\"exit_code\":{exit_code},\"timed_out\":{timed_out},\"lock_timed_out\":{lock_timed_out},\"status_file_error\":\"{}\"}}",
        json_escape(status_file_error),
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
       codex-win-sandbox --recover-acl-journal [--reconcile-pending]\n\
       codex-win-sandbox --cwd <dir> --mode <read-only|workspace-write> [OPTIONS] -- <program> [args...]\n\
     \n\
     OPTIONS:\n\
       --probe                     Run live Win32 + AppContainer negative self-probe and print JSON report\n\
       --derive-sid <name>         Derive and print the AppContainer SID string (S-1-15-2-...) for <name>\n\
       --recover-acl-journal       Recover stale DACLs and profiles from crashed sandbox runs and print JSON summary\n\
       --reconcile-pending         With --recover-acl-journal, finalize absent pre-identity pending placeholders after operator inspection\n\
       --cwd <dir>                 Working directory for the child process\n\
       --mode <mode>               Sandbox mode: read-only | workspace-write\n\
       --readable-root <dir>       Explicit directory granted read+execute (repeatable)\n\
       --writable-root <dir>       Explicit directory granted read+write+execute+delete (repeatable)\n\
       --read-only-path <path>     Protected subpath denied write+delete inside granted roots (repeatable)\n\
       --deny-path <path>          Denied subpath blocked from read+write+delete (repeatable)\n\
       --network <off|proxy-pipe>  Network mode (default: off; both grant zero AppContainer net capabilities)\n\
       --proxy-pipe <pipe_path>    Host-side Named Pipe path when using --network proxy-pipe\n\
       --profile-name <name>       Explicit AppContainer profile moniker (optional; newly created profiles are cleaned up on exit)\n\
       --timeout-ms <ms>           Optional child execution wall-clock timeout in milliseconds\n\
       --lock-timeout-ms <ms>      Optional cross-process ACL mutex wait timeout in milliseconds (default: max(30000, timeout_ms * 3))\n\
       --max-processes <N>         Optional Job Object active process limit\n\
       --max-memory-mb <MB>        Optional Job Object memory limit in MiB\n\
       --status-file <path>        Optional path to atomically write JSON execution status (exit_code, timed_out, lock_timed_out)\n\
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
            "missing arguments; pass --probe, --derive-sid <name>, --recover-acl-journal, --help, or --cwd ... -- <program>"
                .into(),
        );
    }

    let mut probe = false;
    let mut derive_sid: Option<String> = None;
    let mut recover_acl_journal = false;
    let mut reconcile_pending = false;
    let mut internal_net_probe: Option<String> = None;
    let mut internal_pipe_proxy_shim: Option<String> = None;

    let mut cwd: Option<PathBuf> = None;
    let mut mode: Option<SandboxMode> = None;
    let mut timeout_ms: Option<u32> = None;
    let mut lock_timeout_ms: Option<u64> = None;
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
    let mut status_file: Option<PathBuf> = None;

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
            "--recover-acl-journal" => {
                recover_acl_journal = true;
                idx += 1;
            }
            "--reconcile-pending" => {
                reconcile_pending = true;
                idx += 1;
            }
            "--internal-net-probe" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --internal-net-probe".to_string())?;
                internal_net_probe = Some(val.clone());
                idx += 2;
            }
            "--internal-pipe-proxy-shim" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --internal-pipe-proxy-shim".to_string())?;
                if val.trim().is_empty() {
                    return Err("--internal-pipe-proxy-shim must not be empty".into());
                }
                internal_pipe_proxy_shim = Some(val.clone());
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
            "--lock-timeout-ms" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --lock-timeout-ms".to_string())?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    format!("invalid --lock-timeout-ms '{val}'; expected positive u64")
                })?;
                if parsed == 0 {
                    return Err("--lock-timeout-ms must be greater than 0".into());
                }
                lock_timeout_ms = Some(parsed);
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
            "--status-file" => {
                let val = items
                    .get(idx + 1)
                    .ok_or_else(|| "missing value for --status-file".to_string())?;
                if val.trim().is_empty() {
                    return Err("--status-file must not be empty".into());
                }
                status_file = Some(PathBuf::from(val));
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

    let has_run_only_flags = cwd.is_some()
        || mode.is_some()
        || timeout_ms.is_some()
        || lock_timeout_ms.is_some()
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
        || status_file.is_some();

    let has_run_flags = has_run_only_flags || command_start.is_some();

    let standalone_count = usize::from(probe)
        + usize::from(derive_sid.is_some())
        + usize::from(recover_acl_journal)
        + usize::from(internal_net_probe.is_some())
        + usize::from(internal_pipe_proxy_shim.is_some());

    if standalone_count > 1 {
        return Err(
            "--probe, --derive-sid, --recover-acl-journal, --internal-net-probe, and --internal-pipe-proxy-shim are mutually exclusive"
                .into(),
        );
    }

    if reconcile_pending && !recover_acl_journal {
        return Err("--reconcile-pending requires --recover-acl-journal".into());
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

    if recover_acl_journal {
        if has_run_flags {
            return Err("--recover-acl-journal cannot be combined with execution flags".into());
        }
        return Ok(CliCommand::RecoverAclJournal { reconcile_pending });
    }

    if let Some(addr) = internal_net_probe {
        if has_run_flags {
            return Err("--internal-net-probe cannot be combined with execution flags".into());
        }
        return Ok(CliCommand::InternalNetProbe(addr));
    }

    if let Some(pipe_path) = internal_pipe_proxy_shim {
        if has_run_only_flags {
            return Err(
                "--internal-pipe-proxy-shim cannot be combined with sandbox setup flags".into(),
            );
        }
        let start = command_start
            .ok_or_else(|| "missing '-- <program> [args...]' after --internal-pipe-proxy-shim".to_string())?;
        if start >= items.len() {
            return Err("missing <program> after '--' for --internal-pipe-proxy-shim".into());
        }
        return Ok(CliCommand::InternalPipeProxyShim {
            pipe_path,
            program: items[start].clone(),
            args: items[start + 1..].to_vec(),
        });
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
        lock_timeout_ms,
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
        status_file,
        program,
        args: cmd_args,
    })))
}

mod mini_json {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Value {
        Null,
        Bool(bool),
        U64(u64),
        Str(String),
        Array(Vec<Value>),
        Object(Vec<(String, Value)>),
    }

    impl Value {
        pub(crate) fn as_obj(&self) -> Option<&[(String, Value)]> {
            match self {
                Self::Object(pairs) => Some(pairs),
                _ => None,
            }
        }

        pub(crate) fn get(&self, key: &str) -> Option<&Value> {
            self.as_obj()?
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
        }

        pub(crate) fn as_str(&self) -> Option<&str> {
            match self {
                Self::Str(s) => Some(s),
                _ => None,
            }
        }

        pub(crate) fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(b) => Some(*b),
                _ => None,
            }
        }

        pub(crate) fn as_u64(&self) -> Option<u64> {
            match self {
                Self::U64(n) => Some(*n),
                _ => None,
            }
        }

        pub(crate) fn as_array(&self) -> Option<&[Value]> {
            match self {
                Self::Array(items) => Some(items),
                _ => None,
            }
        }
    }

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn new(input: &'a str) -> Self {
            Self {
                bytes: input.as_bytes(),
                pos: 0,
            }
        }

        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }

        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn next_byte(&mut self) -> Option<u8> {
            let b = self.peek()?;
            self.pos += 1;
            Some(b)
        }

        fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), String> {
            if self.bytes[self.pos..].starts_with(lit) {
                self.pos += lit.len();
                Ok(())
            } else {
                Err(format!("unexpected JSON token at byte {}", self.pos))
            }
        }

        fn parse_value(&mut self) -> Result<Value, String> {
            self.skip_ws();
            match self.peek() {
                Some(b'{') => self.parse_object(),
                Some(b'[') => self.parse_array(),
                Some(b'"') => self.parse_string().map(Value::Str),
                Some(b't') => {
                    self.expect_bytes(b"true")?;
                    Ok(Value::Bool(true))
                }
                Some(b'f') => {
                    self.expect_bytes(b"false")?;
                    Ok(Value::Bool(false))
                }
                Some(b'n') => {
                    self.expect_bytes(b"null")?;
                    Ok(Value::Null)
                }
                Some(b'0'..=b'9') => self.parse_u64().map(Value::U64),
                Some(other) => Err(format!(
                    "unexpected JSON byte '{}' at offset {}",
                    other as char, self.pos
                )),
                None => Err("unexpected end of JSON input".into()),
            }
        }

        fn parse_u64(&mut self) -> Result<u64, String> {
            let start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "invalid UTF-8 in number".to_string())?;
            slice
                .parse::<u64>()
                .map_err(|e| format!("invalid integer '{slice}': {e}"))
        }

        fn parse_hex4(&mut self) -> Result<u16, String> {
            if self.pos + 4 > self.bytes.len() {
                return Err("truncated \\uXXXX escape in JSON string".into());
            }
            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                .map_err(|_| "invalid UTF-8 in \\uXXXX escape".to_string())?;
            self.pos += 4;
            u16::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid hex escape \\u{hex}"))
        }

        fn parse_string(&mut self) -> Result<String, String> {
            if self.next_byte() != Some(b'"') {
                return Err(format!("expected '\"' at offset {}", self.pos));
            }
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    return Ok(out);
                }
                if b == b'\\' {
                    self.pos += 1;
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 surrogate pair
                                self.expect_bytes(b"\\u")?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid UTF-16 low surrogate in JSON".into());
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid JSON escape '\\{}'", other as char));
                        }
                    }
                    continue;
                }
                // Decode one UTF-8 character directly from the remaining slice.
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated JSON string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
            Err("unterminated JSON string".into())
        }

        fn parse_array(&mut self) -> Result<Value, String> {
            if self.next_byte() != Some(b'[') {
                return Err("expected '['".into());
            }
            let mut items = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(Value::Array(items));
            }
            loop {
                items.push(self.parse_value()?);
                self.skip_ws();
                match self.next_byte() {
                    Some(b',') => continue,
                    Some(b']') => return Ok(Value::Array(items)),
                    _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
                }
            }
        }

        fn parse_object(&mut self) -> Result<Value, String> {
            if self.next_byte() != Some(b'{') {
                return Err("expected '{'".into());
            }
            let mut pairs = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Value::Object(pairs));
            }
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                self.skip_ws();
                if self.next_byte() != Some(b':') {
                    return Err(format!("expected ':' at offset {}", self.pos));
                }
                let val = self.parse_value()?;
                pairs.push((key, val));
                self.skip_ws();
                match self.next_byte() {
                    Some(b',') => continue,
                    Some(b'}') => return Ok(Value::Object(pairs)),
                    _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
                }
            }
        }
    }

    pub(crate) fn parse(input: &str) -> Result<Value, String> {
        let mut p = Parser::new(input);
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing garbage in JSON at offset {}", p.pos));
        }
        Ok(val)
    }
}

fn encode_u32_words_hex(words: &[u32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(words.len() * 8);
    for &w in words {
        for byte in w.to_le_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

fn decode_u32_words_hex(hex: &str) -> Result<Vec<u32>, String> {
    if !hex.len().is_multiple_of(8) {
        return Err("ACL hex length must be a multiple of 8 characters (4-byte DWORDs)".into());
    }
    let bytes = hex.as_bytes();
    let mut words = Vec::with_capacity(bytes.len() / 8);
    let mut idx = 0;
    while idx < bytes.len() {
        let mut word_bytes = [0u8; 4];
        for slot in &mut word_bytes {
            let hi = (bytes[idx] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in ACL snapshot".to_string())?;
            let lo = (bytes[idx + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in ACL snapshot".to_string())?;
            *slot = ((hi << 4) | lo) as u8;
            idx += 2;
        }
        words.push(u32::from_le_bytes(word_bytes));
    }
    Ok(words)
}

fn encode_fixed_hex_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

fn decode_fixed_hex_16(hex: &str) -> Result<[u8; 16], String> {
    if !hex.is_ascii() || hex.len() != 32 {
        return Err(format!(
            "extended_file_id must be exactly 32 ASCII hex characters (got {} bytes)",
            hex.len()
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 16];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[idx * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit in extended_file_id".to_string())?;
        let lo = (bytes[idx * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit in extended_file_id".to_string())?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Ok(out)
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
        build_windows_command_line, decode_fixed_hex_16, decode_u32_words_hex,
        effective_lock_timeout_ms, encode_fixed_hex_16, encode_u32_words_hex, format_json_error,
        format_status_fallback_line, format_status_file_json, json_escape, mini_json, NetworkMode,
        ProbeReport, RunConfig, SandboxMode, DEFAULT_ACL_LOCK_TIMEOUT_MS_U64,
        INTERNAL_NET_PROBE_BLOCKED_EXIT,
    };
    use core::ffi::c_void;
    use std::collections::{HashMap, HashSet};
    use std::env;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    const HRESULT_ERROR_FILE_NOT_FOUND: HRESULT = 0x8007_0002u32 as HRESULT;
    const HRESULT_ERROR_ALREADY_EXISTS: HRESULT = 0x8007_00B7u32 as HRESULT;
    const ACL_JOURNAL_DIR_ENV: &str = "CODEX_WIN_SANDBOX_JOURNAL_DIR";
    const DEFAULT_ACL_LOCK_TIMEOUT_MS: u64 = DEFAULT_ACL_LOCK_TIMEOUT_MS_U64;
    const FILE_ATTRIBUTE_DIRECTORY: DWORD = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: DWORD = 0x0000_0400;
    const ERROR_DIR_NOT_EMPTY_OS: i32 = 145;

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
    const FILE_SHARE_DELETE: DWORD = 0x0000_0004;
    const OPEN_EXISTING: DWORD = 3;
    const FILE_FLAG_OPEN_REPARSE_POINT: DWORD = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;
    const FILE_FLAG_OVERLAPPED: DWORD = 0x4000_0000;
    const MOVEFILE_REPLACE_EXISTING: DWORD = 0x0000_0001;

    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
    const STILL_ACTIVE: DWORD = 259;
    pub(crate) const ERROR_INVALID_FUNCTION: DWORD = 1;
    pub(crate) const ERROR_FILE_NOT_FOUND: DWORD = 2;
    pub(crate) const ERROR_PATH_NOT_FOUND: DWORD = 3;
    pub(crate) const ERROR_ACCESS_DENIED: DWORD = 5;
    #[cfg(test)]
    pub(crate) const ERROR_GEN_FAILURE: DWORD = 31;
    const ERROR_SHARING_VIOLATION: DWORD = 32;
    pub(crate) const ERROR_NOT_SUPPORTED: DWORD = 50;
    pub(crate) const ERROR_INVALID_PARAMETER: DWORD = 87;
    const ERROR_BROKEN_PIPE: DWORD = 109;
    const ERROR_PIPE_BUSY: DWORD = 231;
    const ERROR_NO_DATA: DWORD = 232;
    const ERROR_PIPE_NOT_CONNECTED: DWORD = 233;
    const ERROR_MR_MID_NOT_FOUND: DWORD = 317;
    const ERROR_OPERATION_ABORTED: DWORD = 995;
    const ERROR_IO_PENDING: DWORD = 997;

    pub(crate) const FILE_SUPPORTS_OPEN_BY_FILE_ID: DWORD = 0x0100_0000;
    const FILE_ID_INFO_CLASS: i32 = 18;
    const FILE_ID_TYPE_FILE_ID: i32 = 0;
    const FILE_ID_TYPE_EXTENDED_FILE_ID: i32 = 2;

    // NT native NtCreateFile constants for atomic FILE_CREATE | FILE_DELETE_ON_CLOSE directories
    const OBJ_CASE_INSENSITIVE: DWORD = 0x0000_0040;
    const FILE_CREATE: DWORD = 2;
    const FILE_DIRECTORY_FILE: DWORD = 0x0000_0001;
    const FILE_SYNCHRONOUS_IO_NONALERT: DWORD = 0x0000_0020;
    const FILE_DELETE_ON_CLOSE: DWORD = 0x0000_1000;
    const FILE_OPEN_REPARSE_POINT: DWORD = 0x0020_0000;
    const STATUS_SUCCESS: i32 = 0;
    const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;

    const FILE_DISPOSITION_INFO_CLASS: i32 = 4;

    const CTRL_C_EVENT: DWORD = 0;
    const CTRL_BREAK_EVENT: DWORD = 1;
    const CTRL_CLOSE_EVENT: DWORD = 2;
    const EXIT_CODE_CTRL_C: i32 = 130;

    #[cfg(test)]
    const PIPE_ACCESS_DUPLEX: DWORD = 0x0000_0003;
    #[cfg(test)]
    const PIPE_TYPE_BYTE: DWORD = 0x0000_0000;
    #[cfg(test)]
    const PIPE_READMODE_BYTE: DWORD = 0x0000_0000;
    #[cfg(test)]
    const PIPE_WAIT: DWORD = 0x0000_0000;
    #[cfg(test)]
    const ERROR_PIPE_CONNECTED: DWORD = 535;
    #[cfg(test)]
    const SDDL_REVISION_1: DWORD = 1;

    const INFINITE: DWORD = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: DWORD = 0x0000_0000;
    const WAIT_ABANDONED: DWORD = 0x0000_0080;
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
    const WRITE_DAC: DWORD = 0x0004_0000;
    const SYNCHRONIZE: DWORD = 0x0010_0000;

    const FILE_READ_DATA: DWORD = 0x0001;
    const FILE_WRITE_DATA: DWORD = 0x0002;
    const FILE_APPEND_DATA: DWORD = 0x0004;
    const FILE_READ_EA: DWORD = 0x0008;
    const FILE_WRITE_EA: DWORD = 0x0010;
    const FILE_EXECUTE: DWORD = 0x0020;
    pub(crate) const FILE_READ_ATTRIBUTES: DWORD = 0x0080;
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

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        dw_low_date_time: DWORD,
        dw_high_date_time: DWORD,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: DWORD,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: DWORD,
        n_file_size_high: DWORD,
        n_file_size_low: DWORD,
        n_number_of_links: DWORD,
        n_file_index_high: DWORD,
        n_file_index_low: DWORD,
    }

    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    #[repr(C)]
    union FileIdUnion {
        file_id: i64,
        extended_file_id: [u8; 16],
    }

    #[repr(C)]
    pub(crate) struct FileIdDescriptor {
        dw_size: DWORD,
        id_type: i32,
        id: FileIdUnion,
    }

    #[repr(C)]
    struct UnicodeString {
        length: WORD,
        maximum_length: WORD,
        buffer: *const u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: DWORD,
        root_directory: HANDLE,
        object_name: *const UnicodeString,
        attributes: DWORD,
        security_descriptor: LPVOID,
        security_quality_of_service: LPVOID,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status: i32,
        information: usize,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: DWORD,
        offset_high: DWORD,
        h_event: HANDLE,
    }

    type HandlerRoutine = unsafe extern "system" fn(ctrl_type: DWORD) -> BOOL;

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

    type GetAppContainerFolderPathFn = unsafe extern "system" fn(
        psz_app_container_sid: LPCWSTR,
        ppsz_path: *mut LPWSTR,
    ) -> HRESULT;

    type CoTaskMemFreeFn = unsafe extern "system" fn(pv: LPVOID);

    #[link(name = "ntdll")]
    extern "system" {
        fn NtCreateFile(
            file_handle: *mut HANDLE,
            desired_access: DWORD,
            object_attributes: *const ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            allocation_size: *const i64,
            file_attributes: DWORD,
            share_access: DWORD,
            create_disposition: DWORD,
            create_options: DWORD,
            ea_buffer: LPVOID,
            ea_length: DWORD,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> DWORD;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> DWORD;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn GetCurrentProcess() -> HANDLE;
        fn OpenProcess(
            dw_desired_access: DWORD,
            b_inherit_handle: BOOL,
            dw_process_id: DWORD,
        ) -> HANDLE;
        fn LocalFree(h_mem: HLOCAL) -> HLOCAL;
        fn SetConsoleCtrlHandler(handler_routine: Option<HandlerRoutine>, add: BOOL) -> BOOL;
        fn MoveFileExW(
            lp_existing_file_name: LPCWSTR,
            lp_new_file_name: LPCWSTR,
            dw_flags: DWORD,
        ) -> BOOL;

        fn CreateEventW(
            lp_event_attributes: *mut SecurityAttributes,
            b_manual_reset: BOOL,
            b_initial_state: BOOL,
            lp_name: LPCWSTR,
        ) -> HANDLE;
        fn ResetEvent(h_event: HANDLE) -> BOOL;
        fn CreateMutexW(
            lp_mutex_attributes: *mut SecurityAttributes,
            b_initial_owner: BOOL,
            lp_name: LPCWSTR,
        ) -> HANDLE;
        fn ReleaseMutex(h_mutex: HANDLE) -> BOOL;
        fn ReadFile(
            h_file: HANDLE,
            lp_buffer: LPVOID,
            n_number_of_bytes_to_read: DWORD,
            lp_number_of_bytes_read: *mut DWORD,
            lp_overlapped: *mut Overlapped,
        ) -> BOOL;
        fn WriteFile(
            h_file: HANDLE,
            lp_buffer: LPCVOID,
            n_number_of_bytes_to_write: DWORD,
            lp_number_of_bytes_written: *mut DWORD,
            lp_overlapped: *mut Overlapped,
        ) -> BOOL;
        fn GetOverlappedResult(
            h_file: HANDLE,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut DWORD,
            b_wait: BOOL,
        ) -> BOOL;
        fn CancelIoEx(h_file: HANDLE, lp_overlapped: *mut Overlapped) -> BOOL;
        fn WaitNamedPipeW(lp_named_pipe_name: LPCWSTR, n_time_out: DWORD) -> BOOL;

        #[cfg(test)]
        fn CreateNamedPipeW(
            lp_name: LPCWSTR,
            dw_open_mode: DWORD,
            dw_pipe_mode: DWORD,
            n_max_instances: DWORD,
            n_out_buffer_size: DWORD,
            n_in_buffer_size: DWORD,
            n_default_time_out: DWORD,
            lp_security_attributes: *mut SecurityAttributes,
        ) -> HANDLE;
        #[cfg(test)]
        fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut Overlapped) -> BOOL;
        fn FlushFileBuffers(h_file: HANDLE) -> BOOL;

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
        fn GetFileInformationByHandle(
            h_file: HANDLE,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> BOOL;
        fn GetFileInformationByHandleEx(
            h_file: HANDLE,
            file_information_class: i32,
            lp_file_information: LPVOID,
            dw_buffer_size: DWORD,
        ) -> BOOL;
        fn GetVolumeInformationByHandleW(
            h_file: HANDLE,
            lp_volume_name_buffer: LPWSTR,
            n_volume_name_size: DWORD,
            lp_volume_serial_number: *mut DWORD,
            lp_maximum_component_length: *mut DWORD,
            lp_file_system_flags: *mut DWORD,
            lp_file_system_name_buffer: LPWSTR,
            n_file_system_name_size: DWORD,
        ) -> BOOL;
        fn SetFileInformationByHandle(
            h_file: HANDLE,
            file_information_class: i32,
            lp_file_information: LPVOID,
            dw_buffer_size: DWORD,
        ) -> BOOL;
        fn OpenFileById(
            h_volume_hint: HANDLE,
            lp_file_id: *const FileIdDescriptor,
            dw_desired_access: DWORD,
            dw_share_mode: DWORD,
            lp_security_attributes: LPVOID,
            dw_flags_and_attributes: DWORD,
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
        fn GetProcessTimes(
            h_process: HANDLE,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> BOOL;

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
        fn ConvertStringSidToSidW(string_sid: LPCWSTR, sid: *mut PSID) -> BOOL;
        #[cfg(test)]
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: LPCWSTR,
            string_sd_revision: DWORD,
            security_descriptor: *mut PSECURITY_DESCRIPTOR,
            security_descriptor_size: *mut DWORD,
        ) -> BOOL;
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
        fn GetSecurityInfo(
            handle: HANDLE,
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
        fn SetSecurityInfo(
            handle: HANDLE,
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

    // SAFETY: Win32 kernel HANDLEs (such as overlapped Named Pipe handles) are thread-safe
    // to share across threads when used with separate OVERLAPPED structures and events.
    struct SharedHandle(SafeHandle);
    unsafe impl Send for SharedHandle {}
    unsafe impl Sync for SharedHandle {}

    impl SharedHandle {
        fn new(handle: SafeHandle) -> Self {
            Self(handle)
        }

        fn raw(&self) -> HANDLE {
            self.0.raw()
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
        _com_lib: Option<SafeLibrary>,
        create_profile: CreateAppContainerProfileFn,
        delete_profile: DeleteAppContainerProfileFn,
        derive_sid: DeriveAppContainerSidFn,
        get_folder_path: Option<(GetAppContainerFolderPathFn, CoTaskMemFreeFn)>,
    }

    impl UserEnvApi {
        fn load() -> Result<Self, String> {
            let lib = SafeLibrary::load("userenv.dll")
                .ok_or_else(|| "userenv.dll could not be loaded; AppContainer APIs unavailable".to_string())?;
            let create_proc = lib.proc_address(b"CreateAppContainerProfile\0");
            let delete_proc = lib.proc_address(b"DeleteAppContainerProfile\0");
            let derive_proc = lib.proc_address(b"DeriveAppContainerSidFromAppContainerName\0");
            let folder_proc = lib.proc_address(b"GetAppContainerFolderPath\0");

            if create_proc.is_null() || delete_proc.is_null() || derive_proc.is_null() {
                return Err(
                    "userenv.dll loaded, but AppContainer exports are missing on this OS".into(),
                );
            }

            // Dynamically load combase.dll / ole32.dll ONLY on the host when UserEnvApi is used.
            // Never link ole32.dll statically into codex-win-sandbox.exe, because codex-win-sandbox.exe
            // also runs inside the AppContainer (e.g. --internal-pipe-proxy-shim) under a Job Object
            // with JOB_OBJECT_UILIMIT_DESKTOP where user32.dll/ole32.dll DllMain fails with 0xC0000142!
            let mut com_lib: Option<SafeLibrary> = None;
            let get_folder_path = if folder_proc.is_null() {
                None
            } else {
                let loaded_com = SafeLibrary::load("combase.dll")
                    .or_else(|| SafeLibrary::load("ole32.dll"));
                if let Some(clib) = loaded_com {
                    let free_proc = clib.proc_address(b"CoTaskMemFree\0");
                    if free_proc.is_null() {
                        None
                    } else {
                        com_lib = Some(clib);
                        Some((
                            unsafe {
                                std::mem::transmute::<FARPROC, GetAppContainerFolderPathFn>(
                                    folder_proc,
                                )
                            },
                            unsafe {
                                std::mem::transmute::<FARPROC, CoTaskMemFreeFn>(free_proc)
                            },
                        ))
                    }
                } else {
                    None
                }
            };

            Ok(Self {
                _lib: lib,
                _com_lib: com_lib,
                create_profile: unsafe { std::mem::transmute::<FARPROC, CreateAppContainerProfileFn>(create_proc) },
                delete_profile: unsafe { std::mem::transmute::<FARPROC, DeleteAppContainerProfileFn>(delete_proc) },
                derive_sid: unsafe { std::mem::transmute::<FARPROC, DeriveAppContainerSidFn>(derive_proc) },
                get_folder_path,
            })
        }

        fn get_appcontainer_folder_path(&self, sid_str: &str) -> Option<PathBuf> {
            struct CoTaskMemGuard {
                ptr: LPWSTR,
                free_fn: CoTaskMemFreeFn,
            }
            impl Drop for CoTaskMemGuard {
                fn drop(&mut self) {
                    if !self.ptr.is_null() {
                        unsafe {
                            (self.free_fn)(self.ptr.cast::<c_void>());
                        }
                    }
                }
            }

            let (func, free_fn) = self.get_folder_path?;
            let sid_w = to_wide_null(sid_str);
            let mut raw_path: LPWSTR = null_mut();
            let hr = unsafe { func(sid_w.as_ptr(), &mut raw_path) };
            let _guard = CoTaskMemGuard {
                ptr: raw_path,
                free_fn,
            };
            if hr != 0 || raw_path.is_null() {
                return None;
            }
            let mut len = 0usize;
            unsafe {
                while *raw_path.add(len) != 0 {
                    len += 1;
                }
                if len == 0 {
                    return None;
                }
                let slice = std::slice::from_raw_parts(raw_path, len);
                Some(PathBuf::from(OsString::from_wide(slice)))
            }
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

        fn delete_profile(&self, profile_name: &str) -> Result<(), String> {
            if profile_name.is_empty() {
                return Err("cannot delete AppContainer profile with empty name".into());
            }
            let wide = to_wide_null(profile_name);
            let hr = unsafe { (self.delete_profile)(wide.as_ptr()) };
            if hr == 0 || hr == HRESULT_ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!(
                    "DeleteAppContainerProfile('{profile_name}') failed with HRESULT 0x{:08x}",
                    hr as u32
                ))
            }
        }
    }

    static ACL_OP_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

    fn acl_op_lock() -> std::sync::MutexGuard<'static, ()> {
        ACL_OP_MUTEX
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    fn acl_mutex_name_for_path(path: &Path) -> Option<String> {
        let key = normalize_path_key(path);
        if key.is_empty() {
            return None;
        }
        Some(format!("Local\\codex-py-acl-{:016x}", fnv1a_64(key.as_bytes())))
    }

    fn journal_mutex_name_for_path(path: &Path) -> Option<String> {
        let key = normalize_path_key(path);
        if key.is_empty() {
            return None;
        }
        Some(format!(
            "Local\\codex-py-journal-{:016x}",
            fnv1a_64(key.as_bytes())
        ))
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum AclLockError {
        Timeout(String),
        Other(String),
    }

    impl AclLockError {
        fn into_message(self) -> String {
            match self {
                Self::Timeout(msg) | Self::Other(msg) => msg,
            }
        }
    }

    /// Cross-process Win32 Named Mutex guard coordinating placeholder lifecycle,
    /// DACL snapshot/mutation, child execution, DACL restoration, placeholder cleanup,
    /// and AppContainer profile deletion across concurrent `codex-win-sandbox.exe`
    /// processes sharing any canonical path.
    struct CrossProcessAclLock {
        handles: Vec<SafeHandle>,
        saw_abandoned: bool,
    }

    impl CrossProcessAclLock {
        fn acquire_for_paths(paths: &[PathBuf], timeout_ms: u64) -> Result<Self, AclLockError> {
            let mutex_names: Vec<String> = paths
                .iter()
                .filter_map(|p| acl_mutex_name_for_path(p))
                .collect();
            Self::acquire_for_mutex_names(mutex_names, timeout_ms)
        }

        /// U5: Acquire a per-journal cross-process Win32 Named Mutex keyed on the canonical
        /// journal file path. Lock ordering invariant: recovery ALWAYS acquires the journal
        /// mutex FIRST and target path mutexes SECOND; running sandbox helpers only acquire
        /// path mutexes (or try journal mutexes with `timeout_ms == 0`), so deadlock is impossible.
        fn acquire_for_journal(journal_path: &Path, timeout_ms: u64) -> Result<Self, AclLockError> {
            let mutex_names: Vec<String> = journal_mutex_name_for_path(journal_path)
                .into_iter()
                .collect();
            Self::acquire_for_mutex_names(mutex_names, timeout_ms)
        }

        fn acquire_for_mutex_names(
            mut mutex_names: Vec<String>,
            timeout_ms: u64,
        ) -> Result<Self, AclLockError> {
            // Acquire in strict lexicographical order across all processes to eliminate deadlocks.
            mutex_names.sort();
            mutex_names.dedup();

            let mut guard = Self {
                handles: Vec::with_capacity(mutex_names.len()),
                saw_abandoned: false,
            };
            if mutex_names.is_empty() {
                return Ok(guard);
            }

            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            for name in mutex_names {
                let wide = to_wide_null(&name);
                let raw_handle = unsafe { CreateMutexW(null_mut(), FALSE, wide.as_ptr()) };
                let handle = SafeHandle::from_raw(raw_handle).ok_or_else(|| {
                    AclLockError::Other(last_error_msg(&format!("CreateMutexW('{name}')")))
                })?;

                loop {
                    let wait_ms = if timeout_ms == 0 {
                        0
                    } else {
                        let now = Instant::now();
                        if now >= deadline {
                            0
                        } else {
                            let rem = deadline.saturating_duration_since(now).as_millis();
                            u32::try_from(rem).unwrap_or(u32::MAX - 1)
                        }
                    };

                    let wait_rc = unsafe { WaitForSingleObject(handle.raw(), wait_ms) };
                    match wait_rc {
                        WAIT_OBJECT_0 => {
                            guard.handles.push(handle);
                            break;
                        }
                        WAIT_ABANDONED => {
                            guard.saw_abandoned = true;
                            guard.handles.push(handle);
                            break;
                        }
                        WAIT_TIMEOUT => {
                            if timeout_ms == 0 || Instant::now() >= deadline {
                                return Err(AclLockError::Timeout(format!(
                                    "timed out after {timeout_ms} ms waiting for cross-process ACL mutex '{name}'"
                                )));
                            }
                        }
                        other => {
                            return Err(AclLockError::Other(last_error_msg(&format!(
                                "WaitForSingleObject('{name}') returned {other}"
                            ))));
                        }
                    }
                }
            }

            Ok(guard)
        }

        fn saw_abandoned(&self) -> bool {
            self.saw_abandoned
        }
    }

    impl Drop for CrossProcessAclLock {
        fn drop(&mut self) {
            for handle in self.handles.drain(..).rev() {
                unsafe {
                    let _ = ReleaseMutex(handle.raw());
                }
                drop(handle);
            }
        }
    }

    pub(crate) struct AppContainerProfile {
        api: UserEnvApi,
        name: String,
        sid: SafeSid,
        created_by_us: bool,
        deleted: bool,
        #[cfg(test)]
        test_delete_error: Option<String>,
    }

    impl AppContainerProfile {
        pub(crate) fn create_or_open(explicit_name: Option<&str>) -> Result<Self, String> {
            let api = UserEnvApi::load()?;
            let name = match explicit_name {
                Some(n) => n.to_string(),
                None => next_ephemeral_profile_name(),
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

            let (sid, created_by_us) = if hr == 0 {
                let s = SafeSid::from_raw(raw_sid)
                    .ok_or_else(|| "CreateAppContainerProfile returned null SID".to_string())?;
                (s, true)
            } else if hr == HRESULT_ERROR_ALREADY_EXISTS {
                (api.derive_sid(&name)?, false)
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
                created_by_us,
                deleted: false,
                #[cfg(test)]
                test_delete_error: None,
            })
        }

        fn name(&self) -> &str {
            &self.name
        }

        pub(crate) fn created_by_us(&self) -> bool {
            self.created_by_us
        }

        fn sid(&self) -> PSID {
            self.sid.raw()
        }

        #[cfg(test)]
        pub(crate) fn set_test_delete_error(&mut self, err: impl Into<String>) {
            self.test_delete_error = Some(err.into());
        }

        pub(crate) fn delete_if_created_by_us(&mut self) -> Result<(), String> {
            if !self.created_by_us || self.deleted {
                return Ok(());
            }
            #[cfg(test)]
            if let Some(ref err) = self.test_delete_error {
                return Err(err.clone());
            }
            self.api.delete_profile(&self.name)?;
            self.deleted = true;
            Ok(())
        }
    }

    impl Drop for AppContainerProfile {
        fn drop(&mut self) {
            if self.created_by_us && !self.deleted && self.api.delete_profile(&self.name).is_ok() {
                self.deleted = true;
            }
        }
    }

    /// V7 + V8 + V9: Atomically create a single directory segment directly under `parent_handle`
    /// with `FILE_CREATE` + `FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_OPEN_REPARSE_POINT |
    /// FILE_SYNCHRONOUS_IO_NONALERT`, non-inheritable (`OBJ_CASE_INSENSITIVE`, NO `OBJ_INHERIT`),
    /// and `ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE` (NO `FILE_SHARE_DELETE`).
    ///
    /// - `Ok(Some(handle))`: directory was freshly created and is exclusively held; dropping the
    ///   handle (or process termination / hard kill) causes NT kernel to auto-delete it if empty.
    /// - `Ok(None)`: `STATUS_OBJECT_NAME_COLLISION` — an entry with `segment_name` already exists.
    /// - `Err(err)`: invalid segment name or any other NTSTATUS failure.
    pub(crate) fn nt_create_dir_delete_on_close(
        parent_handle: HANDLE,
        segment_name: &OsStr,
    ) -> io::Result<Option<SafeHandle>> {
        let wide: Vec<u16> = segment_name.encode_wide().collect();
        if wide.is_empty()
            || wide
                .iter()
                .any(|&c| c == 0 || c == b'\\' as u16 || c == b'/' as u16)
            || wide == [b'.' as u16]
            || wide == [b'.' as u16, b'.' as u16]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid placeholder directory segment name '{}'",
                    segment_name.to_string_lossy()
                ),
            ));
        }

        let byte_len = wide
            .len()
            .checked_mul(2)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "placeholder directory segment name exceeds UNICODE_STRING limit",
                )
            })?;

        let unicode_name = UnicodeString {
            length: byte_len,
            maximum_length: byte_len,
            buffer: wide.as_ptr(),
        };
        let obj_attr = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as DWORD,
            root_directory: parent_handle,
            object_name: &unicode_name,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: null_mut(),
            security_quality_of_service: null_mut(),
        };
        let mut raw_handle: HANDLE = null_mut();
        let mut iosb = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let desired_access = DELETE
            | FILE_READ_DATA
            | FILE_READ_ATTRIBUTES
            | READ_CONTROL
            | WRITE_DAC
            | SYNCHRONIZE;
        let share_access = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let create_options = FILE_DIRECTORY_FILE
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_DELETE_ON_CLOSE
            | FILE_OPEN_REPARSE_POINT;

        let status = unsafe {
            NtCreateFile(
                &mut raw_handle,
                desired_access,
                &obj_attr,
                &mut iosb,
                null(),
                FILE_ATTRIBUTE_DIRECTORY,
                share_access,
                FILE_CREATE,
                create_options,
                null_mut(),
                0,
            )
        };

        if status == STATUS_SUCCESS {
            let handle = SafeHandle::from_raw(raw_handle).ok_or_else(|| {
                io::Error::other("NtCreateFile(FILE_CREATE) returned null/invalid handle")
            })?;
            Ok(Some(handle))
        } else if status == STATUS_OBJECT_NAME_COLLISION {
            Ok(None)
        } else {
            let dos_err = unsafe { RtlNtStatusToDosError(status) };
            if dos_err != 0 && dos_err != ERROR_MR_MID_NOT_FOUND {
                Err(io::Error::from_raw_os_error(dos_err as i32))
            } else {
                Err(io::Error::other(format!(
                    "NtCreateFile(FILE_CREATE) failed with NTSTATUS 0x{:08x}",
                    status as u32
                )))
            }
        }
    }

    /// Open an existing directory without following reparse points and verify via
    /// `GetFileInformationByHandle` that it is a real non-reparse directory.
    pub(crate) fn open_existing_dir_handle_no_reparse(path: &Path) -> io::Result<SafeHandle> {
        let wide = to_wide_null(path);
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        let handle = SafeHandle::from_raw(raw_handle).ok_or_else(io::Error::last_os_error)?;
        let _ = query_dir_identity_from_handle(handle.raw(), path)?;
        Ok(handle)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct DirIdentity {
        pub(crate) volume_serial: u32,
        pub(crate) file_index_high: u32,
        pub(crate) file_index_low: u32,
        pub(crate) creation_time_low: u32,
        pub(crate) creation_time_high: u32,
        pub(crate) extended_file_id: Option<[u8; 16]>,
    }

    impl DirIdentity {
        pub(crate) fn file_id_u64(&self) -> u64 {
            (u64::from(self.file_index_high) << 32) | u64::from(self.file_index_low)
        }

        /// Compare observed identity `self` against journaled `expected`.
        /// Backward-compatible with legacy journals where `expected.extended_file_id` is `None`.
        /// If `expected.extended_file_id` is `Some(_)`, `self` MUST have an equal 128-bit ID.
        pub(crate) fn matches(&self, expected: &Self) -> bool {
            if self.volume_serial != expected.volume_serial
                || self.file_index_high != expected.file_index_high
                || self.file_index_low != expected.file_index_low
                || self.creation_time_low != expected.creation_time_low
                || self.creation_time_high != expected.creation_time_high
            {
                return false;
            }
            match (self.extended_file_id, expected.extended_file_id) {
                (Some(actual_ext), Some(expected_ext)) => actual_ext == expected_ext,
                (_, None) => true,
                (None, Some(_)) => false,
            }
        }
    }

    fn query_extended_file_id_from_handle(handle: HANDLE) -> Option<[u8; 16]> {
        let mut id_info: FileIdInfo = unsafe { zeroed() };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ID_INFO_CLASS,
                (&mut id_info as *mut FileIdInfo).cast::<c_void>(),
                size_of::<FileIdInfo>() as DWORD,
            )
        };
        if ok == FALSE {
            None
        } else {
            Some(id_info.file_id)
        }
    }

    fn query_dir_identity_from_handle(handle: HANDLE, path: &Path) -> io::Result<DirIdentity> {
        let mut info: ByHandleFileInformation = unsafe { zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == FALSE {
            return Err(io::Error::last_os_error());
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "path '{}' is a reparse point, not a plain directory",
                    path.display()
                ),
            ));
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("path '{}' is not a directory", path.display()),
            ));
        }
        let extended_file_id = query_extended_file_id_from_handle(handle);
        Ok(DirIdentity {
            volume_serial: info.dw_volume_serial_number,
            file_index_high: info.n_file_index_high,
            file_index_low: info.n_file_index_low,
            creation_time_low: info.ft_creation_time.dw_low_date_time,
            creation_time_high: info.ft_creation_time.dw_high_date_time,
            extended_file_id,
        })
    }

    /// U1: Query the stable NTFS/Win32 filesystem identity of a real directory without
    /// following reparse points. Rejects reparse points and non-directories with
    /// `io::ErrorKind::InvalidData`.
    #[cfg(test)]
    pub(crate) fn query_dir_identity(path: &Path) -> io::Result<DirIdentity> {
        let wide = to_wide_null(path);
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        let Some(handle) = SafeHandle::from_raw(raw_handle) else {
            return Err(io::Error::last_os_error());
        };
        query_dir_identity_from_handle(handle.raw(), path)
    }

    pub(crate) enum VerifiedDirHandle {
        Matched(SafeHandle),
        NotFound,
        Replaced,
    }

    /// U1a + V10: Open an existing directory handle (never following reparse points) while
    /// excluding `FILE_SHARE_DELETE` so no external process can rename, delete, or cancel
    /// delete-pending on the directory while we hold the handle.
    ///
    /// - When `allow_shared_delete_fallback == false` (REQUIRED for ALL placeholder deletion and
    ///   exclusive verification paths — V10!): NEVER fall back to `FILE_SHARE_DELETE`. Any
    ///   `ERROR_SHARING_VIOLATION` returns `Err` so callers retain the ACL journal and retry later.
    /// - When `allow_shared_delete_fallback == true` (DACL restoration ONLY, where `SetSecurityInfo`
    ///   does not set cancellable delete-pending): fall back to `FILE_SHARE_DELETE` on
    ///   `ERROR_SHARING_VIOLATION` while still verifying `DirIdentity` and restoring DACLs strictly
    ///   on the verified open handle.
    fn open_dir_handle_for_mutation(
        path: &Path,
        desired_access: DWORD,
        allow_shared_delete_fallback: bool,
    ) -> io::Result<Option<SafeHandle>> {
        let wide = to_wide_null(path);
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut(),
                OPEN_EXISTING,
                flags,
                null_mut(),
            )
        };
        if let Some(handle) = SafeHandle::from_raw(raw_handle) {
            return Ok(Some(handle));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        if allow_shared_delete_fallback && err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
        {
            let retry_raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    desired_access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null_mut(),
                    OPEN_EXISTING,
                    flags,
                    null_mut(),
                )
            };
            if let Some(handle) = SafeHandle::from_raw(retry_raw) {
                return Ok(Some(handle));
            }
            let retry_err = io::Error::last_os_error();
            if retry_err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(retry_err);
        }
        Err(err)
    }

    fn open_verified_placeholder_handle_inner(
        path: &Path,
        expected: &DirIdentity,
        desired_access: DWORD,
        allow_shared_delete_fallback: bool,
    ) -> io::Result<VerifiedDirHandle> {
        let Some(handle) =
            open_dir_handle_for_mutation(path, desired_access, allow_shared_delete_fallback)?
        else {
            return Ok(VerifiedDirHandle::NotFound);
        };
        match query_dir_identity_from_handle(handle.raw(), path) {
            Ok(actual) if actual.matches(expected) => Ok(VerifiedDirHandle::Matched(handle)),
            Ok(_) => Ok(VerifiedDirHandle::Replaced),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(VerifiedDirHandle::Replaced),
            Err(e) => Err(e),
        }
    }

    /// V10: Open `path` strictly WITHOUT `FILE_SHARE_DELETE` (NEVER falling back on
    /// `ERROR_SHARING_VIOLATION`) and verify its exact Win32 `DirIdentity` on the open handle.
    pub(crate) fn open_verified_placeholder_handle_exclusive(
        path: &Path,
        expected: &DirIdentity,
        desired_access: DWORD,
    ) -> io::Result<VerifiedDirHandle> {
        open_verified_placeholder_handle_inner(path, expected, desired_access, false)
    }

    /// U1a: Open `path` for DACL restoration ONLY (tries exclusive first; falls back to
    /// `FILE_SHARE_DELETE` on `ERROR_SHARING_VIOLATION` because `SetSecurityInfo` does not set
    /// cancellable delete-pending) and verify its exact Win32 `DirIdentity` on the open handle.
    pub(crate) fn open_verified_placeholder_handle_for_dacl(
        path: &Path,
        expected: &DirIdentity,
        desired_access: DWORD,
    ) -> io::Result<VerifiedDirHandle> {
        open_verified_placeholder_handle_inner(path, expected, desired_access, true)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct JournalPlaceholder {
        pub(crate) path: PathBuf,
        pub(crate) staging_path: Option<PathBuf>,
        pub(crate) identity: Option<DirIdentity>,
        pub(crate) pending_create: bool,
        pub(crate) unconfirmed_post_drop: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum VerifiedDeleteOutcome {
        Deleted,
        NotFound,
        Replaced,
        NotEmptyPreserved,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct JournalProtectedPath {
        pub(crate) path: PathBuf,
        pub(crate) was_protected: bool,
        pub(crate) restore_acl_hex: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct AclJournalEntry {
        pub(crate) pid: u32,
        pub(crate) pid_creation_time: Option<u64>,
        pub(crate) sid: String,
        pub(crate) profile_name: String,
        pub(crate) created_by_us: bool,
        pub(crate) granted_roots: Vec<PathBuf>,
        pub(crate) protected_paths: Vec<JournalProtectedPath>,
        pub(crate) created_placeholders: Vec<JournalPlaceholder>,
    }

    impl AclJournalEntry {
        pub(crate) fn to_json(&self) -> String {
            let roots_json = self
                .granted_roots
                .iter()
                .map(|p| format!("\"{}\"", json_escape(&p.to_string_lossy())))
                .collect::<Vec<_>>()
                .join(", ");
            let protected_json = self
                .protected_paths
                .iter()
                .map(|pp| match &pp.restore_acl_hex {
                    Some(hex) => format!(
                        "{{\"path\": \"{}\", \"was_protected\": {}, \"restore_acl_hex\": \"{}\"}}",
                        json_escape(&pp.path.to_string_lossy()),
                        pp.was_protected,
                        json_escape(hex),
                    ),
                    None => format!(
                        "{{\"path\": \"{}\", \"was_protected\": {}}}",
                        json_escape(&pp.path.to_string_lossy()),
                        pp.was_protected,
                    ),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let placeholders_json = self
                .created_placeholders
                .iter()
                .map(|p| format!("\"{}\"", json_escape(&p.path.to_string_lossy())))
                .collect::<Vec<_>>()
                .join(", ");
            let placeholder_identities_json = self
                .created_placeholders
                .iter()
                .filter_map(|p| {
                    if p.staging_path.is_none()
                        && p.identity.is_none()
                        && !p.pending_create
                        && !p.unconfirmed_post_drop
                    {
                        return None;
                    }
                    let mut fields = vec![format!(
                        "\"path\": \"{}\"",
                        json_escape(&p.path.to_string_lossy())
                    )];
                    if let Some(ref sp) = p.staging_path {
                        fields.push(format!(
                            "\"staging_path\": \"{}\"",
                            json_escape(&sp.to_string_lossy())
                        ));
                    }
                    if let Some(id) = p.identity {
                        fields.push(format!("\"volume_serial\": {}", id.volume_serial));
                        fields.push(format!("\"file_index_high\": {}", id.file_index_high));
                        fields.push(format!("\"file_index_low\": {}", id.file_index_low));
                        fields.push(format!("\"creation_time_low\": {}", id.creation_time_low));
                        fields.push(format!("\"creation_time_high\": {}", id.creation_time_high));
                        if let Some(ext) = id.extended_file_id {
                            fields.push(format!(
                                "\"extended_file_id\": \"{}\"",
                                encode_fixed_hex_16(&ext)
                            ));
                        }
                    }
                    if p.pending_create {
                        fields.push("\"pending_create\": true".to_string());
                    }
                    if p.unconfirmed_post_drop {
                        fields.push("\"unconfirmed_post_drop\": true".to_string());
                    }
                    Some(format!("{{{}}}", fields.join(", ")))
                })
                .collect::<Vec<_>>()
                .join(", ");
            let pid_ct_field = match self.pid_creation_time {
                Some(ct) => format!("\"pid_creation_time\": {ct}, "),
                None => String::new(),
            };
            format!(
                "{{\"pid\": {}, {pid_ct_field}\"sid\": \"{}\", \"profile_name\": \"{}\", \"created_by_us\": {}, \"granted_roots\": [{}], \"protected_paths\": [{}], \"created_placeholders\": [{}], \"created_placeholder_identities\": [{}]}}",
                self.pid,
                json_escape(&self.sid),
                json_escape(&self.profile_name),
                self.created_by_us,
                roots_json,
                protected_json,
                placeholders_json,
                placeholder_identities_json,
            )
        }

        pub(crate) fn from_json(input: &str) -> Result<Self, String> {
            let root = mini_json::parse(input)?;
            if root.as_obj().is_none() {
                return Err("ACL journal root must be a JSON object".to_string());
            }
            let pid_u64 = root
                .get("pid")
                .and_then(mini_json::Value::as_u64)
                .ok_or_else(|| "ACL journal missing numeric 'pid'".to_string())?;
            let pid = u32::try_from(pid_u64)
                .map_err(|_| format!("ACL journal 'pid' {pid_u64} out of u32 range"))?;
            let pid_creation_time = match root.get("pid_creation_time") {
                None | Some(mini_json::Value::Null) => None,
                Some(mini_json::Value::U64(v)) if *v > 0 => Some(*v),
                Some(mini_json::Value::U64(_)) => {
                    return Err("ACL journal 'pid_creation_time' must be greater than 0".to_string());
                }
                Some(_) => {
                    return Err(
                        "ACL journal 'pid_creation_time' must be a positive integer or null"
                            .to_string(),
                    );
                }
            };
            let sid = root
                .get("sid")
                .and_then(mini_json::Value::as_str)
                .ok_or_else(|| "ACL journal missing string 'sid'".to_string())?
                .to_string();
            if sid.trim().is_empty() {
                return Err("ACL journal 'sid' must not be empty".to_string());
            }
            let profile_name = match root.get("profile_name") {
                None => String::new(),
                Some(mini_json::Value::Str(s)) => s.clone(),
                Some(_) => {
                    return Err("ACL journal 'profile_name' must be a string".to_string());
                }
            };
            let created_by_us = match root.get("created_by_us") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| "ACL journal 'created_by_us' must be a boolean".to_string())?,
            };

            let mut granted_roots = Vec::new();
            if let Some(raw_roots) = root.get("granted_roots") {
                let arr = raw_roots
                    .as_array()
                    .ok_or_else(|| "ACL journal 'granted_roots' must be an array".to_string())?;
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        "ACL journal 'granted_roots' item must be string".to_string()
                    })?;
                    if s.is_empty() {
                        return Err(
                            "ACL journal 'granted_roots' item must not be empty".to_string()
                        );
                    }
                    granted_roots.push(PathBuf::from(s));
                }
            }

            let mut protected_paths = Vec::new();
            if let Some(raw_protected) = root.get("protected_paths") {
                let arr = raw_protected
                    .as_array()
                    .ok_or_else(|| "ACL journal 'protected_paths' must be an array".to_string())?;
                for item in arr {
                    if item.as_obj().is_none() {
                        return Err(
                            "ACL journal 'protected_paths' item must be an object".to_string()
                        );
                    }
                    let path_s = item
                        .get("path")
                        .and_then(mini_json::Value::as_str)
                        .ok_or_else(|| {
                            "ACL journal protected_paths item missing string 'path'".to_string()
                        })?;
                    if path_s.is_empty() {
                        return Err(
                            "ACL journal protected_paths item 'path' must not be empty".to_string()
                        );
                    }
                    let was_protected = match item.get("was_protected") {
                        Some(mini_json::Value::Bool(b)) => *b,
                        Some(_) => {
                            return Err(
                                "ACL journal protected_paths item 'was_protected' must be a boolean"
                                    .to_string(),
                            );
                        }
                        None => {
                            return Err(
                                "ACL journal protected_paths item missing 'was_protected'"
                                    .to_string(),
                            );
                        }
                    };
                    let restore_acl_hex = match item.get("restore_acl_hex") {
                        None | Some(mini_json::Value::Null) => None,
                        Some(mini_json::Value::Str(s)) => Some(s.clone()),
                        Some(_) => {
                            return Err(
                                "ACL journal protected_paths item 'restore_acl_hex' must be a string or null"
                                    .to_string(),
                            );
                        }
                    };
                    protected_paths.push(JournalProtectedPath {
                        path: PathBuf::from(path_s),
                        was_protected,
                        restore_acl_hex,
                    });
                }
            }

            let parse_u32_field = |obj: &mini_json::Value, field: &str| -> Result<u32, String> {
                let raw = obj
                    .get(field)
                    .and_then(mini_json::Value::as_u64)
                    .ok_or_else(|| {
                        format!(
                            "ACL journal created_placeholder_identities item missing numeric '{field}'"
                        )
                    })?;
                u32::try_from(raw).map_err(|_| {
                    format!("ACL journal created_placeholder_identities '{field}' {raw} out of u32 range")
                })
            };

            let mut identities_ordered: Vec<JournalPlaceholder> = Vec::new();
            let mut meta_by_key: HashMap<
                String,
                (Option<PathBuf>, Option<DirIdentity>, bool, bool),
            > = HashMap::new();
            if let Some(raw_identities) = root.get("created_placeholder_identities") {
                let arr = raw_identities.as_array().ok_or_else(|| {
                    "ACL journal 'created_placeholder_identities' must be an array".to_string()
                })?;
                for item in arr {
                    if item.as_obj().is_none() {
                        return Err(
                            "ACL journal 'created_placeholder_identities' item must be an object"
                                .to_string(),
                        );
                    }
                    let path_s = item
                        .get("path")
                        .and_then(mini_json::Value::as_str)
                        .ok_or_else(|| {
                            "ACL journal created_placeholder_identities item missing string 'path'"
                                .to_string()
                        })?;
                    if path_s.is_empty() {
                        return Err(
                            "ACL journal created_placeholder_identities 'path' must not be empty"
                                .to_string(),
                        );
                    }
                    let staging_path = match item.get("staging_path") {
                        None | Some(mini_json::Value::Null) => None,
                        Some(mini_json::Value::Str(s)) if !s.is_empty() => {
                            Some(PathBuf::from(s))
                        }
                        Some(mini_json::Value::Str(_)) => {
                            return Err(
                                "ACL journal created_placeholder_identities 'staging_path' must not be empty"
                                    .to_string(),
                            );
                        }
                        Some(_) => {
                            return Err(
                                "ACL journal created_placeholder_identities 'staging_path' must be a non-empty string or null"
                                    .to_string(),
                            );
                        }
                    };
                    let pending_create = match item.get("pending_create") {
                        None => false,
                        Some(mini_json::Value::Bool(b)) => *b,
                        Some(_) => {
                            return Err(
                                "ACL journal created_placeholder_identities 'pending_create' must be a boolean"
                                    .to_string(),
                            );
                        }
                    };
                    let unconfirmed_post_drop = match item.get("unconfirmed_post_drop") {
                        None => false,
                        Some(mini_json::Value::Bool(b)) => *b,
                        Some(_) => {
                            return Err(
                                "ACL journal created_placeholder_identities 'unconfirmed_post_drop' must be a boolean"
                                    .to_string(),
                            );
                        }
                    };
                    let id_field_count = [
                        "volume_serial",
                        "file_index_high",
                        "file_index_low",
                        "creation_time_low",
                        "creation_time_high",
                    ]
                    .iter()
                    .filter(|&&k| item.get(k).is_some())
                    .count();
                    let has_extended_file_id = item.get("extended_file_id").is_some();
                    let identity = match id_field_count {
                        0 => {
                            if has_extended_file_id {
                                return Err(
                                    "ACL journal created_placeholder_identities has 'extended_file_id' without complete DirIdentity fields"
                                        .to_string(),
                                );
                            }
                            None
                        }
                        5 => {
                            let extended_file_id = match item.get("extended_file_id") {
                                None | Some(mini_json::Value::Null) => None,
                                Some(mini_json::Value::Str(s)) => Some(decode_fixed_hex_16(s)?),
                                Some(_) => {
                                    return Err(
                                        "ACL journal created_placeholder_identities 'extended_file_id' must be a 32-char hex string or null"
                                            .to_string(),
                                    );
                                }
                            };
                            Some(DirIdentity {
                                volume_serial: parse_u32_field(item, "volume_serial")?,
                                file_index_high: parse_u32_field(item, "file_index_high")?,
                                file_index_low: parse_u32_field(item, "file_index_low")?,
                                creation_time_low: parse_u32_field(item, "creation_time_low")?,
                                creation_time_high: parse_u32_field(item, "creation_time_high")?,
                                extended_file_id,
                            })
                        }
                        _ => {
                            return Err(
                                "ACL journal created_placeholder_identities has partial DirIdentity fields"
                                    .to_string(),
                            );
                        }
                    };
                    if pending_create && identity.is_some() {
                        return Err(
                            "ACL journal created_placeholder_identities has contradictory pending_create=true with DirIdentity"
                                .to_string(),
                        );
                    }
                    if pending_create && staging_path.is_some() {
                        return Err(
                            "ACL journal created_placeholder_identities has contradictory pending_create=true with staging_path"
                                .to_string(),
                        );
                    }
                    if staging_path.is_some() && unconfirmed_post_drop {
                        return Err(
                            "ACL journal created_placeholder_identities has contradictory staging_path with unconfirmed_post_drop=true"
                                .to_string(),
                        );
                    }
                    if identity.is_none() && staging_path.is_none() && !pending_create {
                        return Err(
                            "ACL journal created_placeholder_identities item missing DirIdentity, staging_path, and pending_create=true"
                                .to_string(),
                        );
                    }
                    let path = PathBuf::from(path_s);
                    let key = normalize_path_key(&path);
                    if meta_by_key.contains_key(&key) {
                        return Err(format!(
                            "ACL journal created_placeholder_identities has duplicate entry for '{}'",
                            path.display()
                        ));
                    }
                    meta_by_key.insert(
                        key,
                        (
                            staging_path.clone(),
                            identity,
                            pending_create,
                            unconfirmed_post_drop,
                        ),
                    );
                    identities_ordered.push(JournalPlaceholder {
                        path,
                        staging_path,
                        identity,
                        pending_create,
                        unconfirmed_post_drop,
                    });
                }
            }

            let mut created_placeholders = Vec::new();
            let mut seen_placeholder_keys: HashSet<String> = HashSet::new();
            if let Some(raw_placeholders) = root.get("created_placeholders") {
                let arr = raw_placeholders.as_array().ok_or_else(|| {
                    "ACL journal 'created_placeholders' must be an array".to_string()
                })?;
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        "ACL journal 'created_placeholders' item must be string".to_string()
                    })?;
                    if s.is_empty() {
                        return Err(
                            "ACL journal 'created_placeholders' item must not be empty".to_string()
                        );
                    }
                    let path = PathBuf::from(s);
                    let key = normalize_path_key(&path);
                    let (staging_path, identity, pending_create, unconfirmed_post_drop) =
                        meta_by_key
                            .get(&key)
                            .cloned()
                            .unwrap_or((None, None, false, false));
                    seen_placeholder_keys.insert(key);
                    created_placeholders.push(JournalPlaceholder {
                        path,
                        staging_path,
                        identity,
                        pending_create,
                        unconfirmed_post_drop,
                    });
                }
            }
            for item in identities_ordered {
                let key = normalize_path_key(&item.path);
                if seen_placeholder_keys.insert(key) {
                    created_placeholders.push(item);
                }
            }

            Ok(Self {
                pid,
                pid_creation_time,
                sid,
                profile_name,
                created_by_us,
                granted_roots,
                protected_paths,
                created_placeholders,
            })
        }
    }

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub(crate) struct RecoveryReport {
        pub(crate) recovered: usize,
        pub(crate) skipped_alive: usize,
        pub(crate) errors: Vec<String>,
    }

    impl RecoveryReport {
        pub(crate) fn to_json(&self) -> String {
            let errs_json = self
                .errors
                .iter()
                .map(|e| format!("\"{}\"", json_escape(e)))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{{\"recovered\": {}, \"skipped_alive\": {}, \"errors\": [{}]}}",
                self.recovered, self.skipped_alive, errs_json
            )
        }
    }

    pub(crate) fn default_acl_journal_dir() -> PathBuf {
        if let Some(override_dir) = env::var_os(ACL_JOURNAL_DIR_ENV) {
            if !override_dir.is_empty() {
                return PathBuf::from(override_dir);
            }
        }
        if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
            if !local_app_data.is_empty() {
                return PathBuf::from(local_app_data)
                    .join("codex-py")
                    .join("acl-journal");
            }
        }
        env::temp_dir().join("codex-py-acl-journal")
    }

    fn flush_parent_dir(path: &Path, label: &str) -> Result<(), String> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_w = to_wide_null(parent);
        let raw_dir = unsafe {
            CreateFileW(
                parent_w.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        let Some(dir_handle) = SafeHandle::from_raw(raw_dir) else {
            let err = unsafe { GetLastError() };
            if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) {
                return Ok(());
            }
            return Err(format!(
                "CreateFileW({label} parent directory '{}') for FlushFileBuffers failed with Win32 error {err}",
                parent.display()
            ));
        };
        let flushed = unsafe { FlushFileBuffers(dir_handle.raw()) };
        if flushed == FALSE {
            let err = unsafe { GetLastError() };
            if matches!(err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) {
                return Ok(());
            }
            return Err(format!(
                "FlushFileBuffers({label} parent directory '{}') failed with Win32 error {err}",
                parent.display()
            ));
        }
        Ok(())
    }

    fn write_file_atomic(path: &Path, content: &str, label: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create {label} directory '{}': {e}",
                        parent.display()
                    )
                })?;
                if !parent.is_dir() {
                    return Err(format!(
                        "{label} parent path '{}' is not a directory",
                        parent.display()
                    ));
                }
            }
        }
        let seq = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        {
            use std::io::Write;
            let mut file = fs::File::create(&tmp_path).map_err(|e| {
                format!(
                    "failed to write {label} temp file '{}': {e}",
                    tmp_path.display()
                )
            })?;
            if let Err(e) = file.write_all(content.as_bytes()) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to write {label} temp file '{}': {e}",
                    tmp_path.display()
                ));
            }
            if let Err(e) = file.sync_all() {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to sync {label} temp file '{}': {e}",
                    tmp_path.display()
                ));
            }
        }
        let src_w = to_wide_null(&tmp_path);
        let dst_w = to_wide_null(path);
        let mut last_err: DWORD = 0;
        for attempt in 0..10 {
            let moved =
                unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
            if moved != FALSE {
                flush_parent_dir(path, label)?;
                return Ok(());
            }
            last_err = unsafe { GetLastError() };
            if (last_err == ERROR_ACCESS_DENIED || last_err == ERROR_SHARING_VIOLATION)
                && attempt < 9
            {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            break;
        }
        let _ = fs::remove_file(&tmp_path);
        Err(format!(
            "MoveFileExW({label}) failed with Win32 error {last_err}"
        ))
    }

    fn write_journal_atomic(path: &Path, content: &str) -> Result<(), String> {
        write_file_atomic(path, content, "ACL journal")
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct ChildWaitOutcome {
        exit_code: i32,
        timed_out: bool,
    }

    fn write_status_file_atomic(
        path: &Path,
        exit_code: i32,
        timed_out: bool,
        lock_timed_out: bool,
        error: Option<&str>,
    ) -> Result<(), String> {
        let content = format_status_file_json(exit_code, timed_out, lock_timed_out, error);
        write_file_atomic(path, &content, "status file")
    }

    /// Attempt to atomically write `--status-file` if configured. On failure, emit the
    /// machine-readable `CODEX_SANDBOX_STATUS:...` fallback line and structured JSON
    /// diagnostic on stderr so `timed_out` / `lock_timed_out` are NEVER discarded (T9).
    /// Returns `Ok(())` when no status file was requested or the write succeeded, or
    /// `Err(write_err)` when the write failed.
    fn report_status_file_or_fallback(
        status_file: Option<&Path>,
        exit_code: i32,
        timed_out: bool,
        lock_timed_out: bool,
        error: Option<&str>,
    ) -> Result<(), String> {
        let Some(status_path) = status_file else {
            return Ok(());
        };
        match write_status_file_atomic(status_path, exit_code, timed_out, lock_timed_out, error) {
            Ok(()) => Ok(()),
            Err(write_err) => {
                // U8: Emit a leading newline so CODEX_SANDBOX_STATUS: always begins at column 0
                // of its own line even when the sandboxed child emitted stderr without a trailing newline.
                eprintln!(
                    "\n{}",
                    format_status_fallback_line(exit_code, timed_out, lock_timed_out, &write_err)
                );
                eprintln!(
                    "{}",
                    format_json_error("sandbox_status_file_failed", &write_err)
                );
                Err(write_err)
            }
        }
    }

    fn filetime_to_u64(ft: FileTime) -> u64 {
        (u64::from(ft.dw_high_date_time) << 32) | u64::from(ft.dw_low_date_time)
    }

    fn process_creation_time_from_handle(handle: HANDLE) -> Option<u64> {
        let mut creation: FileTime = unsafe { zeroed() };
        let mut exit: FileTime = unsafe { zeroed() };
        let mut kernel: FileTime = unsafe { zeroed() };
        let mut user: FileTime = unsafe { zeroed() };
        let ok = unsafe {
            GetProcessTimes(
                handle,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == FALSE {
            return None;
        }
        let ct = filetime_to_u64(creation);
        if ct == 0 {
            None
        } else {
            Some(ct)
        }
    }

    pub(crate) fn current_process_creation_time() -> Option<u64> {
        process_creation_time_from_handle(unsafe { GetCurrentProcess() })
    }

    /// Check whether the exact process instance that created a journal is still alive.
    /// When `expected_creation_time` is recorded, compares Win32 `GetProcessTimes` creation time
    /// so a Windows-recycled PID owned by a newer process is accurately classified as dead.
    pub(crate) fn is_journal_owner_alive(pid: u32, expected_creation_time: Option<u64>) -> bool {
        if pid == 0 {
            return false;
        }
        if pid == std::process::id() {
            return match (expected_creation_time, current_process_creation_time()) {
                (Some(expected_ct), Some(actual_ct)) => actual_ct == expected_ct,
                _ => true,
            };
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if handle.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_INVALID_PARAMETER {
                return false;
            }
            return err == ERROR_ACCESS_DENIED;
        }
        let Some(guard) = SafeHandle::from_raw(handle) else {
            return false;
        };
        let mut exit_code: DWORD = 0;
        let ok = unsafe { GetExitCodeProcess(guard.raw(), &mut exit_code) };
        if ok == FALSE {
            return true;
        }
        if exit_code != STILL_ACTIVE {
            return false;
        }
        if let Some(expected_ct) = expected_creation_time {
            if let Some(actual_ct) = process_creation_time_from_handle(guard.raw()) {
                if actual_ct != expected_ct {
                    // PID was recycled by a newer process; original journal owner has exited.
                    return false;
                }
            }
        }
        true
    }

    fn string_to_sid(sid_str: &str) -> Result<LocalMem, String> {
        let wide = to_wide_null(sid_str);
        let mut raw_sid: PSID = null_mut();
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw_sid) };
        if ok == FALSE || raw_sid.is_null() {
            return Err(last_error_msg(&format!("ConvertStringSidToSidW('{sid_str}')")));
        }
        Ok(LocalMem::new(raw_sid))
    }

    fn recover_protected_path_without_snapshot(
        path: &Path,
        sid: PSID,
        was_protected: bool,
    ) -> Result<(), String> {
        let _lock = acl_op_lock();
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

        let mut new_words = if was_protected {
            build_filtered_acl(old_dacl, |header, ace_sid| {
                if sid_matches(ace_sid, sid) {
                    None
                } else {
                    Some(header.ace_flags)
                }
            })?
        } else {
            // Re-enable clean inheritance from the already-cleaned parent directory.
            build_filtered_acl(null_mut(), |_, _| None)?
        };

        let sec_info = if was_protected {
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
                new_words.as_mut_ptr().cast::<c_void>(),
                null_mut(),
            )
        };
        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW('{}', recover_protected) failed with Win32 error {set_rc}",
                path.display()
            ));
        }
        Ok(())
    }

    fn recover_protected_path_without_snapshot_on_handle(
        handle: HANDLE,
        path: &Path,
        sid: PSID,
        was_protected: bool,
    ) -> Result<(), String> {
        let _lock = acl_op_lock();
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let get_rc = unsafe {
            GetSecurityInfo(
                handle,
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
                "GetSecurityInfo('{}') failed with Win32 error {get_rc}",
                path.display()
            ));
        }
        let _sd_guard = LocalMem::new(sec_desc);

        let mut new_words = if was_protected {
            build_filtered_acl(old_dacl, |header, ace_sid| {
                if sid_matches(ace_sid, sid) {
                    None
                } else {
                    Some(header.ace_flags)
                }
            })?
        } else {
            // Re-enable clean inheritance from the already-cleaned parent directory.
            build_filtered_acl(null_mut(), |_, _| None)?
        };

        let sec_info = if was_protected {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
        };

        let set_rc = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                sec_info,
                null_mut(),
                null_mut(),
                new_words.as_mut_ptr().cast::<c_void>(),
                null_mut(),
            )
        };
        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "SetSecurityInfo('{}', recover_protected) failed with Win32 error {set_rc}",
                path.display()
            ));
        }
        Ok(())
    }

    fn set_handle_delete_disposition(handle: HANDLE, delete_file: bool) -> io::Result<()> {
        let mut disp = FileDispositionInfo {
            delete_file: u8::from(delete_file),
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FILE_DISPOSITION_INFO_CLASS,
                (&mut disp as *mut FileDispositionInfo).cast::<c_void>(),
                size_of::<FileDispositionInfo>() as DWORD,
            )
        };
        if ok == FALSE {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_delete_disposition_on_handle(
        handle: HANDLE,
        path: &Path,
        allow_non_empty: bool,
    ) -> Result<VerifiedDeleteOutcome, String> {
        if let Err(err) = set_handle_delete_disposition(handle, true) {
            if allow_non_empty
                && (err.kind() == io::ErrorKind::DirectoryNotEmpty
                    || err.raw_os_error() == Some(ERROR_DIR_NOT_EMPTY_OS))
            {
                return Ok(VerifiedDeleteOutcome::NotEmptyPreserved);
            }
            return Err(format!(
                "failed to remove placeholder directory '{}' by handle: {err}",
                path.display()
            ));
        }
        Ok(VerifiedDeleteOutcome::Deleted)
    }

    /// U1a + V10: Open `path` with `DELETE | FILE_READ_ATTRIBUTES` strictly EXCLUDING
    /// `FILE_SHARE_DELETE` (NEVER falling back on `ERROR_SHARING_VIOLATION`), verify its
    /// `DirIdentity` on THAT SAME open handle, and mark THAT exact verified MFT record for
    /// deletion via `SetFileInformationByHandle(FileDispositionInfo)`. Never reopens by pathname,
    /// and never sets a cancellable delete-pending while an external `DELETE` handle exists.
    pub(crate) fn delete_verified_placeholder_by_handle(
        path: &Path,
        expected: &DirIdentity,
        allow_non_empty: bool,
        on_verified_before_delete: Option<&dyn Fn()>,
    ) -> Result<VerifiedDeleteOutcome, String> {
        let handle = match open_verified_placeholder_handle_exclusive(
            path,
            expected,
            DELETE | FILE_READ_ATTRIBUTES,
        ) {
            Ok(VerifiedDirHandle::Matched(h)) => h,
            Ok(VerifiedDirHandle::NotFound) => return Ok(VerifiedDeleteOutcome::NotFound),
            Ok(VerifiedDirHandle::Replaced) => return Ok(VerifiedDeleteOutcome::Replaced),
            Err(e) => {
                return Err(format!(
                    "failed to open and verify placeholder directory '{}': {e}",
                    path.display()
                ));
            }
        };

        if let Some(hook) = on_verified_before_delete {
            hook();
        }

        let outcome = set_delete_disposition_on_handle(handle.raw(), path, allow_non_empty)?;
        drop(handle);
        Ok(outcome)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct VolumeFsInfo {
        pub(crate) fs_name: String,
        pub(crate) fs_flags: DWORD,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum FileIdQuery {
        FileId64(u64),
        Extended([u8; 16]),
    }

    impl FileIdQuery {
        fn is_zero(self) -> bool {
            match self {
                Self::FileId64(v) => v == 0,
                Self::Extended(bytes) => bytes.iter().all(|&b| b == 0),
            }
        }
    }

    #[derive(Debug)]
    pub(crate) enum FileIdLookup<H = SafeHandle> {
        Alive(H),
        Destroyed,
    }

    pub(crate) trait FileIdLookupOps {
        type Handle;

        fn open_volume_hint(
            &mut self,
            target_path: &Path,
            expected: &DirIdentity,
        ) -> Result<(Self::Handle, PathBuf, DirIdentity), String>;

        fn query_volume_fs_info(&mut self, hint: &Self::Handle) -> io::Result<VolumeFsInfo>;

        fn open_by_id(
            &mut self,
            hint: &Self::Handle,
            query: FileIdQuery,
            desired_access: DWORD,
        ) -> Result<Self::Handle, DWORD>;

        fn inspect_handle(
            &mut self,
            handle: &Self::Handle,
            path_for_diag: &Path,
            allow_reparse_dir_fallback: bool,
        ) -> Result<Option<DirIdentity>, String>;
    }

    struct Win32FileIdLookupOps;

    impl FileIdLookupOps for Win32FileIdLookupOps {
        type Handle = SafeHandle;

        fn open_volume_hint(
            &mut self,
            target_path: &Path,
            expected: &DirIdentity,
        ) -> Result<(SafeHandle, PathBuf, DirIdentity), String> {
            let mut last_open_err: Option<io::Error> = None;
            for anc in target_path.ancestors() {
                if anc.as_os_str().is_empty() {
                    break;
                }
                let wide = to_wide_null(anc);
                let raw = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        null_mut(),
                        OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                        null_mut(),
                    )
                };
                match SafeHandle::from_raw(raw) {
                    Some(h) => {
                        let mut info: ByHandleFileInformation = unsafe { zeroed() };
                        if unsafe { GetFileInformationByHandle(h.raw(), &mut info) } == FALSE {
                            let err = io::Error::last_os_error();
                            return Err(format!(
                                "failed to query volume information on ancestor '{}' for placeholder '{}': {err}; retaining journal ownership",
                                anc.display(),
                                target_path.display()
                            ));
                        }
                        if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
                            || (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                        {
                            continue;
                        }
                        if info.dw_volume_serial_number != expected.volume_serial {
                            return Err(format!(
                                "volume serial mismatch on ancestor '{}' for placeholder '{}' (expected 0x{:08x}, found 0x{:08x}); retaining journal ownership",
                                anc.display(),
                                target_path.display(),
                                expected.volume_serial,
                                info.dw_volume_serial_number
                            ));
                        }
                        let hint_own_id =
                            query_dir_identity_from_handle(h.raw(), anc).map_err(|err| {
                                format!(
                                    "failed to query identity of volume hint ancestor '{}' for placeholder '{}': {err}; retaining journal ownership",
                                    anc.display(),
                                    target_path.display()
                                )
                            })?;
                        return Ok((h, anc.to_path_buf(), hint_own_id));
                    }
                    None => {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::NotFound {
                            continue;
                        }
                        last_open_err = Some(err);
                        break;
                    }
                }
            }
            let detail = last_open_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no existing ancestor directory found".to_string());
            Err(format!(
                "failed to open volume hint ancestor for placeholder '{}': {detail}; retaining journal ownership",
                target_path.display()
            ))
        }

        fn query_volume_fs_info(&mut self, hint: &SafeHandle) -> io::Result<VolumeFsInfo> {
            let mut fs_name_buf = [0u16; 64];
            let mut fs_flags: DWORD = 0;
            let ok = unsafe {
                GetVolumeInformationByHandleW(
                    hint.raw(),
                    null_mut(),
                    0,
                    null_mut(),
                    null_mut(),
                    &mut fs_flags,
                    fs_name_buf.as_mut_ptr(),
                    fs_name_buf.len() as DWORD,
                )
            };
            if ok == FALSE {
                return Err(io::Error::last_os_error());
            }
            let nul_pos = fs_name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(fs_name_buf.len());
            let fs_name = OsString::from_wide(&fs_name_buf[..nul_pos])
                .to_string_lossy()
                .into_owned();
            Ok(VolumeFsInfo { fs_name, fs_flags })
        }

        fn open_by_id(
            &mut self,
            hint: &SafeHandle,
            query: FileIdQuery,
            desired_access: DWORD,
        ) -> Result<SafeHandle, DWORD> {
            let mut desc: FileIdDescriptor = unsafe { zeroed() };
            desc.dw_size = size_of::<FileIdDescriptor>() as DWORD;
            match query {
                FileIdQuery::FileId64(id64) => {
                    desc.id_type = FILE_ID_TYPE_FILE_ID;
                    desc.id.file_id = id64 as i64;
                }
                FileIdQuery::Extended(ext) => {
                    desc.id_type = FILE_ID_TYPE_EXTENDED_FILE_ID;
                    desc.id.extended_file_id = ext;
                }
            }
            let raw_found = unsafe {
                OpenFileById(
                    hint.raw(),
                    &desc,
                    desired_access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null_mut(),
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                )
            };
            if let Some(h) = SafeHandle::from_raw(raw_found) {
                Ok(h)
            } else {
                Err(unsafe { GetLastError() })
            }
        }

        fn inspect_handle(
            &mut self,
            handle: &SafeHandle,
            path_for_diag: &Path,
            allow_reparse_dir_fallback: bool,
        ) -> Result<Option<DirIdentity>, String> {
            match query_dir_identity_from_handle(handle.raw(), path_for_diag) {
                Ok(found_id) => Ok(Some(found_id)),
                Err(e) if e.kind() == io::ErrorKind::InvalidData && allow_reparse_dir_fallback => {
                    // Reused by a non-directory or reparse point, or reparse tag attached to original:
                    // check raw volume/file_index/creation_time/extended_file_id directly so genuine
                    // slot reuse succeeds while an original directory converted to a reparse point
                    // still fails closed.
                    let mut info: ByHandleFileInformation = unsafe { zeroed() };
                    if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == FALSE {
                        let g_err = io::Error::last_os_error();
                        return Err(format!("GetFileInformationByHandle failed: {g_err}"));
                    }
                    if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                        return Ok(None);
                    }
                    let extended_file_id = query_extended_file_id_from_handle(handle.raw());
                    Ok(Some(DirIdentity {
                        volume_serial: info.dw_volume_serial_number,
                        file_index_high: info.n_file_index_high,
                        file_index_low: info.n_file_index_low,
                        creation_time_low: info.ft_creation_time.dw_low_date_time,
                        creation_time_high: info.ft_creation_time.dw_high_date_time,
                        extended_file_id,
                    }))
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        }
    }

    /// R9-1 + R10-1: Strict NTFS/ReFS volume-validated `OpenFileById` lookup with mandatory live
    /// self-probe on the volume hint ancestor before trusting any negative (deleted) result.
    ///
    /// Returns:
    /// - `Ok(FileIdLookup::Alive(handle))` when the exact `expected` MFT/FileId object still exists
    ///   anywhere on the volume (opened with `desired_access`).
    /// - `Ok(FileIdLookup::Destroyed)` ONLY when the volume is verified NTFS or ReFS advertising
    ///   `FILE_SUPPORTS_OPEN_BY_FILE_ID`, the FileId is non-zero, the live self-probe with the exact
    ///   same descriptor type succeeds and matches the ancestor's own identity, and either:
    ///   - the slot was opened and verified reused by a different object/file, OR
    ///   - `OpenFileById` returned `ERROR_FILE_NOT_FOUND` (2) / `ERROR_PATH_NOT_FOUND` (3), OR
    ///   - on verified `"NTFS"` ONLY (never ReFS/FAT32/exFAT/SMB), `OpenFileById` returned
    ///     `ERROR_INVALID_PARAMETER` (87), which Windows `ntfs.sys` (`STATUS_INVALID_PARAMETER`
    ///     `0xC000000D`) returns for deleted MFT entries on both 64-bit `FileIdType` and 128-bit
    ///     `ExtendedFileIdType`.
    /// - `Err(...)` on ANY unsupported filesystem, missing capability flag, failed self-probe,
    ///   zero FileId, or ambiguous/non-definitive Win32 error (fail closed, retain journal!).
    pub(crate) fn lookup_object_by_file_id_with_ops<O: FileIdLookupOps>(
        target_path: &Path,
        expected: &DirIdentity,
        desired_access: DWORD,
        ops: &mut O,
    ) -> Result<FileIdLookup<O::Handle>, String> {
        let (hint_handle, hint_path, hint_own_id) = ops.open_volume_hint(target_path, expected)?;
        if hint_own_id.volume_serial != expected.volume_serial {
            return Err(format!(
                "volume serial mismatch on ancestor '{}' for placeholder '{}' (expected 0x{:08x}, found 0x{:08x}); retaining journal ownership",
                hint_path.display(),
                target_path.display(),
                expected.volume_serial,
                hint_own_id.volume_serial
            ));
        }

        let vol_info = ops.query_volume_fs_info(&hint_handle).map_err(|e| {
            format!(
                "GetVolumeInformationByHandleW failed on ancestor '{}' for placeholder '{}': {e}; retaining journal ownership",
                hint_path.display(),
                target_path.display()
            )
        })?;
        if (vol_info.fs_flags & FILE_SUPPORTS_OPEN_BY_FILE_ID) == 0 {
            return Err(format!(
                "volume '{}' (fs='{}', flags=0x{:08x}) for placeholder '{}' does not advertise FILE_SUPPORTS_OPEN_BY_FILE_ID; retaining journal ownership",
                hint_path.display(),
                vol_info.fs_name,
                vol_info.fs_flags,
                target_path.display()
            ));
        }

        let is_verified_ntfs = if vol_info.fs_name.eq_ignore_ascii_case("NTFS") {
            true
        } else if vol_info.fs_name.eq_ignore_ascii_case("ReFS") {
            false
        } else {
            return Err(format!(
                "unsupported filesystem '{}' for OpenFileById verification of placeholder '{}'; retaining journal ownership",
                vol_info.fs_name,
                target_path.display()
            ));
        };

        let (target_query, hint_query) = if is_verified_ntfs {
            if let Some(target_ext) = expected.extended_file_id {
                let Some(hint_ext) = hint_own_id.extended_file_id else {
                    return Err(format!(
                        "ancestor '{}' did not provide 128-bit ExtendedFileId required for live self-probe of placeholder '{}'; retaining journal ownership",
                        hint_path.display(),
                        target_path.display()
                    ));
                };
                (
                    FileIdQuery::Extended(target_ext),
                    FileIdQuery::Extended(hint_ext),
                )
            } else {
                (
                    FileIdQuery::FileId64(expected.file_id_u64()),
                    FileIdQuery::FileId64(hint_own_id.file_id_u64()),
                )
            }
        } else {
            let Some(target_ext) = expected.extended_file_id else {
                return Err(format!(
                    "ReFS volume for placeholder '{}' requires 128-bit extended_file_id (64-bit FileId is unsupported); retaining journal ownership",
                    target_path.display()
                ));
            };
            let Some(hint_ext) = hint_own_id.extended_file_id else {
                return Err(format!(
                    "ReFS ancestor '{}' did not provide 128-bit extended_file_id for live self-probe of placeholder '{}'; retaining journal ownership",
                    hint_path.display(),
                    target_path.display()
                ));
            };
            (
                FileIdQuery::Extended(target_ext),
                FileIdQuery::Extended(hint_ext),
            )
        };

        let expected_id_nonzero = !target_query.is_zero();
        if !expected_id_nonzero {
            return Err(format!(
                "placeholder '{}' has an all-zero FileId; refusing OpenFileById verification and retaining journal ownership",
                target_path.display()
            ));
        }
        if hint_query.is_zero() {
            return Err(format!(
                "volume hint ancestor '{}' has an all-zero FileId; refusing OpenFileById verification for placeholder '{}' and retaining journal ownership",
                hint_path.display(),
                target_path.display()
            ));
        }

        // Mandatory live self-probe on `hint_handle` + `hint_own_id` using the EXACT SAME
        // descriptor type before probing `expected`. Any failure (including ERROR_INVALID_PARAMETER)
        // immediately fails closed and retains the journal.
        let probe_handle = ops
            .open_by_id(&hint_handle, hint_query, FILE_READ_ATTRIBUTES)
            .map_err(|err| {
                format!(
                    "OpenFileById live self-probe on ancestor '{}' (fs='{}') failed with Win32 error {err} for placeholder '{}'; retaining journal ownership",
                    hint_path.display(),
                    vol_info.fs_name,
                    target_path.display()
                )
            })?;
        let probe_id = ops
            .inspect_handle(&probe_handle, &hint_path, false)
            .map_err(|e| {
                format!(
                    "OpenFileById live self-probe identity query on ancestor '{}' failed for placeholder '{}': {e}; retaining journal ownership",
                    hint_path.display(),
                    target_path.display()
                )
            })?;
        let Some(probe_id) = probe_id else {
            return Err(format!(
                "OpenFileById live self-probe on ancestor '{}' returned non-directory/reparse object for placeholder '{}'; retaining journal ownership",
                hint_path.display(),
                target_path.display()
            ));
        };
        if !probe_id.matches(&hint_own_id) {
            return Err(format!(
                "OpenFileById live self-probe identity mismatch on ancestor '{}' for placeholder '{}'; retaining journal ownership",
                hint_path.display(),
                target_path.display()
            ));
        }
        drop(probe_handle);
        let self_probe_passed = true;

        let found_handle = match ops.open_by_id(&hint_handle, target_query, desired_access) {
            Ok(h) => h,
            Err(err) => {
                if matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                    return Ok(FileIdLookup::Destroyed);
                }
                // Microsoft `ntfs.sys` returns `STATUS_INVALID_PARAMETER` (0xC000000D -> Win32
                // ERROR_INVALID_PARAMETER = 87) when opening a deleted MFT record on BOTH 64-bit
                // `FileIdType` and 128-bit `ExtendedFileIdType` (it never returns ERROR_FILE_NOT_FOUND).
                // Accept 87 as Destroyed strictly when NTFS + capability flag + non-zero ID + live
                // self-probe all passed; on ReFS or any other FS, 87 always fails closed.
                if err == ERROR_INVALID_PARAMETER
                    && is_verified_ntfs
                    && self_probe_passed
                    && expected_id_nonzero
                {
                    return Ok(FileIdLookup::Destroyed);
                }
                return Err(format!(
                    "OpenFileById failed while verifying placeholder '{}' on '{}' (Win32 error {err}); retaining journal ownership",
                    target_path.display(),
                    vol_info.fs_name
                ));
            }
        };

        match ops.inspect_handle(&found_handle, target_path, true) {
            Ok(Some(found_id)) => {
                if expected.extended_file_id.is_some() && found_id.extended_file_id.is_none() {
                    return Err(format!(
                        "OpenFileById handle for placeholder '{}' did not provide 128-bit extended_file_id; retaining journal ownership",
                        target_path.display()
                    ));
                }
                if found_id.matches(expected) {
                    Ok(FileIdLookup::Alive(found_handle))
                } else {
                    Ok(FileIdLookup::Destroyed)
                }
            }
            Ok(None) => Ok(FileIdLookup::Destroyed),
            Err(e) => Err(format!(
                "failed to query identity of OpenFileById handle for placeholder '{}': {e}; retaining journal ownership",
                target_path.display()
            )),
        }
    }

    pub(crate) fn lookup_object_by_file_id(
        target_path: &Path,
        expected: &DirIdentity,
        desired_access: DWORD,
    ) -> Result<FileIdLookup, String> {
        lookup_object_by_file_id_with_ops(
            target_path,
            expected,
            desired_access,
            &mut Win32FileIdLookupOps,
        )
    }

    fn verify_identity_destroyed_on_volume_with_lookup<L>(
        target_path: &Path,
        expected: &DirIdentity,
        lookup_fn: &mut L,
    ) -> Result<(), String>
    where
        L: FnMut(&Path, &DirIdentity, DWORD) -> Result<FileIdLookup, String>,
    {
        match lookup_fn(target_path, expected, FILE_READ_ATTRIBUTES)? {
            FileIdLookup::Destroyed => Ok(()),
            FileIdLookup::Alive(_found_h) => Err(format!(
                "placeholder '{}' was moved from its original path and still exists on volume (verified by NTFS FileId); retaining journal ownership",
                target_path.display()
            )),
        }
    }

    /// V1 + U1a + U1b + R8-1 + R8-2 + R9-1 + R10-1: Unified handle-based cleanup for all placeholder journal states:
    /// - Verified records (`identity: Some(id)`, including `unconfirmed_post_drop == true` and legacy Stage 2):
    ///   Delete verified MFT record by handle; whenever `NotFound` or `Replaced` is observed at the
    ///   pathname(s), prove via strict volume-validated `OpenFileById` (`lookup_object_by_file_id`)
    ///   that the original MFT object no longer exists anywhere on the volume before releasing ownership!
    /// - Pre-identity `pending_create == true && identity.is_none()`:
    ///   NEVER delete or mutate DACLs if any entry exists at `placeholder.path` (always retain journal).
    ///   When absent (`NotFound`), retain the ambiguous journal during automatic recovery (`reconcile_pending == false`)
    ///   and finalize ONLY when the operator explicitly passes `--recover-acl-journal --reconcile-pending`.
    /// - Legacy V1 (`pending_create == false && identity.is_none()`):
    ///   Conservatively preserve any surviving directory untouched and release legacy record.
    fn cleanup_placeholder_entry_with_lookup<L>(
        placeholder: &JournalPlaceholder,
        allow_non_empty: bool,
        reconcile_pending: bool,
        lookup_fn: &mut L,
    ) -> Result<VerifiedDeleteOutcome, String>
    where
        L: FnMut(&Path, &DirIdentity, DWORD) -> Result<FileIdLookup, String>,
    {
        if let Some(id) = placeholder.identity {
            let outcome = if let Some(ref staging) = placeholder.staging_path {
                match delete_verified_placeholder_by_handle(staging, &id, false, None)? {
                    VerifiedDeleteOutcome::NotFound | VerifiedDeleteOutcome::Replaced => {
                        delete_verified_placeholder_by_handle(
                            &placeholder.path,
                            &id,
                            allow_non_empty,
                            None,
                        )?
                    }
                    other @ (VerifiedDeleteOutcome::Deleted
                    | VerifiedDeleteOutcome::NotEmptyPreserved) => other,
                }
            } else {
                delete_verified_placeholder_by_handle(
                    &placeholder.path,
                    &id,
                    allow_non_empty,
                    None,
                )?
            };

            return match outcome {
                VerifiedDeleteOutcome::Deleted => Ok(VerifiedDeleteOutcome::Deleted),
                VerifiedDeleteOutcome::NotEmptyPreserved => {
                    if placeholder.unconfirmed_post_drop {
                        Err(format!(
                            "placeholder '{}' survived non-empty after unconfirmed delete-on-close handle drop; retaining journal ownership",
                            placeholder.path.display()
                        ))
                    } else {
                        Ok(VerifiedDeleteOutcome::NotEmptyPreserved)
                    }
                }
                VerifiedDeleteOutcome::NotFound | VerifiedDeleteOutcome::Replaced => {
                    match verify_identity_destroyed_on_volume_with_lookup(
                        &placeholder.path,
                        &id,
                        lookup_fn,
                    ) {
                        Ok(()) => Ok(outcome),
                        Err(vol_err) => {
                            if placeholder.unconfirmed_post_drop {
                                Err(format!(
                                    "placeholder '{}' disappeared or was replaced after unconfirmed delete-on-close handle drop ({vol_err}); retaining journal ownership",
                                    placeholder.path.display()
                                ))
                            } else {
                                Err(vol_err)
                            }
                        }
                    }
                }
            };
        }

        if placeholder.pending_create {
            return match fs::symlink_metadata(&placeholder.path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if reconcile_pending {
                        Ok(VerifiedDeleteOutcome::NotFound)
                    } else if placeholder.unconfirmed_post_drop {
                        Err(format!(
                            "placeholder '{}' disappeared or was replaced after unconfirmed delete-on-close handle drop; inspect workspace and re-run '--recover-acl-journal --reconcile-pending' to finalize; retaining journal ownership",
                            placeholder.path.display()
                        ))
                    } else {
                        Err(format!(
                            "ambiguous pre-identity pending placeholder '{}' is absent at original path (may have been moved before identity was journaled); inspect workspace and re-run '--recover-acl-journal --reconcile-pending' to finalize",
                            placeholder.path.display()
                        ))
                    }
                }
                Ok(_) => Err(format!(
                    "pre-identity pending placeholder '{}' survived crash; retaining journal ownership without unverified deletion",
                    placeholder.path.display()
                )),
                Err(e) => Err(format!(
                    "pre-identity pending placeholder '{}' survived crash or could not be inspected ({e}); retaining journal ownership without unverified deletion",
                    placeholder.path.display()
                )),
            };
        }

        if placeholder.unconfirmed_post_drop {
            return Err(format!(
                "placeholder '{}' disappeared or was replaced after unconfirmed delete-on-close handle drop; retaining journal ownership",
                placeholder.path.display()
            ));
        }

        Ok(VerifiedDeleteOutcome::Replaced)
    }

    fn cleanup_placeholder_entry(
        placeholder: &JournalPlaceholder,
        allow_non_empty: bool,
        reconcile_pending: bool,
    ) -> Result<VerifiedDeleteOutcome, String> {
        let mut lookup = lookup_object_by_file_id;
        cleanup_placeholder_entry_with_lookup(
            placeholder,
            allow_non_empty,
            reconcile_pending,
            &mut lookup,
        )
    }

    // Include FILE_READ_DATA (FILE_LIST_DIRECTORY) so Windows IoCheckShareAccess
    // enforces share-mode exclusion of FILE_SHARE_DELETE (metadata-only opens like
    // READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES bypass share-access checks in NT).
    pub(crate) const VERIFIED_DACL_RESTORE_ACCESS: DWORD =
        FILE_READ_DATA | READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES;

    /// U1a: Open and verify a placeholder directory handle with `VERIFIED_DACL_RESTORE_ACCESS`
    /// and restore `saved` DACL directly on that same handle via `SetSecurityInfo`.
    /// Returns `Ok(true)` if restored, `Ok(false)` if absent or replaced.
    pub(crate) fn restore_verified_placeholder_dacl_by_handle(
        saved: &SavedDacl,
        expected: &DirIdentity,
        on_verified_before_restore: Option<&dyn Fn()>,
    ) -> Result<bool, String> {
        let handle = match open_verified_placeholder_handle_for_dacl(
            &saved.path,
            expected,
            VERIFIED_DACL_RESTORE_ACCESS,
        ) {
            Ok(VerifiedDirHandle::Matched(h)) => h,
            Ok(VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced) => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "failed to open and verify placeholder '{}' for DACL restore: {e}",
                    saved.path.display()
                ));
            }
        };

        if let Some(hook) = on_verified_before_restore {
            hook();
        }

        restore_saved_dacl_on_handle(handle.raw(), saved)?;
        Ok(true)
    }

    fn existing_ancestor_is_non_dir(path: &Path) -> Option<PathBuf> {
        for anc in path.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            match fs::symlink_metadata(anc) {
                Ok(meta) => {
                    if !meta.is_dir() {
                        return Some(anc.to_path_buf());
                    }
                    return None;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            }
        }
        None
    }

    pub(crate) fn finalize_journal_after_cleanup(
        journal_path: Option<&Path>,
        journal_entry: &mut AclJournalEntry,
        dacl_ok: bool,
        placeholders_ok: bool,
        profile_ok: bool,
    ) -> Result<(), String> {
        let Some(jp) = journal_path else {
            return Ok(());
        };
        if dacl_ok && placeholders_ok && profile_ok {
            match fs::remove_file(jp) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!(
                    "failed to remove ACL journal '{}': {e}",
                    jp.display()
                )),
            }
        } else {
            // R9-1 Part C: Persist partial-cleanup progress regardless of whether `dacl_ok`
            // succeeded or failed! When `dacl_ok` is true, clear all DACL lists; when `!dacl_ok`,
            // retain unfinished `granted_roots` / `protected_paths` while updating
            // `created_placeholders` and `created_by_us`.
            if dacl_ok {
                journal_entry.granted_roots.clear();
                journal_entry.protected_paths.clear();
            }
            if placeholders_ok {
                journal_entry.created_placeholders.clear();
            }
            if profile_ok {
                journal_entry.created_by_us = false;
            }
            write_journal_atomic(jp, &journal_entry.to_json()).map_err(|e| {
                format!(
                    "failed to rewrite retained ACL journal '{}': {e}",
                    jp.display()
                )
            })
        }
    }

    fn read_journal_file_with_retry(path: &Path) -> io::Result<String> {
        for attempt in 0..5 {
            match fs::read_to_string(path) {
                Ok(s) => return Ok(s),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
                Err(e)
                    if attempt < 4
                        && matches!(
                            e.raw_os_error(),
                            Some(x) if x == ERROR_ACCESS_DENIED as i32 || x == ERROR_SHARING_VIOLATION as i32
                        ) =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        fs::read_to_string(path)
    }

    #[cfg(test)]
    pub(crate) fn recover_acl_journals_in_dir_with_deleter<F>(
        dir: &Path,
        lock_timeout_ms: u64,
        delete_profile_fn: F,
    ) -> RecoveryReport
    where
        F: FnMut(&str) -> Result<(), String>,
    {
        recover_acl_journals_in_dir_with_options(dir, lock_timeout_ms, false, delete_profile_fn)
    }

    #[cfg(test)]
    pub(crate) fn recover_acl_journals_in_dir_with_lookup<F, L>(
        dir: &Path,
        lock_timeout_ms: u64,
        reconcile_pending: bool,
        delete_profile_fn: F,
        lookup_fn: L,
    ) -> RecoveryReport
    where
        F: FnMut(&str) -> Result<(), String>,
        L: FnMut(&Path, &DirIdentity, DWORD) -> Result<FileIdLookup, String>,
    {
        recover_acl_journals_in_dir_core(
            dir,
            lock_timeout_ms,
            reconcile_pending,
            delete_profile_fn,
            lookup_fn,
        )
    }

    pub(crate) fn recover_acl_journals_in_dir_with_options<F>(
        dir: &Path,
        lock_timeout_ms: u64,
        reconcile_pending: bool,
        delete_profile_fn: F,
    ) -> RecoveryReport
    where
        F: FnMut(&str) -> Result<(), String>,
    {
        recover_acl_journals_in_dir_core(
            dir,
            lock_timeout_ms,
            reconcile_pending,
            delete_profile_fn,
            lookup_object_by_file_id,
        )
    }

    fn recover_acl_journals_in_dir_core<F, L>(
        dir: &Path,
        lock_timeout_ms: u64,
        reconcile_pending: bool,
        mut delete_profile_fn: F,
        mut lookup_fn: L,
    ) -> RecoveryReport
    where
        F: FnMut(&str) -> Result<(), String>,
        L: FnMut(&Path, &DirIdentity, DWORD) -> Result<FileIdLookup, String>,
    {
        let mut report = RecoveryReport::default();
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(non_dir) = existing_ancestor_is_non_dir(dir) {
                    report.errors.push(format!(
                        "failed to enumerate ACL journal directory '{}': ancestor '{}' is not a directory ({e})",
                        dir.display(),
                        non_dir.display()
                    ));
                }
                return report;
            }
            Err(e) => {
                report.errors.push(format!(
                    "failed to enumerate ACL journal directory '{}': {e}",
                    dir.display()
                ));
                return report;
            }
        };

        let canon_dir = canonicalize_clean(dir).unwrap_or_else(|_| normalize_lexical_path(dir));

        for item_res in entries {
            let item = match item_res {
                Ok(it) => it,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    report.errors.push(format!(
                        "failed to read entry in ACL journal directory '{}': {e}",
                        dir.display()
                    ));
                    continue;
                }
            };
            let path = canon_dir.join(item.file_name());
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }

            // U5: Serialize concurrent recovery per canonical journal path BEFORE reading/parsing.
            // Never skip based on filename PID alone — Windows rapidly recycles PIDs, so liveness
            // MUST be checked against `entry.pid` + `entry.pid_creation_time` after reading JSON.
            // Lock ordering invariant: journal lock FIRST, target path locks SECOND.
            let _journal_lock =
                match CrossProcessAclLock::acquire_for_journal(&path, lock_timeout_ms) {
                    Ok(lock) => lock,
                    Err(e) => {
                        if lock_timeout_ms == 0 {
                            continue;
                        }
                        report.errors.push(format!(
                            "failed to lock ACL journal '{}': {}",
                            path.display(),
                            e.into_message()
                        ));
                        continue;
                    }
                };

            let raw = match read_journal_file_with_retry(&path) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Already recovered and deleted by a concurrent recovery process.
                    continue;
                }
                Err(e) => {
                    report
                        .errors
                        .push(format!("failed to read '{}': {e}", path.display()));
                    continue;
                }
            };
            let mut entry = match AclJournalEntry::from_json(&raw) {
                Ok(e) => e,
                Err(e) => {
                    report
                        .errors
                        .push(format!("invalid journal '{}': {e}", path.display()));
                    continue;
                }
            };

            if is_journal_owner_alive(entry.pid, entry.pid_creation_time) {
                report.skipped_alive += 1;
                continue;
            }

            let mut lock_paths: Vec<PathBuf> = Vec::with_capacity(
                entry.granted_roots.len()
                    + entry.protected_paths.len()
                    + entry.created_placeholders.len() * 2,
            );
            lock_paths.extend(entry.granted_roots.iter().cloned());
            lock_paths.extend(entry.protected_paths.iter().map(|p| p.path.clone()));
            for placeholder in &entry.created_placeholders {
                lock_paths.push(placeholder.path.clone());
                if let Some(ref staging) = placeholder.staging_path {
                    lock_paths.push(staging.clone());
                }
            }

            let _recovery_lock = match CrossProcessAclLock::acquire_for_paths(
                &lock_paths,
                lock_timeout_ms,
            ) {
                Ok(lock) => lock,
                Err(e) => {
                    if lock_timeout_ms == 0 {
                        // Best-effort startup recovery: skip journals whose paths are currently
                        // locked by another active sandbox run to avoid cross-workspace blocking.
                        continue;
                    }
                    report.errors.push(format!(
                        "failed to lock paths for journal '{}': {}",
                        path.display(),
                        e.into_message()
                    ));
                    continue;
                }
            };

            let protected_keys: HashSet<String> = entry
                .protected_paths
                .iter()
                .map(|p| normalize_path_key(&p.path))
                .collect();
            let mut placeholder_identities: HashMap<String, Option<DirIdentity>> = HashMap::new();
            for p in &entry.created_placeholders {
                placeholder_identities.insert(normalize_path_key(&p.path), p.identity);
                if let Some(ref staging) = p.staging_path {
                    if p.identity.is_none() {
                        placeholder_identities.insert(normalize_path_key(staging), None);
                    }
                }
            }

            let mut dacl_ok = true;
            let mut restored_granted_keys: HashSet<String> = HashSet::new();
            let mut restored_protected_keys: HashSet<String> = HashSet::new();
            if !entry.granted_roots.is_empty() || !entry.protected_paths.is_empty() {
                let sid_mem = match string_to_sid(&entry.sid) {
                    Ok(m) => m,
                    Err(e) => {
                        report.errors.push(format!(
                            "journal '{}' has invalid SID '{}': {e}",
                            path.display(),
                            entry.sid
                        ));
                        continue;
                    }
                };
                let psid: PSID = sid_mem.0;

                // U6: Restore DACLs in reverse depth order (deepest first; at equal depth,
                // protected paths before granted roots), matching exact reverse application order.
                enum RecoveryDaclOp<'a> {
                    Granted(&'a PathBuf),
                    Protected(&'a JournalProtectedPath),
                }
                let mut dacl_ops: Vec<((usize, u8, usize), RecoveryDaclOp<'_>)> =
                    Vec::with_capacity(entry.granted_roots.len() + entry.protected_paths.len());
                for (idx, root) in entry.granted_roots.iter().enumerate() {
                    dacl_ops.push((
                        (canonical_path_depth(root), 0, idx),
                        RecoveryDaclOp::Granted(root),
                    ));
                }
                for (idx, prot) in entry.protected_paths.iter().enumerate() {
                    dacl_ops.push((
                        (canonical_path_depth(&prot.path), 1, idx),
                        RecoveryDaclOp::Protected(prot),
                    ));
                }
                dacl_ops.sort_by_key(|item| std::cmp::Reverse(item.0));

                for (_, op) in dacl_ops {
                    match op {
                        RecoveryDaclOp::Granted(root) => {
                            let key = normalize_path_key(root);
                            if let Some(&expected_id) = placeholder_identities.get(&key) {
                                // U1a + R10-2: Open & verify ONE directory handle and revoke SID
                                // strictly on THAT SAME handle. For identity-less `pending_create`,
                                // never mutate an unverified path and do NOT mark restored so any
                                // retained journal preserves the snapshot.
                                let Some(id) = expected_id else {
                                    continue;
                                };
                                match open_verified_placeholder_handle_for_dacl(
                                    root,
                                    &id,
                                    VERIFIED_DACL_RESTORE_ACCESS,
                                ) {
                                    Ok(VerifiedDirHandle::Matched(handle)) => {
                                        if let Err(e) = remove_sid_from_dacl_on_handle(
                                            handle.raw(),
                                            root,
                                            psid,
                                        ) {
                                            report.errors.push(format!(
                                                "failed to revoke SID '{}' from '{}': {e}",
                                                entry.sid,
                                                root.display()
                                            ));
                                            dacl_ok = false;
                                        } else {
                                            restored_granted_keys.insert(key);
                                        }
                                    }
                                    Ok(
                                        VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced,
                                    ) => {
                                        // R10-2: Check via verified OpenFileById if the original
                                        // placeholder was renamed away; if still alive on volume,
                                        // revoke the AppContainer SID directly on its handle without
                                        // touching any replacement directory at `root`.
                                        match lookup_fn(root, &id, VERIFIED_DACL_RESTORE_ACCESS) {
                                            Ok(FileIdLookup::Alive(moved_handle)) => {
                                                if let Err(e) = remove_sid_from_dacl_on_handle(
                                                    moved_handle.raw(),
                                                    root,
                                                    psid,
                                                ) {
                                                    report.errors.push(format!(
                                                        "failed to revoke SID '{}' from moved placeholder '{}' via FileId: {e}",
                                                        entry.sid,
                                                        root.display()
                                                    ));
                                                    dacl_ok = false;
                                                } else {
                                                    restored_granted_keys.insert(key);
                                                }
                                            }
                                            Ok(FileIdLookup::Destroyed) => {
                                                restored_granted_keys.insert(key);
                                            }
                                            Err(e) => {
                                                report.errors.push(format!(
                                                    "failed to locate placeholder '{}' by FileId for SID revocation: {e}",
                                                    root.display()
                                                ));
                                                dacl_ok = false;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        report.errors.push(format!(
                                            "failed to open and verify placeholder '{}' for SID revocation: {e}",
                                            root.display()
                                        ));
                                        dacl_ok = false;
                                    }
                                }
                            } else {
                                if !root.exists() {
                                    restored_granted_keys.insert(key);
                                    continue;
                                }
                                if let Err(e) = remove_sid_from_dacl(root, psid) {
                                    report.errors.push(format!(
                                        "failed to revoke SID '{}' from '{}': {e}",
                                        entry.sid,
                                        root.display()
                                    ));
                                    dacl_ok = false;
                                } else {
                                    restored_granted_keys.insert(key);
                                }
                            }
                        }
                        RecoveryDaclOp::Protected(prot) => {
                            // U1a + R10-2: If this protected path was a created placeholder, open &
                            // verify ONE directory handle and restore DACL strictly via
                            // SetSecurityInfo on THAT SAME handle (never reopening by pathname).
                            // If absent or replaced at recorded path, locate the original MFT object
                            // via verified `OpenFileById` and restore its exact saved DACL on THAT
                            // handle while leaving any replacement directory's ACLs 100% untouched.
                            let key = normalize_path_key(&prot.path);
                            let restore_prot_on_handle = |raw_handle: HANDLE| -> Result<(), String> {
                                if let Some(ref hex) = prot.restore_acl_hex {
                                    match decode_u32_words_hex(hex) {
                                        Ok(acl_words) => restore_saved_dacl_on_handle(
                                            raw_handle,
                                            &SavedDacl {
                                                path: prot.path.clone(),
                                                was_protected: prot.was_protected,
                                                acl_words,
                                            },
                                        ),
                                        Err(e) => Err(e),
                                    }
                                } else {
                                    recover_protected_path_without_snapshot_on_handle(
                                        raw_handle,
                                        &prot.path,
                                        psid,
                                        prot.was_protected,
                                    )
                                }
                            };
                            if let Some(&expected_id) = placeholder_identities.get(&key) {
                                let Some(id) = expected_id else {
                                    continue;
                                };
                                match open_verified_placeholder_handle_for_dacl(
                                    &prot.path,
                                    &id,
                                    VERIFIED_DACL_RESTORE_ACCESS,
                                ) {
                                    Ok(VerifiedDirHandle::Matched(handle)) => {
                                        if let Err(e) = restore_prot_on_handle(handle.raw()) {
                                            report.errors.push(format!(
                                                "failed to restore protected path '{}': {e}",
                                                prot.path.display()
                                            ));
                                            dacl_ok = false;
                                        } else {
                                            restored_protected_keys.insert(key);
                                        }
                                    }
                                    Ok(
                                        VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced,
                                    ) => {
                                        match lookup_fn(
                                            &prot.path,
                                            &id,
                                            VERIFIED_DACL_RESTORE_ACCESS,
                                        ) {
                                            Ok(FileIdLookup::Alive(moved_handle)) => {
                                                if let Err(e) =
                                                    restore_prot_on_handle(moved_handle.raw())
                                                {
                                                    report.errors.push(format!(
                                                        "failed to restore protected path '{}' on moved placeholder via FileId: {e}",
                                                        prot.path.display()
                                                    ));
                                                    dacl_ok = false;
                                                } else {
                                                    restored_protected_keys.insert(key);
                                                }
                                            }
                                            Ok(FileIdLookup::Destroyed) => {
                                                restored_protected_keys.insert(key);
                                            }
                                            Err(e) => {
                                                report.errors.push(format!(
                                                    "failed to locate protected placeholder '{}' by FileId for DACL restore: {e}",
                                                    prot.path.display()
                                                ));
                                                dacl_ok = false;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        report.errors.push(format!(
                                            "failed to open and verify placeholder '{}' for DACL restore: {e}",
                                            prot.path.display()
                                        ));
                                        dacl_ok = false;
                                    }
                                }
                            } else {
                                if !prot.path.exists() {
                                    restored_protected_keys.insert(key);
                                    continue;
                                }
                                let res = if let Some(ref hex) = prot.restore_acl_hex {
                                    match decode_u32_words_hex(hex) {
                                        Ok(acl_words) => restore_saved_dacl(&SavedDacl {
                                            path: prot.path.clone(),
                                            was_protected: prot.was_protected,
                                            acl_words,
                                        }),
                                        Err(e) => Err(e),
                                    }
                                } else {
                                    recover_protected_path_without_snapshot(
                                        &prot.path,
                                        psid,
                                        prot.was_protected,
                                    )
                                };
                                if let Err(e) = res {
                                    report.errors.push(format!(
                                        "failed to restore protected path '{}': {e}",
                                        prot.path.display()
                                    ));
                                    dacl_ok = false;
                                } else {
                                    restored_protected_keys.insert(key);
                                }
                            }
                        }
                    }
                }
            }

            // U1a + U1b + T1 + R9-1 + R10-1: Delete verified placeholder / staged directories
            // strictly by open handle (deepest-first, never remove_dir_all, never path-based
            // fs::remove_dir) AFTER DACLs have been restored.
            let mut remaining_placeholders: Vec<JournalPlaceholder> = Vec::new();
            let mut completed_placeholder_keys: HashSet<String> = HashSet::new();
            for placeholder in entry.created_placeholders.iter().rev() {
                let key = normalize_path_key(&placeholder.path);
                let allow_non_empty = placeholder.staging_path.is_none()
                    && !protected_keys.is_empty()
                    && !protected_keys.contains(&key);
                match cleanup_placeholder_entry_with_lookup(
                    placeholder,
                    allow_non_empty,
                    reconcile_pending,
                    &mut lookup_fn,
                ) {
                    Ok(
                        VerifiedDeleteOutcome::Deleted
                        | VerifiedDeleteOutcome::NotFound
                        | VerifiedDeleteOutcome::Replaced,
                    ) => {
                        completed_placeholder_keys.insert(key);
                        if let Some(ref staging) = placeholder.staging_path {
                            completed_placeholder_keys.insert(normalize_path_key(staging));
                        }
                    }
                    Ok(VerifiedDeleteOutcome::NotEmptyPreserved) => {}
                    Err(e) => {
                        report.errors.push(e);
                        remaining_placeholders.push(placeholder.clone());
                    }
                }
            }
            remaining_placeholders.reverse();
            let placeholders_ok = remaining_placeholders.is_empty();

            let mut profile_ok = true;
            if entry.created_by_us && !entry.profile_name.is_empty() {
                if let Err(e) = delete_profile_fn(&entry.profile_name) {
                    report.errors.push(format!(
                        "failed to delete AppContainer profile '{}': {e}",
                        entry.profile_name
                    ));
                    profile_ok = false;
                }
            }

            if dacl_ok && placeholders_ok && profile_ok {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        report.recovered += 1;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        // Already removed; idempotent completion.
                    }
                    Err(e) => {
                        report.errors.push(format!(
                            "recovered DACLs, placeholders, and profile but failed to remove journal '{}': {e}",
                            path.display()
                        ));
                    }
                }
            } else {
                // R9-1 Part C + R10-2: Only clear DACL entries whose restoration/revocation actually
                // succeeded (or whose placeholder object was proven Destroyed / finalized). Any
                // un-restored or uncertain entry retains its `granted_roots` / `protected_paths`
                // snapshot in the rewritten journal!
                let prev_granted_len = entry.granted_roots.len();
                let prev_protected_len = entry.protected_paths.len();
                entry.granted_roots.retain(|p| {
                    let k = normalize_path_key(p);
                    !restored_granted_keys.contains(&k) && !completed_placeholder_keys.contains(&k)
                });
                entry.protected_paths.retain(|pp| {
                    let k = normalize_path_key(&pp.path);
                    !restored_protected_keys.contains(&k)
                        && !completed_placeholder_keys.contains(&k)
                });
                let changed = entry.granted_roots.len() != prev_granted_len
                    || entry.protected_paths.len() != prev_protected_len
                    || remaining_placeholders != entry.created_placeholders
                    || (entry.created_by_us && profile_ok);
                entry.created_placeholders = remaining_placeholders;
                if profile_ok {
                    entry.created_by_us = false;
                }
                if changed {
                    if let Err(e) = write_journal_atomic(&path, &entry.to_json()) {
                        report.errors.push(format!(
                            "failed to update retained journal '{}': {e}",
                            path.display()
                        ));
                    }
                }
            }
        }

        report
    }

    #[cfg(test)]
    pub(crate) fn recover_acl_journals_in_dir(dir: &Path) -> RecoveryReport {
        recover_acl_journals_in_dir_with_options(
            dir,
            DEFAULT_ACL_LOCK_TIMEOUT_MS,
            false,
            delete_appcontainer_profile,
        )
    }

    pub(crate) fn recover_acl_journals_with_options(reconcile_pending: bool) -> RecoveryReport {
        recover_acl_journals_in_dir_with_options(
            &default_acl_journal_dir(),
            DEFAULT_ACL_LOCK_TIMEOUT_MS,
            reconcile_pending,
            delete_appcontainer_profile,
        )
    }

    pub(crate) fn recover_stale_acl_journals_best_effort() {
        let _ = recover_acl_journals_in_dir_with_options(
            &default_acl_journal_dir(),
            0,
            false,
            delete_appcontainer_profile,
        );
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

    #[cfg(test)]
    pub(crate) type BeforeCreateHook<'a> = &'a mut dyn FnMut(&Path);

    #[cfg(test)]
    pub(crate) type PersistJournalHook = Box<dyn FnMut(&AclJournalEntry) -> Result<(), String>>;

    #[cfg(test)]
    pub(crate) type AfterCreatePlaceholderHook = Box<dyn FnMut(&Path)>;

    #[cfg(test)]
    pub(crate) type AfterRollbackHandleDropHook = Box<dyn FnMut(&Path, bool)>;

    pub(crate) struct SavedDacl {
        pub(crate) path: PathBuf,
        pub(crate) was_protected: bool,
        pub(crate) acl_words: Vec<u32>,
    }

    enum AppliedAclOp {
        Granted(PathBuf),
        Protected(SavedDacl),
    }

    struct HeldPlaceholder {
        path: PathBuf,
        identity: DirIdentity,
        handle: SafeHandle,
    }

    pub(crate) struct AclGuard {
        profile: AppContainerProfile,
        applied_ops: Vec<AppliedAclOp>,
        seen_granted: HashSet<String>,
        seen_protected: HashSet<String>,
        created_placeholders: Vec<JournalPlaceholder>,
        held_placeholder_handles: Vec<HeldPlaceholder>,
        journal_path: Option<PathBuf>,
        journal_entry: AclJournalEntry,
        ac_temp: TempDirGuard,
        cleaned_up: bool,
        #[cfg(test)]
        on_persist_journal: Option<PersistJournalHook>,
        #[cfg(test)]
        on_after_create_placeholder: Option<AfterCreatePlaceholderHook>,
        #[cfg(test)]
        on_after_rollback_handle_drop: Option<AfterRollbackHandleDropHook>,
    }

    impl AclGuard {
        pub(crate) fn new(profile: AppContainerProfile) -> Result<Self, String> {
            Self::new_in_journal_dir(profile, &default_acl_journal_dir())
        }

        pub(crate) fn new_in_journal_dir(
            profile: AppContainerProfile,
            journal_dir: &Path,
        ) -> Result<Self, String> {
            let ac_temp = TempDirGuard::create("codex-ac-tmp")?;
            let sid_str = sid_to_string(profile.sid())?;
            let seq = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let journal_path =
                journal_dir.join(format!("run-{}-{seq}.json", std::process::id()));
            let journal_entry = AclJournalEntry {
                pid: std::process::id(),
                pid_creation_time: current_process_creation_time(),
                sid: sid_str,
                profile_name: profile.name().to_string(),
                created_by_us: profile.created_by_us(),
                granted_roots: Vec::new(),
                protected_paths: Vec::new(),
                created_placeholders: Vec::new(),
            };
            let mut guard = Self {
                profile,
                applied_ops: Vec::new(),
                seen_granted: HashSet::new(),
                seen_protected: HashSet::new(),
                created_placeholders: Vec::new(),
                held_placeholder_handles: Vec::new(),
                journal_path: Some(journal_path),
                journal_entry,
                ac_temp,
                cleaned_up: false,
                #[cfg(test)]
                on_persist_journal: None,
                #[cfg(test)]
                on_after_create_placeholder: None,
                #[cfg(test)]
                on_after_rollback_handle_drop: None,
            };
            // Fail closed BEFORE any DACL mutation if the journal cannot be written atomically.
            guard.persist_journal()?;
            let temp_path = guard.ac_temp.path().to_path_buf();
            guard.grant_rw(&temp_path)?;
            Ok(guard)
        }

        #[cfg(test)]
        pub(crate) fn journal_path(&self) -> Option<&Path> {
            self.journal_path.as_deref()
        }

        #[cfg(test)]
        pub(crate) fn set_journal_path(&mut self, path: PathBuf) {
            self.journal_path = Some(path);
        }

        #[cfg(test)]
        pub(crate) fn set_on_persist_journal(&mut self, hook: Option<PersistJournalHook>) {
            self.on_persist_journal = hook;
        }

        #[cfg(test)]
        pub(crate) fn set_on_after_create_placeholder(
            &mut self,
            hook: Option<AfterCreatePlaceholderHook>,
        ) {
            self.on_after_create_placeholder = hook;
        }

        #[cfg(test)]
        pub(crate) fn set_on_after_rollback_handle_drop(
            &mut self,
            hook: Option<AfterRollbackHandleDropHook>,
        ) {
            self.on_after_rollback_handle_drop = hook;
        }

        #[cfg(test)]
        pub(crate) fn profile_mut(&mut self) -> &mut AppContainerProfile {
            &mut self.profile
        }

        fn sid(&self) -> PSID {
            self.profile.sid()
        }

        fn temp_dir(&self) -> &Path {
            self.ac_temp.path()
        }

        fn child_temp_and_localappdata(&self) -> (PathBuf, Option<PathBuf>) {
            if let Some(ac_folder) = self
                .profile
                .api
                .get_appcontainer_folder_path(&self.journal_entry.sid)
            {
                let ac_pkg_temp = ac_folder.join("Temp");
                let _ = fs::create_dir_all(&ac_pkg_temp);
                let real_local_appdata = ac_folder
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::parent)
                    .map(Path::to_path_buf);
                if ac_pkg_temp.is_dir() {
                    return (ac_pkg_temp, real_local_appdata);
                }
            }
            (self.temp_dir().to_path_buf(), None)
        }

        fn persist_journal(&mut self) -> Result<(), String> {
            #[cfg(test)]
            if let Some(ref mut hook) = self.on_persist_journal {
                hook(&self.journal_entry)?;
            }
            let jp = self
                .journal_path
                .as_ref()
                .ok_or_else(|| "ACL journal path is missing".to_string())?;
            write_journal_atomic(jp, &self.journal_entry.to_json())
        }

        fn track_granted(&mut self, path: &Path) -> Result<(), String> {
            let key = normalize_path_key(path);
            if !self.seen_granted.contains(&key) {
                self.journal_entry.granted_roots.push(path.to_path_buf());
                if let Err(err) = self.persist_journal() {
                    self.journal_entry.granted_roots.pop();
                    return Err(err);
                }
                self.seen_granted.insert(key);
                self.applied_ops
                    .push(AppliedAclOp::Granted(path.to_path_buf()));
            }
            Ok(())
        }

        fn held_placeholder_raw_handle(&self, path: &Path) -> Option<HANDLE> {
            let key = normalize_path_key(path);
            self.held_placeholder_handles
                .iter()
                .find(|hp| normalize_path_key(&hp.path) == key)
                .map(|hp| hp.handle.raw())
        }

        /// V7 + V8 + V9 + V1 + V4 + T1: Inside `CrossProcessAclLock`, ensure a missing
        /// `--read-only-path` directory chain exists under granted writable roots via ONE atomic
        /// NT kernel syscall per segment (`NtCreateFile` with `FILE_CREATE` +
        /// `FILE_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_OPEN_REPARSE_POINT |
        /// FILE_SYNCHRONOUS_IO_NONALERT`, `OBJ_CASE_INSENSITIVE` with NO `OBJ_INHERIT`, and
        /// `ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE` excluding `FILE_SHARE_DELETE`):
        ///
        /// - Eliminates V7 (zero create-then-reopen window, zero identity-less path rollback).
        /// - Eliminates V8 (zero staging dir / handle drop / MoveFileExW source substitution;
        ///   the exclusive handle is held for the entire lifetime of `AclGuard`, blocking external
        ///   `rename`, `rmdir`, and `CreateFileW(DELETE)` with `ERROR_SHARING_VIOLATION`).
        /// - Eliminates V9 (even a hard `TerminateProcess` 1 cycle after `NtCreateFile` causes NT
        ///   kernel to delete the empty directory automatically on handle close).
        /// - On `STATUS_OBJECT_NAME_COLLISION`, opens the pre-existing entry without following
        ///   reparse points, fails closed on any symlink/junction/non-directory or root escape,
        ///   and does NOT take delete ownership.
        pub(crate) fn ensure_placeholder_dir(
            &mut self,
            target: &Path,
            granted_roots: &[PathBuf],
        ) -> Result<PathBuf, String> {
            self.ensure_placeholder_dir_inner(target, granted_roots, None)
        }

        #[cfg(test)]
        pub(crate) fn ensure_placeholder_dir_with_hook(
            &mut self,
            target: &Path,
            granted_roots: &[PathBuf],
            on_before_create: Option<BeforeCreateHook<'_>>,
        ) -> Result<PathBuf, String> {
            self.ensure_placeholder_dir_inner(target, granted_roots, on_before_create)
        }

        fn ensure_placeholder_dir_inner(
            &mut self,
            target: &Path,
            granted_roots: &[PathBuf],
            mut on_before_create: Option<&mut dyn FnMut(&Path)>,
        ) -> Result<PathBuf, String> {
            // Re-validate existence and symlink/reparse containment under the cross-process lock
            // to prevent TOCTOU races while waiting on the mutex.
            match fs::symlink_metadata(target) {
                Ok(meta) => {
                    let canon = canonicalize_clean(target).map_err(|e| {
                        format!(
                            "--read-only-path '{}' is a broken or unreadable path: {e}",
                            target.display()
                        )
                    })?;
                    if is_reparse_point_meta(&meta) && !is_same_or_under(&canon, granted_roots) {
                        return Err(format!(
                            "--read-only-path '{}' resolves via symlink/reparse point to '{}' outside granted roots",
                            target.display(),
                            canon.display()
                        ));
                    }
                    if !is_same_or_under(&canon, granted_roots) {
                        return Err(format!(
                            "--read-only-path '{}' resolves to '{}' outside granted roots",
                            target.display(),
                            canon.display()
                        ));
                    }
                    verify_existing_chain_no_reparse_escape(target, granted_roots, target)?;
                    return Ok(canon);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "failed to inspect --read-only-path '{}': {e}",
                        target.display()
                    ));
                }
            }

            let lexical = normalize_lexical_path(target);
            let mut missing_tail: Vec<OsString> = Vec::new();
            let mut cursor = lexical.clone();
            let existing_ancestor = loop {
                match fs::symlink_metadata(&cursor) {
                    Ok(meta) => {
                        if is_reparse_point_meta(&meta) {
                            let target_canon = canonicalize_clean(&cursor).map_err(|err| {
                                format!(
                                    "--read-only-path '{}' traverses broken or unreadable symlink/reparse point '{}': {err}",
                                    target.display(),
                                    cursor.display()
                                )
                            })?;
                            if !is_same_or_under(&target_canon, granted_roots) {
                                return Err(format!(
                                    "--read-only-path '{}' traverses symlink/reparse point '{}' resolving to '{}' outside all granted roots",
                                    target.display(),
                                    cursor.display(),
                                    target_canon.display()
                                ));
                            }
                            if !target_canon.is_dir() {
                                return Err(format!(
                                    "--read-only-path '{}' has non-directory existing ancestor '{}'",
                                    target.display(),
                                    cursor.display()
                                ));
                            }
                        } else if !meta.is_dir() {
                            return Err(format!(
                                "--read-only-path '{}' has non-directory existing ancestor '{}'",
                                target.display(),
                                cursor.display()
                            ));
                        }
                        break cursor;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        let Some(name) = cursor.file_name().map(OsStr::to_os_string) else {
                            return Err(format!(
                                "--read-only-path '{}' has no existing ancestor directory",
                                target.display()
                            ));
                        };
                        missing_tail.push(name);
                        if !cursor.pop() {
                            return Err(format!(
                                "--read-only-path '{}' has no existing ancestor directory",
                                target.display()
                            ));
                        }
                    }
                    Err(err) => {
                        return Err(format!(
                            "failed to inspect ancestor '{}' for --read-only-path '{}': {err}",
                            cursor.display(),
                            target.display()
                        ));
                    }
                }
            };

            let canon_anc = canonicalize_clean(&existing_ancestor)?;
            if !is_same_or_under(&canon_anc, granted_roots) {
                return Err(format!(
                    "--read-only-path '{}' has existing ancestor '{}' resolving to '{}' outside granted roots",
                    target.display(),
                    existing_ancestor.display(),
                    canon_anc.display()
                ));
            }
            verify_existing_chain_no_reparse_escape(&existing_ancestor, granted_roots, target)?;

            // Open the verified non-reparse ancestor handle as RootDirectory for NtCreateFile.
            let ancestor_handle = open_existing_dir_handle_no_reparse(&canon_anc).map_err(|e| {
                format!(
                    "failed to open existing ancestor '{}' for --read-only-path '{}': {e}",
                    canon_anc.display(),
                    target.display()
                )
            })?;
            let mut existing_parent_handles: Vec<SafeHandle> = vec![ancestor_handle];
            let mut parent_h: HANDLE = existing_parent_handles[0].raw();

            let mut cur = canon_anc;
            for part in missing_tail.into_iter().rev() {
                cur.push(&part);
                if !is_same_or_under(&cur, granted_roots) {
                    return Err(format!(
                        "--read-only-path placeholder '{}' escapes granted roots",
                        cur.display()
                    ));
                }

                // R8-2 / V9: Persist write-ahead `pending_create` intent BEFORE `NtCreateFile`
                // so a non-empty pre-identity placeholder cannot survive a hard kill without
                // durable journal ownership on disk.
                let mut pending = JournalPlaceholder {
                    path: cur.clone(),
                    staging_path: None,
                    identity: None,
                    pending_create: true,
                    unconfirmed_post_drop: false,
                };
                self.journal_entry
                    .created_placeholders
                    .push(pending.clone());
                if let Err(persist_err) = self.persist_journal() {
                    self.journal_entry.created_placeholders.pop();
                    return Err(persist_err);
                }

                if let Some(ref mut hook) = on_before_create {
                    hook(&cur);
                }

                match nt_create_dir_delete_on_close(parent_h, &part) {
                    Ok(Some(seg_h)) => {
                        #[cfg(test)]
                        if let Some(ref mut after_create_hook) = self.on_after_create_placeholder {
                            after_create_hook(&cur);
                        }

                        // Query verified NTFS DirIdentity directly on the newly created handle.
                        let seg_id = match query_dir_identity_from_handle(seg_h.raw(), &cur) {
                            Ok(id) => id,
                            Err(id_err) => {
                                let disp_ok = set_handle_delete_disposition(seg_h.raw(), true).is_ok();
                                drop(seg_h);
                                #[cfg(test)]
                                if let Some(ref mut after_drop_hook) =
                                    self.on_after_rollback_handle_drop
                                {
                                    after_drop_hook(&cur, disp_ok);
                                }
                                if disp_ok
                                    && matches!(
                                        fs::symlink_metadata(&cur),
                                        Err(ref e) if e.kind() == io::ErrorKind::NotFound
                                    )
                                {
                                    self.journal_entry.created_placeholders.pop();
                                    let _ = self.persist_journal();
                                    return Err(format!(
                                        "failed to query filesystem identity of created placeholder '{}': {id_err}",
                                        cur.display()
                                    ));
                                }
                                if !disp_ok {
                                    pending.unconfirmed_post_drop = true;
                                }
                                if let Some(last) =
                                    self.journal_entry.created_placeholders.last_mut()
                                {
                                    *last = pending.clone();
                                }
                                self.created_placeholders.push(pending);
                                let _ = self.persist_journal();
                                return Err(format!(
                                    "failed to query filesystem identity of created placeholder '{}': {id_err}; delete-on-close removal could not be confirmed (retained in ACL journal)",
                                    cur.display()
                                ));
                            }
                        };

                        let mut placeholder = JournalPlaceholder {
                            path: cur.clone(),
                            staging_path: None,
                            identity: Some(seg_id),
                            pending_create: false,
                            unconfirmed_post_drop: false,
                        };
                        if let Some(last) = self.journal_entry.created_placeholders.last_mut() {
                            *last = placeholder.clone();
                        } else {
                            self.journal_entry
                                .created_placeholders
                                .push(placeholder.clone());
                        }
                        if let Err(persist_err) = self.persist_journal() {
                            // R8-1 / R9-2 / V8: Confirm emptiness / delete disposition while STILL
                            // holding exclusive `seg_h`, then drop `seg_h`. Whenever `!disp_ok`,
                            // dropping `seg_h` leaves the directory unpinned by an exclusive handle,
                            // so UNCONDITIONALLY mark `unconfirmed_post_drop = true` (even if the
                            // immediate probe sees `Matched`, as it can be renamed right after!).
                            let disp_ok = set_handle_delete_disposition(seg_h.raw(), true).is_ok();
                            drop(seg_h);
                            #[cfg(test)]
                            if let Some(ref mut after_drop_hook) =
                                self.on_after_rollback_handle_drop
                            {
                                after_drop_hook(&cur, disp_ok);
                            }
                            if !disp_ok {
                                placeholder.unconfirmed_post_drop = true;
                                if let Some(last) =
                                    self.journal_entry.created_placeholders.last_mut()
                                {
                                    *last = placeholder.clone();
                                }
                            }
                            match open_verified_placeholder_handle_exclusive(
                                &cur,
                                &seg_id,
                                FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                            ) {
                                Ok(VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced)
                                    if disp_ok =>
                                {
                                    // Delete-pending was confirmed while we held exclusive `seg_h`,
                                    // proving `seg_id` was destroyed on close.
                                    self.journal_entry.created_placeholders.pop();
                                    let _ = self.persist_journal();
                                    return Err(persist_err);
                                }
                                Ok(VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced) => {
                                    self.created_placeholders.push(placeholder);
                                    let _ = self.persist_journal();
                                    return Err(format!(
                                        "{persist_err}; delete-on-close removal of placeholder '{}' could not be confirmed (retained in ACL journal)",
                                        cur.display()
                                    ));
                                }
                                Ok(VerifiedDirHandle::Matched(leftover_handle)) => {
                                    drop(leftover_handle);
                                    self.created_placeholders.push(placeholder);
                                    let _ = self.persist_journal();
                                    return Err(format!(
                                        "{persist_err}; delete-on-close did not remove placeholder '{}' (retained in ACL journal)",
                                        cur.display()
                                    ));
                                }
                                Err(check_err) => {
                                    self.created_placeholders.push(placeholder);
                                    let _ = self.persist_journal();
                                    return Err(format!(
                                        "{persist_err}; failed to confirm delete-on-close removal of '{}': {check_err}",
                                        cur.display()
                                    ));
                                }
                            }
                        }

                        let next_parent_h = seg_h.raw();
                        self.held_placeholder_handles.push(HeldPlaceholder {
                            path: cur.clone(),
                            identity: seg_id,
                            handle: seg_h,
                        });
                        self.created_placeholders.push(placeholder);
                        parent_h = next_parent_h;
                    }
                    Ok(None) => {
                        // STATUS_OBJECT_NAME_COLLISION: entry already exists! Release our
                        // write-ahead pending record BEFORE validating the external entry so we
                        // never hold pending ownership of a pre-existing external path.
                        self.journal_entry.created_placeholders.pop();
                        self.persist_journal()?;

                        // Open without following reparse points, fail closed on
                        // symlink/junction/non-dir or escape outside granted roots, and do NOT
                        // take delete ownership.
                        let existing_h =
                            open_existing_dir_handle_no_reparse(&cur).map_err(|e| {
                                format!(
                                    "existing path '{}' for --read-only-path is not a valid non-reparse directory: {e}",
                                    cur.display()
                                )
                            })?;
                        let canon = canonicalize_clean(&cur).map_err(|ce| {
                            format!(
                                "existing path '{}' for --read-only-path is broken or unreadable: {ce}",
                                cur.display()
                            )
                        })?;
                        if !is_same_or_under(&canon, granted_roots) {
                            return Err(format!(
                                "existing path '{}' resolves to '{}' outside granted roots",
                                cur.display(),
                                canon.display()
                            ));
                        }
                        parent_h = existing_h.raw();
                        existing_parent_handles.push(existing_h);
                    }
                    Err(create_err) => {
                        self.journal_entry.created_placeholders.pop();
                        let _ = self.persist_journal();
                        return Err(format!(
                            "failed to atomically create --read-only-path placeholder directory '{}': {create_err}",
                            cur.display()
                        ));
                    }
                }
            }

            drop(existing_parent_handles);
            Ok(cur)
        }

        fn grant_ro(&mut self, path: &Path) -> Result<(), String> {
            self.track_granted(path)?;
            if let Some(handle) = self.held_placeholder_raw_handle(path) {
                apply_acl_entry_target(
                    SecurityTarget::DirHandle(handle, path),
                    self.profile.sid(),
                    GRANT_ACCESS,
                    READ_EXEC_ALLOW_MASK,
                    CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
                )
            } else {
                let inheritance = inheritance_for_path(path);
                apply_acl_entry(
                    path,
                    self.profile.sid(),
                    GRANT_ACCESS,
                    READ_EXEC_ALLOW_MASK,
                    inheritance,
                )
            }
        }

        pub(crate) fn grant_rw(&mut self, path: &Path) -> Result<(), String> {
            self.track_granted(path)?;
            if let Some(handle) = self.held_placeholder_raw_handle(path) {
                apply_acl_entry_target(
                    SecurityTarget::DirHandle(handle, path),
                    self.profile.sid(),
                    GRANT_ACCESS,
                    WRITE_ALLOW_MASK,
                    CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
                )
            } else {
                let inheritance = inheritance_for_path(path);
                apply_acl_entry(
                    path,
                    self.profile.sid(),
                    GRANT_ACCESS,
                    WRITE_ALLOW_MASK,
                    inheritance,
                )
            }
        }

        pub(crate) fn deny_write_delete(&mut self, path: &Path) -> Result<(), String> {
            // Windows AppContainer (LowBox) access checks require a matching ALLOW ACE for
            // TokenAppContainerSid and do not honor Package-SID ACCESS_DENIED_ACE overrides
            // against inherited ALLOW ACEs. Instead, protect the subpath's DACL (preserving all
            // host user/system ACEs) and grant ONLY read+execute to the AppContainer SID.
            let key = normalize_path_key(path);
            let record_snapshot = !self.seen_protected.contains(&key);
            let sid = self.profile.sid();
            let target = match self.held_placeholder_raw_handle(path) {
                Some(handle) => SecurityTarget::DirHandle(handle, path),
                None => SecurityTarget::Path(path),
            };
            let saved = protect_and_restrict_target(
                target,
                sid,
                Some(READ_EXEC_ALLOW_MASK),
                |was_protected, restore_words| {
                    if record_snapshot {
                        self.journal_entry.protected_paths.push(JournalProtectedPath {
                            path: path.to_path_buf(),
                            was_protected,
                            restore_acl_hex: Some(encode_u32_words_hex(restore_words)),
                        });
                        if let Err(err) = self.persist_journal() {
                            self.journal_entry.protected_paths.pop();
                            return Err(err);
                        }
                    }
                    Ok(())
                },
            )?;
            if record_snapshot {
                self.seen_protected.insert(key);
                self.applied_ops.push(AppliedAclOp::Protected(saved));
            }
            Ok(())
        }

        fn deny_all(&mut self, path: &Path) -> Result<(), String> {
            // Protect the subpath's DACL (preserving all host user/system ACEs) and strip every
            // AppContainer SID ALLOW ACE so LowBox access check denies read, write, and delete.
            let key = normalize_path_key(path);
            let record_snapshot = !self.seen_protected.contains(&key);
            let sid = self.profile.sid();
            let target = match self.held_placeholder_raw_handle(path) {
                Some(handle) => SecurityTarget::DirHandle(handle, path),
                None => SecurityTarget::Path(path),
            };
            let saved =
                protect_and_restrict_target(target, sid, None, |was_protected, restore_words| {
                    if record_snapshot {
                        self.journal_entry.protected_paths.push(JournalProtectedPath {
                            path: path.to_path_buf(),
                            was_protected,
                            restore_acl_hex: Some(encode_u32_words_hex(restore_words)),
                        });
                        if let Err(err) = self.persist_journal() {
                            self.journal_entry.protected_paths.pop();
                            return Err(err);
                        }
                    }
                    Ok(())
                })?;
            if record_snapshot {
                self.seen_protected.insert(key);
                self.applied_ops.push(AppliedAclOp::Protected(saved));
            }
            Ok(())
        }

        fn cleanup_inner(&mut self) -> Result<(), String> {
            if self.cleaned_up {
                return Ok(());
            }
            self.cleaned_up = true;

            let mut errors: Vec<String> = Vec::new();
            let mut dacl_ok = true;
            let mut placeholder_identities: HashMap<String, Option<DirIdentity>> = HashMap::new();
            for p in &self.created_placeholders {
                if p.staging_path.is_none() || p.identity.is_none() {
                    placeholder_identities.insert(normalize_path_key(&p.path), p.identity);
                }
                if let Some(ref staging) = p.staging_path {
                    if p.identity.is_none() {
                        placeholder_identities.insert(normalize_path_key(staging), None);
                    }
                }
            }

            // 1. U1a + U6 + V8 + R10-2: Undo every recorded ACL mutation (granted roots and
            //    protected subpaths) in exact reverse application order so nested RW/RO/RW regrades
            //    restore cleanly and leave 100% identical DACLs before & after. For placeholders we
            //    hold in `held_placeholder_handles`, restore DACLs directly on our held handle via
            //    `SetSecurityInfo` (no reopen needed!).
            let sid = self.profile.sid();
            let mut restored_granted_keys: HashSet<String> = HashSet::new();
            let mut restored_protected_keys: HashSet<String> = HashSet::new();
            for op in self.applied_ops.iter().rev() {
                match op {
                    AppliedAclOp::Granted(path) => {
                        let key = normalize_path_key(path);
                        if let Some(held_h) = self.held_placeholder_raw_handle(path) {
                            if let Err(err) = remove_sid_from_dacl_on_handle(held_h, path, sid) {
                                dacl_ok = false;
                                errors.push(format!(
                                    "failed to revoke AppContainer SID from '{}': {err}",
                                    path.display()
                                ));
                            } else {
                                restored_granted_keys.insert(key);
                            }
                        } else if let Some(&expected_id) = placeholder_identities.get(&key) {
                            let Some(id) = expected_id else {
                                continue;
                            };
                            match open_verified_placeholder_handle_for_dacl(
                                path,
                                &id,
                                VERIFIED_DACL_RESTORE_ACCESS,
                            ) {
                                Ok(VerifiedDirHandle::Matched(handle)) => {
                                    if let Err(err) =
                                        remove_sid_from_dacl_on_handle(handle.raw(), path, sid)
                                    {
                                        dacl_ok = false;
                                        errors.push(format!(
                                            "failed to revoke AppContainer SID from '{}': {err}",
                                            path.display()
                                        ));
                                    } else {
                                        restored_granted_keys.insert(key);
                                    }
                                }
                                Ok(VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced) => {
                                    match lookup_object_by_file_id(
                                        path,
                                        &id,
                                        VERIFIED_DACL_RESTORE_ACCESS,
                                    ) {
                                        Ok(FileIdLookup::Alive(moved_handle)) => {
                                            if let Err(err) = remove_sid_from_dacl_on_handle(
                                                moved_handle.raw(),
                                                path,
                                                sid,
                                            ) {
                                                dacl_ok = false;
                                                errors.push(format!(
                                                    "failed to revoke AppContainer SID from moved placeholder '{}' via FileId: {err}",
                                                    path.display()
                                                ));
                                            } else {
                                                restored_granted_keys.insert(key);
                                            }
                                        }
                                        Ok(FileIdLookup::Destroyed) => {
                                            restored_granted_keys.insert(key);
                                        }
                                        Err(err) => {
                                            dacl_ok = false;
                                            errors.push(format!(
                                                "failed to locate placeholder '{}' by FileId for SID revocation: {err}",
                                                path.display()
                                            ));
                                        }
                                    }
                                }
                                Err(err) => {
                                    dacl_ok = false;
                                    errors.push(format!(
                                        "failed to open and verify placeholder '{}' for SID revocation: {err}",
                                        path.display()
                                    ));
                                }
                            }
                        } else {
                            if !path.exists() {
                                restored_granted_keys.insert(key);
                                continue;
                            }
                            if let Err(err) = remove_sid_from_dacl(path, sid) {
                                dacl_ok = false;
                                errors.push(format!(
                                    "failed to revoke AppContainer SID from '{}': {err}",
                                    path.display()
                                ));
                            } else {
                                restored_granted_keys.insert(key);
                            }
                        }
                    }
                    AppliedAclOp::Protected(saved) => {
                        let key = normalize_path_key(&saved.path);
                        if let Some(held_h) = self.held_placeholder_raw_handle(&saved.path) {
                            if let Err(err) = restore_saved_dacl_on_handle(held_h, saved) {
                                dacl_ok = false;
                                errors.push(format!(
                                    "failed to restore protected DACL on '{}': {err}",
                                    saved.path.display()
                                ));
                            } else {
                                restored_protected_keys.insert(key);
                            }
                        } else if let Some(&expected_id) = placeholder_identities.get(&key) {
                            let Some(id) = expected_id else {
                                continue;
                            };
                            match restore_verified_placeholder_dacl_by_handle(saved, &id, None) {
                                Ok(true) => {
                                    restored_protected_keys.insert(key);
                                }
                                Ok(false) => {
                                    match lookup_object_by_file_id(
                                        &saved.path,
                                        &id,
                                        VERIFIED_DACL_RESTORE_ACCESS,
                                    ) {
                                        Ok(FileIdLookup::Alive(moved_handle)) => {
                                            if let Err(err) = restore_saved_dacl_on_handle(
                                                moved_handle.raw(),
                                                saved,
                                            ) {
                                                dacl_ok = false;
                                                errors.push(format!(
                                                    "failed to restore protected DACL on moved placeholder '{}' via FileId: {err}",
                                                    saved.path.display()
                                                ));
                                            } else {
                                                restored_protected_keys.insert(key);
                                            }
                                        }
                                        Ok(FileIdLookup::Destroyed) => {
                                            restored_protected_keys.insert(key);
                                        }
                                        Err(err) => {
                                            dacl_ok = false;
                                            errors.push(format!(
                                                "failed to locate protected placeholder '{}' by FileId for DACL restore: {err}",
                                                saved.path.display()
                                            ));
                                        }
                                    }
                                }
                                Err(err) => {
                                    dacl_ok = false;
                                    errors.push(format!(
                                        "failed to restore protected DACL on '{}': {err}",
                                        saved.path.display()
                                    ));
                                }
                            }
                        } else {
                            if !saved.path.exists() {
                                restored_protected_keys.insert(key);
                                continue;
                            }
                            if let Err(err) = restore_saved_dacl(saved) {
                                dacl_ok = false;
                                errors.push(format!(
                                    "failed to restore protected DACL on '{}': {err}",
                                    saved.path.display()
                                ));
                            } else {
                                restored_protected_keys.insert(key);
                            }
                        }
                    }
                }
            }

            // 2. V7 + V8 + V9 + V10 + T1: Drop held FILE_DELETE_ON_CLOSE placeholder handles in
            //    reverse order (deepest-first!) while STILL holding CrossProcessAclLock, and
            //    verify removal on every non-`allow_non_empty` placeholder. Any leftover or
            //    delayed deletion (e.g. external read handle or unexpected file) retains journal
            //    ownership and returns a retryable cleanup error.
            let mut held_handles = std::mem::take(&mut self.held_placeholder_handles);
            let mut remaining_placeholders: Vec<JournalPlaceholder> = Vec::new();
            let mut completed_placeholder_keys: HashSet<String> = HashSet::new();
            for placeholder in self.created_placeholders.iter().rev() {
                let key = normalize_path_key(&placeholder.path);
                let allow_non_empty = placeholder.staging_path.is_none()
                    && !self.seen_protected.is_empty()
                    && !self.seen_protected.contains(&key);

                if let Some(pos) = held_handles
                    .iter()
                    .rposition(|hp| normalize_path_key(&hp.path) == key)
                {
                    let held = held_handles.remove(pos);
                    match set_delete_disposition_on_handle(
                        held.handle.raw(),
                        &held.path,
                        allow_non_empty,
                    ) {
                        Ok(VerifiedDeleteOutcome::Deleted) => {
                            drop(held.handle);
                            match open_verified_placeholder_handle_exclusive(
                                &held.path,
                                &held.identity,
                                FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                            ) {
                                Ok(VerifiedDirHandle::NotFound | VerifiedDirHandle::Replaced) => {
                                    completed_placeholder_keys.insert(key);
                                }
                                Ok(VerifiedDirHandle::Matched(leftover)) => {
                                    drop(leftover);
                                    errors.push(format!(
                                        "placeholder directory '{}' still exists with matching identity after FILE_DELETE_ON_CLOSE handle drop",
                                        held.path.display()
                                    ));
                                    remaining_placeholders.push(placeholder.clone());
                                }
                                Err(check_err) => {
                                    errors.push(format!(
                                        "failed to confirm deletion of placeholder directory '{}' after handle drop: {check_err}",
                                        held.path.display()
                                    ));
                                    remaining_placeholders.push(placeholder.clone());
                                }
                            }
                        }
                        Ok(VerifiedDeleteOutcome::NotEmptyPreserved) => {
                            // Intermediate parent legitimately has sibling child files; dropping
                            // `held.handle` leaves the non-empty directory intact cleanly.
                            drop(held.handle);
                        }
                        Ok(VerifiedDeleteOutcome::NotFound | VerifiedDeleteOutcome::Replaced) => {
                            drop(held.handle);
                            completed_placeholder_keys.insert(key);
                        }
                        Err(err) => {
                            drop(held.handle);
                            #[cfg(test)]
                            if let Some(ref mut after_drop_hook) =
                                self.on_after_rollback_handle_drop
                            {
                                after_drop_hook(&held.path, false);
                            }
                            // R9-2: `set_delete_disposition_on_handle` failed (`disp_ok == false`)
                            // and the exclusive handle was dropped — UNCONDITIONALLY mark
                            // `unconfirmed_post_drop = true` even if the directory still matches
                            // right now, since it is no longer pinned against post-probe rename!
                            let mut retained = placeholder.clone();
                            retained.unconfirmed_post_drop = true;
                            errors.push(err);
                            remaining_placeholders.push(retained);
                        }
                    }
                } else {
                    match cleanup_placeholder_entry(placeholder, allow_non_empty, false) {
                        Ok(
                            VerifiedDeleteOutcome::Deleted
                            | VerifiedDeleteOutcome::NotFound
                            | VerifiedDeleteOutcome::Replaced,
                        ) => {
                            completed_placeholder_keys.insert(key);
                            if let Some(ref staging) = placeholder.staging_path {
                                completed_placeholder_keys.insert(normalize_path_key(staging));
                            }
                        }
                        Ok(VerifiedDeleteOutcome::NotEmptyPreserved) => {}
                        Err(err) => {
                            errors.push(err);
                            remaining_placeholders.push(placeholder.clone());
                        }
                    }
                }
            }
            // Defensive: ensure any remaining held handles drop deepest-first.
            for held in held_handles.into_iter().rev() {
                drop(held.handle);
            }
            remaining_placeholders.reverse();
            let placeholders_ok = remaining_placeholders.is_empty();

            // 3. Explicitly delete newly created AppContainer profile and preserve exact error.
            let profile_ok = match self.profile.delete_if_created_by_us() {
                Ok(()) => true,
                Err(err) => {
                    errors.push(format!(
                        "failed to delete AppContainer profile '{}': {err}",
                        self.profile.name()
                    ));
                    false
                }
            };

            // 4. Finalize recovery journal, preserving any deletion or rewrite error and
            //    retaining any un-restored DACL snapshots (R10-2).
            self.journal_entry.granted_roots.retain(|p| {
                let k = normalize_path_key(p);
                !restored_granted_keys.contains(&k) && !completed_placeholder_keys.contains(&k)
            });
            self.journal_entry.protected_paths.retain(|pp| {
                let k = normalize_path_key(&pp.path);
                !restored_protected_keys.contains(&k) && !completed_placeholder_keys.contains(&k)
            });
            self.journal_entry.created_placeholders = remaining_placeholders;
            let finalize_dacl_ok = dacl_ok
                && self.journal_entry.granted_roots.is_empty()
                && self.journal_entry.protected_paths.is_empty();
            if let Err(err) = finalize_journal_after_cleanup(
                self.journal_path.as_deref(),
                &mut self.journal_entry,
                finalize_dacl_ok,
                placeholders_ok,
                profile_ok,
            ) {
                errors.push(err);
            }

            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("; "))
            }
        }

        pub(crate) fn finish(mut self) -> Result<(), String> {
            self.cleanup_inner()
        }
    }

    impl Drop for AclGuard {
        fn drop(&mut self) {
            if !self.cleaned_up {
                let _ = self.cleanup_inner();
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

    fn canonical_path_depth(path: &Path) -> usize {
        let key = normalize_path_key(path);
        if key.is_empty() {
            return 0;
        }
        Path::new(&key).components().count()
    }

    fn normalize_lexical_path(path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::Prefix(p) => out.push(p.as_os_str()),
                Component::RootDir => out.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                        out.pop();
                    }
                }
                Component::Normal(part) => out.push(part),
            }
        }
        out
    }

    fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{stripped}"));
        }
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
        path
    }

    fn is_reparse_point_meta(meta: &fs::Metadata) -> bool {
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    fn canonicalize_clean(path: &Path) -> Result<PathBuf, String> {
        fs::canonicalize(path)
            .map(strip_verbatim_prefix)
            .map_err(|e| format!("failed to canonicalize '{}': {e}", path.display()))
    }

    fn resolve_abs_path(path: &Path, base: &Path) -> PathBuf {
        let joined = if path.is_absolute() {
            path.to_path_buf()
        } else {
            base.join(path)
        };
        if let Ok(canon) = fs::canonicalize(&joined) {
            return strip_verbatim_prefix(canon);
        }
        normalize_lexical_path(&joined)
    }

    /// Walk `existing_path` top-down from its root. Once any prefix resolves inside
    /// `granted_roots`, every subsequent component must also resolve inside `granted_roots`
    /// (preventing symlink/reparse escapes out of granted roots, broken symlinks, or
    /// escape-and-return reparse chains).
    fn verify_existing_chain_no_reparse_escape(
        existing_path: &Path,
        granted_roots: &[PathBuf],
        raw_display: &Path,
    ) -> Result<(), String> {
        let mut inside_granted = false;
        let mut prefix = PathBuf::new();
        for comp in existing_path.components() {
            prefix.push(comp.as_os_str());
            if matches!(comp, Component::Prefix(_) | Component::RootDir) {
                continue;
            }
            let meta = fs::symlink_metadata(&prefix).map_err(|e| {
                format!(
                    "failed to inspect ancestor '{}' for --read-only-path '{}': {e}",
                    prefix.display(),
                    raw_display.display()
                )
            })?;
            let canon = canonicalize_clean(&prefix).map_err(|e| {
                format!(
                    "--read-only-path '{}' traverses broken or unreadable path '{}': {e}",
                    raw_display.display(),
                    prefix.display()
                )
            })?;
            if !inside_granted {
                if is_same_or_under(&canon, granted_roots) {
                    inside_granted = true;
                }
                continue;
            }
            if !is_same_or_under(&canon, granted_roots) {
                let kind = if is_reparse_point_meta(&meta) {
                    "symlink/reparse point"
                } else {
                    "path"
                };
                return Err(format!(
                    "--read-only-path '{}' traverses {kind} '{}' resolving to '{}' outside all granted roots (cwd, --readable-root, --writable-root)",
                    raw_display.display(),
                    prefix.display(),
                    canon.display()
                ));
            }
        }
        if !inside_granted {
            return Err(format!(
                "--read-only-path '{}' resolves outside all granted roots (cwd, --readable-root, --writable-root); refusing to grant external read access",
                raw_display.display()
            ));
        }
        Ok(())
    }

    fn resolve_and_validate_read_only_path(
        raw_path: &Path,
        resolved_cwd: &Path,
        granted_roots: &[PathBuf],
    ) -> Result<PathBuf, String> {
        let joined = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            resolved_cwd.join(raw_path)
        };
        let lexical = normalize_lexical_path(&joined);

        match fs::symlink_metadata(&lexical) {
            Ok(meta) => {
                let canon = canonicalize_clean(&lexical).map_err(|e| {
                    if is_reparse_point_meta(&meta) {
                        format!(
                            "--read-only-path '{}' is a broken or unreadable symlink/reparse point: {e}",
                            raw_path.display()
                        )
                    } else {
                        format!(
                            "failed to resolve --read-only-path '{}': {e}",
                            raw_path.display()
                        )
                    }
                })?;
                if !is_same_or_under(&canon, granted_roots) {
                    return Err(format!(
                        "--read-only-path '{}' resolves to '{}' which is outside all granted roots (cwd, --readable-root, --writable-root); refusing to grant external read access",
                        raw_path.display(),
                        canon.display()
                    ));
                }
                verify_existing_chain_no_reparse_escape(&lexical, granted_roots, raw_path)?;
                Ok(canon)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Nonexistent path: locate deepest existing ancestor, verify it is a directory
                // with no symlink/reparse escape outside granted roots, then reconstruct canonical path.
                let mut missing_tail: Vec<OsString> = Vec::new();
                let mut cursor = lexical.clone();
                let existing_ancestor = loop {
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) => {
                            if is_reparse_point_meta(&meta) {
                                let target_canon = canonicalize_clean(&cursor).map_err(|err| {
                                    format!(
                                        "--read-only-path '{}' traverses broken or unreadable symlink/reparse point '{}': {err}",
                                        raw_path.display(),
                                        cursor.display()
                                    )
                                })?;
                                if !is_same_or_under(&target_canon, granted_roots) {
                                    return Err(format!(
                                        "--read-only-path '{}' traverses symlink/reparse point '{}' resolving to '{}' outside all granted roots (cwd, --readable-root, --writable-root); refusing to grant external read access",
                                        raw_path.display(),
                                        cursor.display(),
                                        target_canon.display()
                                    ));
                                }
                                if !target_canon.is_dir() {
                                    return Err(format!(
                                        "--read-only-path '{}' has non-directory existing ancestor '{}'",
                                        raw_path.display(),
                                        cursor.display()
                                    ));
                                }
                            } else if !meta.is_dir() {
                                return Err(format!(
                                    "--read-only-path '{}' has non-directory existing ancestor '{}'",
                                    raw_path.display(),
                                    cursor.display()
                                ));
                            }
                            break cursor;
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            let Some(name) = cursor.file_name().map(OsStr::to_os_string) else {
                                return Err(format!(
                                    "--read-only-path '{}' has no existing ancestor directory",
                                    raw_path.display()
                                ));
                            };
                            missing_tail.push(name);
                            if !cursor.pop() {
                                return Err(format!(
                                    "--read-only-path '{}' has no existing ancestor directory",
                                    raw_path.display()
                                ));
                            }
                        }
                        Err(err) => {
                            return Err(format!(
                                "failed to inspect ancestor '{}' for --read-only-path '{}': {err}",
                                cursor.display(),
                                raw_path.display()
                            ));
                        }
                    }
                };

                let canon_anc = canonicalize_clean(&existing_ancestor).map_err(|err| {
                    format!(
                        "--read-only-path '{}' has broken or unreadable ancestor '{}': {err}",
                        raw_path.display(),
                        existing_ancestor.display()
                    )
                })?;
                if !is_same_or_under(&canon_anc, granted_roots) {
                    return Err(format!(
                        "--read-only-path '{}' resolves to '{}' which is outside all granted roots (cwd, --readable-root, --writable-root); refusing to grant external read access",
                        raw_path.display(),
                        canon_anc.display()
                    ));
                }
                verify_existing_chain_no_reparse_escape(
                    &existing_ancestor,
                    granted_roots,
                    raw_path,
                )?;

                let mut resolved = canon_anc;
                for part in missing_tail.into_iter().rev() {
                    resolved.push(part);
                }
                if !is_same_or_under(&resolved, granted_roots) {
                    return Err(format!(
                        "--read-only-path '{}' resolves to '{}' which is outside all granted roots (cwd, --readable-root, --writable-root); refusing to grant external read access",
                        raw_path.display(),
                        resolved.display()
                    ));
                }
                Ok(resolved)
            }
            Err(e) => Err(format!(
                "failed to inspect --read-only-path '{}': {e}",
                raw_path.display()
            )),
        }
    }

    fn is_same_or_under(candidate: &Path, roots: &[PathBuf]) -> bool {
        let cand_key = normalize_path_key(candidate);
        for root in roots {
            let root_key = normalize_path_key(root);
            if root_key.is_empty() {
                continue;
            }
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

    pub(crate) fn delete_appcontainer_profile(profile_name: &str) -> Result<(), String> {
        let api = UserEnvApi::load()?;
        api.delete_profile(profile_name)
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

    enum SecurityTarget<'a> {
        Path(&'a Path),
        DirHandle(HANDLE, &'a Path),
    }

    impl<'a> SecurityTarget<'a> {
        fn display_path(&self) -> &'a Path {
            match self {
                Self::Path(p) | Self::DirHandle(_, p) => p,
            }
        }
    }

    fn protect_and_restrict_target<F>(
        target: SecurityTarget<'_>,
        sid: PSID,
        allow_mask: Option<DWORD>,
        mut on_before_write: F,
    ) -> Result<SavedDacl, String>
    where
        F: FnMut(bool, &[u32]) -> Result<(), String>,
    {
        let _lock = acl_op_lock();
        let path = target.display_path();
        let mut path_w = match target {
            SecurityTarget::Path(p) => Some(to_wide_null(p)),
            SecurityTarget::DirHandle(_, _) => None,
        };
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let (get_api, get_rc) = match target {
            SecurityTarget::Path(_) => (
                "GetNamedSecurityInfoW",
                unsafe {
                    GetNamedSecurityInfoW(
                        path_w.as_ref().expect("path_w").as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        &mut old_dacl,
                        null_mut(),
                        &mut sec_desc,
                    )
                },
            ),
            SecurityTarget::DirHandle(handle, _) => (
                "GetSecurityInfo",
                unsafe {
                    GetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        &mut old_dacl,
                        null_mut(),
                        &mut sec_desc,
                    )
                },
            ),
        };
        if get_rc != ERROR_SUCCESS {
            return Err(format!(
                "{get_api}('{}') failed with Win32 error {get_rc}",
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

        // Persist journal entry fail-closed BEFORE mutating the on-disk DACL.
        on_before_write(was_protected, &restore_words)?;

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

        let mut owned_final_acl: Option<LocalMem> = None;
        let dacl_to_apply = if let Some(mask) = allow_mask {
            let inheritance = match target {
                SecurityTarget::Path(p) => inheritance_for_path(p),
                SecurityTarget::DirHandle(_, _) => CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
            };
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
            owned_final_acl = Some(LocalMem::new(final_acl));
            final_acl
        } else {
            base_acl
        };

        let (set_api, set_rc) = match target {
            SecurityTarget::Path(_) => (
                "SetNamedSecurityInfoW",
                unsafe {
                    SetNamedSecurityInfoW(
                        path_w.as_mut().expect("path_w").as_mut_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        dacl_to_apply,
                        null_mut(),
                    )
                },
            ),
            SecurityTarget::DirHandle(handle, _) => (
                "SetSecurityInfo",
                unsafe {
                    SetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        dacl_to_apply,
                        null_mut(),
                    )
                },
            ),
        };
        drop(owned_final_acl);

        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "{set_api}('{}', PROTECTED_DACL) failed with Win32 error {set_rc}",
                path.display()
            ));
        }

        Ok(SavedDacl {
            path: path.to_path_buf(),
            was_protected,
            acl_words: restore_words,
        })
    }

    #[cfg(test)]
    fn protect_and_restrict_path<F>(
        path: &Path,
        sid: PSID,
        allow_mask: Option<DWORD>,
        on_before_write: F,
    ) -> Result<SavedDacl, String>
    where
        F: FnMut(bool, &[u32]) -> Result<(), String>,
    {
        protect_and_restrict_target(SecurityTarget::Path(path), sid, allow_mask, on_before_write)
    }

    fn restore_saved_dacl_on_handle(handle: HANDLE, saved: &SavedDacl) -> Result<(), String> {
        let _lock = acl_op_lock();
        let mut acl_copy = saved.acl_words.clone();
        let sec_info = if saved.was_protected {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        let set_rc = unsafe {
            SetSecurityInfo(
                handle,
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
                "SetSecurityInfo('{}', restore) failed with Win32 error {set_rc}",
                saved.path.display()
            ));
        }
        Ok(())
    }

    fn restore_saved_dacl(saved: &SavedDacl) -> Result<(), String> {
        let _lock = acl_op_lock();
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

    fn remove_sid_from_dacl_on_handle(
        handle: HANDLE,
        path: &Path,
        sid: PSID,
    ) -> Result<(), String> {
        let _lock = acl_op_lock();
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let get_rc = unsafe {
            GetSecurityInfo(
                handle,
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
                "GetSecurityInfo('{}') failed with Win32 error {get_rc}",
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
            SetSecurityInfo(
                handle,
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
                "SetSecurityInfo('{}', remove_sid) failed with Win32 error {set_rc}",
                path.display()
            ));
        }

        Ok(())
    }

    fn remove_sid_from_dacl(path: &Path, sid: PSID) -> Result<(), String> {
        let _lock = acl_op_lock();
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

    fn apply_acl_entry_target(
        target: SecurityTarget<'_>,
        sid: PSID,
        access_mode: i32,
        access_permissions: DWORD,
        inheritance: DWORD,
    ) -> Result<(), String> {
        let _lock = acl_op_lock();
        let path = target.display_path();
        let mut path_w = match target {
            SecurityTarget::Path(p) => Some(to_wide_null(p)),
            SecurityTarget::DirHandle(_, _) => None,
        };
        let mut old_dacl: PACL = null_mut();
        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();

        let (get_api, get_rc) = match target {
            SecurityTarget::Path(_) => (
                "GetNamedSecurityInfoW",
                unsafe {
                    GetNamedSecurityInfoW(
                        path_w.as_ref().expect("path_w").as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        &mut old_dacl,
                        null_mut(),
                        &mut sec_desc,
                    )
                },
            ),
            SecurityTarget::DirHandle(handle, _) => (
                "GetSecurityInfo",
                unsafe {
                    GetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        &mut old_dacl,
                        null_mut(),
                        &mut sec_desc,
                    )
                },
            ),
        };
        if get_rc != ERROR_SUCCESS {
            return Err(format!(
                "{get_api}('{}') failed with Win32 error {get_rc}",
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

        let (set_api, set_rc) = match target {
            SecurityTarget::Path(_) => (
                "SetNamedSecurityInfoW",
                unsafe {
                    SetNamedSecurityInfoW(
                        path_w.as_mut().expect("path_w").as_mut_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        new_dacl,
                        null_mut(),
                    )
                },
            ),
            SecurityTarget::DirHandle(handle, _) => (
                "SetSecurityInfo",
                unsafe {
                    SetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        new_dacl,
                        null_mut(),
                    )
                },
            ),
        };
        if set_rc != ERROR_SUCCESS {
            return Err(format!(
                "{set_api}('{}', mode={access_mode}) failed with Win32 error {set_rc}",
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
        apply_acl_entry_target(
            SecurityTarget::Path(path),
            sid,
            access_mode,
            access_permissions,
            inheritance,
        )
    }

    fn build_unicode_environment_block_with_extras(
        ac_temp: Option<&Path>,
        local_appdata: Option<&Path>,
        remove_keys_upper: &[&str],
        extra_vars: &[(&str, &str)],
    ) -> Vec<u16> {
        let mut entries: Vec<(OsString, OsString)> = Vec::new();
        let mut has_temp = false;
        let mut has_tmp = false;
        let mut has_local_appdata = false;

        for (k, v) in env::vars_os() {
            let key_str = k.to_string_lossy();
            let key_upper = key_str.to_ascii_uppercase();
            if remove_keys_upper.iter().any(|r| *r == key_upper) {
                continue;
            }
            if let Some(temp_path) = ac_temp {
                if key_upper == "TEMP" {
                    entries.push((OsString::from("TEMP"), temp_path.as_os_str().to_os_string()));
                    has_temp = true;
                    continue;
                }
                if key_upper == "TMP" {
                    entries.push((OsString::from("TMP"), temp_path.as_os_str().to_os_string()));
                    has_tmp = true;
                    continue;
                }
            }
            if let Some(lad_path) = local_appdata {
                if key_upper == "LOCALAPPDATA" {
                    entries.push((
                        OsString::from("LOCALAPPDATA"),
                        lad_path.as_os_str().to_os_string(),
                    ));
                    has_local_appdata = true;
                    continue;
                }
            }
            entries.push((k, v));
        }

        if let Some(temp_path) = ac_temp {
            if !has_temp {
                entries.push((OsString::from("TEMP"), temp_path.as_os_str().to_os_string()));
            }
            if !has_tmp {
                entries.push((OsString::from("TMP"), temp_path.as_os_str().to_os_string()));
            }
        }
        if let Some(lad_path) = local_appdata {
            if !has_local_appdata {
                entries.push((
                    OsString::from("LOCALAPPDATA"),
                    lad_path.as_os_str().to_os_string(),
                ));
            }
        }

        for &(ek, ev) in extra_vars {
            entries.push((OsString::from(ek), OsString::from(ev)));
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

    fn build_unicode_environment_block(ac_temp: &Path, local_appdata: Option<&Path>) -> Vec<u16> {
        build_unicode_environment_block_with_extras(Some(ac_temp), local_appdata, &[], &[])
    }

    static ACTIVE_JOBS: OnceLock<Mutex<Vec<usize>>> = OnceLock::new();

    unsafe extern "system" fn console_ctrl_handler(ctrl_type: DWORD) -> BOOL {
        if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT
        {
            if let Some(mutex) = ACTIVE_JOBS.get() {
                if let Ok(jobs) = mutex.lock() {
                    for &raw_job in jobs.iter() {
                        let _ = TerminateJobObject(raw_job as HANDLE, EXIT_CODE_CTRL_C as u32);
                    }
                }
            }
            // Return TRUE so the helper unwinds cleanly and runs AclGuard::drop() +
            // AppContainerProfile::drop() instead of being abruptly terminated.
            return TRUE;
        }
        FALSE
    }

    struct ActiveJobGuard {
        raw_job: usize,
    }

    impl ActiveJobGuard {
        fn register(job: &SafeHandle) -> Self {
            let raw_job = job.raw() as usize;
            let mutex = ACTIVE_JOBS.get_or_init(|| Mutex::new(Vec::new()));
            let mut jobs = mutex.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = jobs.is_empty();
            jobs.push(raw_job);
            if was_empty {
                unsafe {
                    let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), TRUE);
                }
            }
            Self { raw_job }
        }
    }

    impl Drop for ActiveJobGuard {
        fn drop(&mut self) {
            if let Some(mutex) = ACTIVE_JOBS.get() {
                let mut jobs = mutex.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(pos) = jobs.iter().position(|&h| h == self.raw_job) {
                    jobs.swap_remove(pos);
                }
                if jobs.is_empty() {
                    unsafe {
                        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), FALSE);
                    }
                }
            }
        }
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
    ) -> Result<ChildWaitOutcome, String> {
        // Attach suspended child to the Job Object BEFORE resuming so grandchildren cannot escape.
        let assigned = unsafe { AssignProcessToJobObject(job.raw(), child_process.raw()) };
        if assigned == FALSE {
            let err = last_error_msg("AssignProcessToJobObject");
            unsafe {
                let _ = TerminateProcess(child_process.raw(), 1);
            }
            return Err(err);
        }

        let _ctrl_guard = ActiveJobGuard::register(job);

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
                Ok(ChildWaitOutcome {
                    exit_code: exit_code as i32,
                    timed_out: false,
                })
            }
            WAIT_TIMEOUT => {
                unsafe {
                    let _ = TerminateJobObject(job.raw(), EXIT_CODE_TIMEOUT as u32);
                    // Wait briefly for kernel process teardown so handles in workspace/temp are
                    // closed before AclGuard::drop() restores DACLs and removes ac_temp.
                    let _ = WaitForSingleObject(child_process.raw(), 2_000);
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
                Ok(ChildWaitOutcome {
                    exit_code: EXIT_CODE_TIMEOUT,
                    timed_out: true,
                })
            }
            other => {
                let err = last_error_msg(&format!("WaitForSingleObject returned {other}"));
                unsafe {
                    let _ = TerminateJobObject(job.raw(), 1);
                    let _ = WaitForSingleObject(child_process.raw(), 2_000);
                }
                Err(err)
            }
        }
    }

    struct ResolvedRoots {
        resolved_cwd: PathBuf,
        ro_roots: Vec<PathBuf>,
        rw_roots: Vec<PathBuf>,
        granted_roots: Vec<PathBuf>,
        read_only_paths: Vec<PathBuf>,
        deny_paths: Vec<PathBuf>,
    }

    fn resolve_and_validate_roots(config: &RunConfig) -> Result<ResolvedRoots, String> {
        let base_dir = env::current_dir().unwrap_or_else(|_| config.cwd.clone());
        let resolved_cwd = resolve_abs_path(&config.cwd, &base_dir);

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

        let mut granted_roots: Vec<PathBuf> =
            Vec::with_capacity(1 + ro_roots.len() + rw_roots.len());
        granted_roots.push(resolved_cwd.clone());
        granted_roots.extend(ro_roots.iter().cloned());
        granted_roots.extend(rw_roots.iter().cloned());

        // H2 + T1: Reject any --read-only-path outside all granted roots (cwd, --readable-root,
        // --writable-root) or traversing any symlink/reparse point escaping granted roots.
        // Nonexistent subpaths under granted roots are accepted here and materialized atomically
        // inside CrossProcessAclLock when inside a writable root.
        let mut read_only_paths = Vec::with_capacity(config.read_only_paths.len());
        for raw_path in &config.read_only_paths {
            let resolved =
                resolve_and_validate_read_only_path(raw_path, &resolved_cwd, &granted_roots)?;
            read_only_paths.push(resolved);
        }

        let deny_paths: Vec<PathBuf> = config
            .deny_paths
            .iter()
            .map(|raw_path| resolve_abs_path(raw_path, &resolved_cwd))
            .collect();

        Ok(ResolvedRoots {
            resolved_cwd,
            ro_roots,
            rw_roots,
            granted_roots,
            read_only_paths,
            deny_paths,
        })
    }

    fn collect_lock_paths(roots: &ResolvedRoots, proxy_exe_path: Option<&Path>) -> Vec<PathBuf> {
        let mut paths = Vec::with_capacity(
            1 + roots.ro_roots.len()
                + roots.rw_roots.len()
                + roots.read_only_paths.len()
                + roots.deny_paths.len()
                + usize::from(proxy_exe_path.is_some()),
        );
        paths.push(roots.resolved_cwd.clone());
        paths.extend(roots.ro_roots.iter().cloned());
        paths.extend(roots.rw_roots.iter().cloned());
        paths.extend(roots.read_only_paths.iter().cloned());
        paths.extend(roots.deny_paths.iter().cloned());
        if let Some(exe) = proxy_exe_path {
            paths.push(exe.to_path_buf());
        } else if let Ok(raw_exe) = env::current_exe() {
            let base_dir = env::current_dir().unwrap_or_else(|_| roots.resolved_cwd.clone());
            let exe_path = resolve_abs_path(&raw_exe, &base_dir);
            if is_same_or_under(&exe_path, &roots.ro_roots)
                || is_same_or_under(&exe_path, &roots.rw_roots)
            {
                paths.push(exe_path);
            }
        }
        paths
    }

    enum AppContainerError {
        /// Pre-spawn setup error; eligible for --allow-fallback if explicitly configured.
        Setup(String),
        /// Post-spawn cleanup error; child already executed, NEVER eligible for --allow-fallback.
        Cleanup(String),
    }

    impl AppContainerError {
        fn into_message(self) -> String {
            match self {
                Self::Setup(msg) | Self::Cleanup(msg) => msg,
            }
        }
    }

    fn run_appcontainer_with_stdio(config: &RunConfig, suppress_stdio: bool) -> Result<i32, String> {
        run_appcontainer_with_stdio_and_recover(config, suppress_stdio, false)
            .map_err(AppContainerError::into_message)
    }

    fn run_appcontainer_with_stdio_and_recover(
        config: &RunConfig,
        suppress_stdio: bool,
        recover_stale: bool,
    ) -> Result<i32, AppContainerError> {
        let roots = resolve_and_validate_roots(config).map_err(AppContainerError::Setup)?;
        if config.network == NetworkMode::ProxyPipe && config.proxy_pipe.is_none() {
            return Err(AppContainerError::Setup(
                "--network proxy-pipe requires --proxy-pipe <pipe_path>".into(),
            ));
        }

        let proxy_exe_path = if config.network == NetworkMode::ProxyPipe {
            let raw_exe = env::current_exe().map_err(|e| {
                AppContainerError::Setup(format!(
                    "failed to locate current executable for proxy-pipe shim: {e}"
                ))
            })?;
            let base_dir = env::current_dir().unwrap_or_else(|_| roots.resolved_cwd.clone());
            Some(resolve_abs_path(&raw_exe, &base_dir))
        } else {
            None
        };

        // Declaration order guarantees:
        // 1. child handles & job drop FIRST (all sandboxed processes terminated),
        // 2. acl_guard finishes/drops SECOND (revokes all ACEs, restores protected paths,
        //    removes placeholders created by us, deletes newly created AppContainer profile,
        //    removes/updates journal, removes ac_temp & frees SID),
        // 3. _acl_lock drops LAST (releases all cross-process Win32 named mutexes in reverse order).
        let lock_paths = collect_lock_paths(&roots, proxy_exe_path.as_deref());
        // T5: Separate cross-process mutex wait budget from child execution timeout.
        let lock_timeout_ms = effective_lock_timeout_ms(config);
        let _acl_lock = match CrossProcessAclLock::acquire_for_paths(&lock_paths, lock_timeout_ms) {
            Ok(lock) => lock,
            Err(AclLockError::Timeout(msg)) => {
                eprintln!("{}", format_json_error("sandbox_lock_timeout", &msg));
                let _ = report_status_file_or_fallback(
                    config.status_file.as_deref(),
                    EXIT_CODE_TIMEOUT,
                    true,
                    true,
                    Some(&msg),
                );
                return Ok(EXIT_CODE_TIMEOUT);
            }
            Err(AclLockError::Other(msg)) => {
                return Err(AppContainerError::Setup(msg));
            }
        };
        if _acl_lock.saw_abandoned() {
            eprintln!(
                "{}",
                format_json_error(
                    "acl_lock_abandoned",
                    "acquired abandoned cross-process ACL mutex; running stale journal recovery before DACL setup"
                )
            );
        }
        if recover_stale || _acl_lock.saw_abandoned() {
            recover_stale_acl_journals_best_effort();
        }

        let profile = AppContainerProfile::create_or_open(config.profile_name.as_deref())
            .map_err(AppContainerError::Setup)?;
        let mut acl_guard = AclGuard::new(profile).map_err(AppContainerError::Setup)?;

        // T1: Create missing --read-only-path placeholder directories inside writable roots
        // AFTER acquiring CrossProcessAclLock and BEFORE applying DACLs / launching child.
        let mut resolved_read_only_paths = Vec::with_capacity(roots.read_only_paths.len());
        for path in &roots.read_only_paths {
            if is_same_or_under(path, &roots.rw_roots) {
                let ensured = acl_guard
                    .ensure_placeholder_dir(path, &roots.granted_roots)
                    .map_err(AppContainerError::Setup)?;
                resolved_read_only_paths.push(ensured);
            } else {
                resolved_read_only_paths.push(path.clone());
            }
        }

        // U6: Apply ACL mutations in canonical path component depth-ascending order (shallowest
        // ancestor first -> deepest descendant last). At equal depth, enforce precedence:
        // ro_root < rw_root < read_only_path < deny_path. This allows a stricter descendant RW
        // root (e.g. external/nested/deep) to regrade over an ancestor RO carve-out
        // (external/nested) while an even deeper read_only_path or deny_path inside it still wins.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        enum AclRuleKind {
            RoRoot = 0,
            RwRoot = 1,
            ReadOnlyPath = 2,
            DenyPath = 3,
        }
        let mut acl_rules: Vec<((usize, AclRuleKind, String), &Path, AclRuleKind)> =
            Vec::with_capacity(
                roots.ro_roots.len()
                    + roots.rw_roots.len()
                    + resolved_read_only_paths.len()
                    + roots.deny_paths.len(),
            );
        for path in &roots.ro_roots {
            acl_rules.push((
                (
                    canonical_path_depth(path),
                    AclRuleKind::RoRoot,
                    normalize_path_key(path),
                ),
                path.as_path(),
                AclRuleKind::RoRoot,
            ));
        }
        for path in &roots.rw_roots {
            acl_rules.push((
                (
                    canonical_path_depth(path),
                    AclRuleKind::RwRoot,
                    normalize_path_key(path),
                ),
                path.as_path(),
                AclRuleKind::RwRoot,
            ));
        }
        for path in &resolved_read_only_paths {
            acl_rules.push((
                (
                    canonical_path_depth(path),
                    AclRuleKind::ReadOnlyPath,
                    normalize_path_key(path),
                ),
                path.as_path(),
                AclRuleKind::ReadOnlyPath,
            ));
        }
        for path in &roots.deny_paths {
            acl_rules.push((
                (
                    canonical_path_depth(path),
                    AclRuleKind::DenyPath,
                    normalize_path_key(path),
                ),
                path.as_path(),
                AclRuleKind::DenyPath,
            ));
        }
        acl_rules.sort_by(|a, b| a.0.cmp(&b.0));

        for (_, path, kind) in acl_rules {
            if !path.exists() {
                continue;
            }
            match kind {
                AclRuleKind::RoRoot => acl_guard
                    .grant_ro(path)
                    .map_err(AppContainerError::Setup)?,
                AclRuleKind::RwRoot => acl_guard
                    .grant_rw(path)
                    .map_err(AppContainerError::Setup)?,
                AclRuleKind::ReadOnlyPath => acl_guard
                    .deny_write_delete(path)
                    .map_err(AppContainerError::Setup)?,
                AclRuleKind::DenyPath => acl_guard
                    .deny_all(path)
                    .map_err(AppContainerError::Setup)?,
            }
        }

        struct ChildLaunchSpec {
            program: String,
            args: Vec<String>,
            max_processes: Option<u32>,
            extra_env: Vec<(String, String)>,
        }

        let launch = if config.network == NetworkMode::ProxyPipe {
            let pipe_path = config.proxy_pipe.as_ref().ok_or_else(|| {
                AppContainerError::Setup(
                    "--network proxy-pipe requires --proxy-pipe <pipe_path>".to_string(),
                )
            })?;
            let exe_path = proxy_exe_path.as_ref().ok_or_else(|| {
                AppContainerError::Setup(
                    "missing resolved current executable path for proxy-pipe shim".to_string(),
                )
            })?;
            // H6: Grant READ+EXECUTE strictly on the single current_exe() file itself (NOT its
            // parent directory!), tracked in AclGuard so the ACE is revoked on Drop/finish.
            acl_guard
                .grant_ro(exe_path)
                .map_err(AppContainerError::Setup)?;
            let exe_str = exe_path.to_string_lossy().into_owned();
            let max_procs = config.max_processes.map(|n| n.saturating_add(1));

            #[cfg(not(test))]
            {
                let mut shim_args = Vec::with_capacity(3 + config.args.len());
                shim_args.push("--internal-pipe-proxy-shim".to_string());
                shim_args.push(pipe_path.clone());
                shim_args.push("--".to_string());
                shim_args.push(config.program.clone());
                shim_args.extend(config.args.iter().cloned());
                ChildLaunchSpec {
                    program: exe_str,
                    args: shim_args,
                    max_processes: max_procs,
                    extra_env: Vec::new(),
                }
            }

            #[cfg(test)]
            {
                // Under `cargo test`, current_exe() is the libtest harness binary. Re-invoke
                // our dedicated live E2E test entry point as a trampoline inside AppContainer
                // so it executes the exact production `run_internal_pipe_proxy_shim()`.
                let args_json = format!(
                    "[{}]",
                    config
                        .args
                        .iter()
                        .map(|a| format!("\"{}\"", json_escape(a)))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                ChildLaunchSpec {
                    program: exe_str,
                    args: vec![
                        "--exact".into(),
                        "tests::win32_appcontainer_proxy_pipe_shim_e2e".into(),
                        "--nocapture".into(),
                    ],
                    max_processes: max_procs,
                    extra_env: vec![
                        ("CODEX_TEST_SHIM_PIPE".into(), pipe_path.clone()),
                        ("CODEX_TEST_SHIM_PROGRAM".into(), config.program.clone()),
                        ("CODEX_TEST_SHIM_ARGS_JSON".into(), args_json),
                    ],
                }
            }
        } else {
            ChildLaunchSpec {
                program: config.program.clone(),
                args: config.args.clone(),
                max_processes: config.max_processes,
                extra_env: Vec::new(),
            }
        };

        let job = create_configured_job_object(launch.max_processes, config.max_memory_mb)
            .map_err(AppContainerError::Setup)?;

        // Always grant ZERO network capabilities in AppContainer (for both --network off and proxy-pipe).
        let mut sec_caps = SecurityCapabilities {
            app_container_sid: acl_guard.sid(),
            capabilities: null_mut(),
            capability_count: 0,
            reserved: 0,
        };
        let mut attr_list = ProcThreadAttributeList::new(1).map_err(AppContainerError::Setup)?;
        attr_list
            .update_security_capabilities(&mut sec_caps)
            .map_err(AppContainerError::Setup)?;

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

        let cmdline_str = build_windows_command_line(&launch.program, &launch.args);
        let mut cmdline_wide = to_wide_null(&cmdline_str);
        let cwd_wide = to_wide_null(&roots.resolved_cwd);
        let extra_refs: Vec<(&str, &str)> = launch
            .extra_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let (child_temp, child_local_appdata) = acl_guard.child_temp_and_localappdata();
        let mut env_block = if extra_refs.is_empty() {
            build_unicode_environment_block(&child_temp, child_local_appdata.as_deref())
        } else {
            build_unicode_environment_block_with_extras(
                Some(&child_temp),
                child_local_appdata.as_deref(),
                &[
                    "CODEX_TEST_SHIM_PIPE",
                    "CODEX_TEST_SHIM_PROGRAM",
                    "CODEX_TEST_SHIM_ARGS_JSON",
                ],
                &extra_refs,
            )
        };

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
            return Err(AppContainerError::Setup(last_error_msg(
                "CreateProcessW(AppContainer)",
            )));
        }

        let child_process = SafeHandle::from_raw(proc_info.h_process)
            .ok_or_else(|| AppContainerError::Setup("child process handle was null".to_string()))?;
        let child_thread = SafeHandle::from_raw(proc_info.h_thread)
            .ok_or_else(|| AppContainerError::Setup("child thread handle was null".to_string()))?;

        // T5: Child receives its FULL config.timeout_ms budget AFTER CrossProcessAclLock is acquired.
        let outcome = wait_for_child_in_job(&job, &child_process, &child_thread, config.timeout_ms)
            .map_err(AppContainerError::Setup)?;

        // Explicitly close child & job handles BEFORE status reporting and AclGuard::finish()
        // so no workspace/placeholder/temp handles remain open during cleanup.
        drop(child_thread);
        drop(child_process);
        drop(job);

        // T9 + T8: Persist child status (or emit CODEX_SANDBOX_STATUS stderr fallback) BEFORE
        // running cleanup so a real timeout is never lost even if cleanup or status-file write fails.
        let status_write_res = report_status_file_or_fallback(
            config.status_file.as_deref(),
            outcome.exit_code,
            outcome.timed_out,
            false,
            None,
        );

        // T8: Surface DACL restoration, placeholder removal, profile deletion, and journal
        // finalization failures explicitly while STILL holding `_acl_lock`.
        if let Err(cleanup_err) = acl_guard.finish() {
            eprintln!(
                "{}",
                format_json_error("sandbox_cleanup_failed", &cleanup_err)
            );
            return Err(AppContainerError::Cleanup(cleanup_err));
        }

        if status_write_res.is_err() {
            return Ok(if outcome.timed_out {
                EXIT_CODE_TIMEOUT
            } else {
                1
            });
        }

        Ok(outcome.exit_code)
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

        let outcome = wait_for_child_in_job(&job, &child_process, &child_thread, config.timeout_ms)?;
        if report_status_file_or_fallback(
            config.status_file.as_deref(),
            outcome.exit_code,
            outcome.timed_out,
            false,
            None,
        )
        .is_err()
        {
            return Ok(if outcome.timed_out {
                EXIT_CODE_TIMEOUT
            } else {
                1
            });
        }
        Ok(outcome.exit_code)
    }

    pub(crate) fn run_sandboxed(config: &RunConfig) -> Result<i32, String> {
        if !config.cwd.exists() || !config.cwd.is_dir() {
            return Err(format!(
                "--cwd '{}' does not exist or is not a directory",
                config.cwd.display()
            ));
        }

        // Fail closed on policy violations (e.g. H2 --read-only-path outside granted roots)
        // BEFORE acquiring cross-process ACL locks, AppContainer setup, or any fallback path.
        let _ = resolve_and_validate_roots(config)?;
        if config.network == NetworkMode::ProxyPipe && config.proxy_pipe.is_none() {
            return Err("--network proxy-pipe requires --proxy-pipe <pipe_path>".into());
        }

        match run_appcontainer_with_stdio_and_recover(config, false, true) {
            Ok(code) => Ok(code),
            Err(AppContainerError::Cleanup(cleanup_err)) => Err(cleanup_err),
            Err(AppContainerError::Setup(primary_err)) => {
                if !config.allow_fallback {
                    return Err(format!(
                        "{primary_err} (fail-closed; pass --allow-fallback only for explicit diagnostic fallback)"
                    ));
                }
                run_fallback(config, &primary_err)
            }
        }
    }

    fn create_manual_reset_event() -> Result<SafeHandle, String> {
        let handle = unsafe { CreateEventW(null_mut(), TRUE, FALSE, null()) };
        SafeHandle::from_raw(handle).ok_or_else(|| last_error_msg("CreateEventW"))
    }

    fn open_overlapped_named_pipe(pipe_path: &str) -> Result<SafeHandle, String> {
        let pipe_w = to_wide_null(pipe_path);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let handle = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    null_mut(),
                )
            };
            if let Some(h) = SafeHandle::from_raw(handle) {
                return Ok(h);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY && Instant::now() < deadline {
                let _ = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 250) };
                continue;
            }
            return Err(format!(
                "CreateFileW('{pipe_path}') failed with Win32 error {err}"
            ));
        }
    }

    fn overlapped_read(pipe: HANDLE, event: HANDLE, buf: &mut [u8]) -> Result<usize, DWORD> {
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov: Overlapped = unsafe { zeroed() };
        ov.h_event = event;
        let mut bytes_read: DWORD = 0;
        let ok = unsafe {
            ReadFile(
                pipe,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as DWORD,
                &mut bytes_read,
                &mut ov,
            )
        };
        if ok != FALSE {
            return Ok(bytes_read as usize);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            let ok_res = unsafe { GetOverlappedResult(pipe, &mut ov, &mut bytes_read, TRUE) };
            if ok_res != FALSE {
                return Ok(bytes_read as usize);
            }
            return Err(unsafe { GetLastError() });
        }
        Err(err)
    }

    fn overlapped_write_all(pipe: HANDLE, event: HANDLE, mut data: &[u8]) -> Result<(), DWORD> {
        while !data.is_empty() {
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov: Overlapped = unsafe { zeroed() };
            ov.h_event = event;
            let mut bytes_written: DWORD = 0;
            let ok = unsafe {
                WriteFile(
                    pipe,
                    data.as_ptr().cast::<c_void>(),
                    data.len() as DWORD,
                    &mut bytes_written,
                    &mut ov,
                )
            };
            let written = if ok != FALSE {
                bytes_written as usize
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    let ok_res =
                        unsafe { GetOverlappedResult(pipe, &mut ov, &mut bytes_written, TRUE) };
                    if ok_res != FALSE {
                        bytes_written as usize
                    } else {
                        return Err(unsafe { GetLastError() });
                    }
                } else {
                    return Err(err);
                }
            };
            if written == 0 {
                return Err(ERROR_BROKEN_PIPE);
            }
            data = &data[written..];
        }
        Ok(())
    }

    fn is_pipe_eof_error(err: DWORD) -> bool {
        matches!(
            err,
            ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED | ERROR_OPERATION_ABORTED
        )
    }

    fn bridge_tcp_to_named_pipe(tcp_stream: TcpStream, pipe_path: &str) {
        let _ = tcp_stream.set_nodelay(true);
        let Ok(pipe_handle) = open_overlapped_named_pipe(pipe_path) else {
            let _ = tcp_stream.shutdown(Shutdown::Both);
            return;
        };
        let Ok(mut tcp_reader) = tcp_stream.try_clone() else {
            return;
        };
        let mut tcp_writer = tcp_stream;
        let pipe = Arc::new(SharedHandle::new(pipe_handle));
        let pipe_for_writer = Arc::clone(&pipe);

        // Thread 1: TCP -> Named Pipe (uses its own manual-reset event).
        let tcp_to_pipe_handle = thread::spawn(move || {
            let Ok(write_event) = create_manual_reset_event() else {
                unsafe {
                    let _ = CancelIoEx(pipe_for_writer.raw(), null_mut());
                }
                return;
            };
            let mut buf = [0u8; 16 * 1024];
            loop {
                match tcp_reader.read(&mut buf) {
                    Ok(0) => {
                        // Clean client half-close: stop forwarding requests, but do NOT cancel
                        // pipe reads so the server's response still drains back to the client.
                        break;
                    }
                    Ok(n) => {
                        if overlapped_write_all(
                            pipe_for_writer.raw(),
                            write_event.raw(),
                            &buf[..n],
                        )
                        .is_err()
                        {
                            unsafe {
                                let _ = CancelIoEx(pipe_for_writer.raw(), null_mut());
                            }
                            break;
                        }
                    }
                    Err(_) => {
                        unsafe {
                            let _ = CancelIoEx(pipe_for_writer.raw(), null_mut());
                        }
                        break;
                    }
                }
            }
        });

        // Current thread: Named Pipe -> TCP (uses its own manual-reset event).
        if let Ok(read_event) = create_manual_reset_event() {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match overlapped_read(pipe.raw(), read_event.raw(), &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tcp_writer.write_all(&buf[..n]).is_err() {
                            unsafe {
                                let _ = CancelIoEx(pipe.raw(), null_mut());
                            }
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = is_pipe_eof_error(err);
                        break;
                    }
                }
            }
            let _ = tcp_writer.flush();
        }
        // Signal TCP write EOF to client and unblock tcp_reader.read() once the pipe has closed.
        let _ = tcp_writer.shutdown(Shutdown::Write);
        let _ = tcp_writer.shutdown(Shutdown::Read);
        let _ = tcp_to_pipe_handle.join();
    }

    pub(crate) fn run_internal_pipe_proxy_shim(
        pipe_path: &str,
        program: &str,
        args: &[String],
    ) -> Result<i32, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("proxy shim failed to bind intra-AppContainer 127.0.0.1:0: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("proxy shim failed to query bound loopback address: {e}"))?;
        let proxy_url = format!("http://127.0.0.1:{}", local_addr.port());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let pipe_path_bg = pipe_path.to_string();

        let accept_thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        let pipe_conn = pipe_path_bg.clone();
                        thread::spawn(move || {
                            bridge_tcp_to_named_pipe(stream, &pipe_conn);
                        });
                    }
                    Err(_) => {
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        });

        let cmdline_str = build_windows_command_line(program, args);
        let mut cmdline_wide = to_wide_null(&cmdline_str);
        let mut env_block = build_unicode_environment_block_with_extras(
            None,
            None,
            &[
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "NO_PROXY",
                "CODEX_TEST_SHIM_PIPE",
                "CODEX_TEST_SHIM_PROGRAM",
                "CODEX_TEST_SHIM_ARGS_JSON",
            ],
            &[
                ("HTTP_PROXY", proxy_url.as_str()),
                ("HTTPS_PROXY", proxy_url.as_str()),
                ("http_proxy", proxy_url.as_str()),
                ("https_proxy", proxy_url.as_str()),
                ("NO_PROXY", ""),
                ("no_proxy", ""),
            ],
        );

        let mut startup_info: StartupInfoW = unsafe { zeroed() };
        startup_info.cb = size_of::<StartupInfoW>() as DWORD;
        let mut proc_info: ProcessInformation = unsafe { zeroed() };

        let created = unsafe {
            CreateProcessW(
                null(),
                cmdline_wide.as_mut_ptr(),
                null_mut(),
                null_mut(),
                TRUE,
                CREATE_UNICODE_ENVIRONMENT,
                env_block.as_mut_ptr().cast::<c_void>(),
                null(),
                &startup_info,
                &mut proc_info,
            )
        };
        if created == FALSE {
            let err = last_error_msg("CreateProcessW(proxy_shim_child)");
            stop.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(&local_addr, Duration::from_millis(200));
            let _ = accept_thread.join();
            return Err(err);
        }

        let child_process = SafeHandle::from_raw(proc_info.h_process)
            .ok_or_else(|| "proxy shim child process handle was null".to_string())?;
        let _child_thread = SafeHandle::from_raw(proc_info.h_thread);

        let wait_status = unsafe { WaitForSingleObject(child_process.raw(), INFINITE) };
        let result = if wait_status == WAIT_OBJECT_0 {
            let mut exit_code: DWORD = 1;
            let ok_exit = unsafe { GetExitCodeProcess(child_process.raw(), &mut exit_code) };
            if ok_exit == FALSE {
                Err(last_error_msg("GetExitCodeProcess(proxy_shim_child)"))
            } else {
                Ok(exit_code as i32)
            }
        } else {
            Err(last_error_msg(&format!(
                "WaitForSingleObject(proxy_shim_child) returned {wait_status}"
            )))
        };

        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&local_addr, Duration::from_millis(200));
        let _ = accept_thread.join();
        result
    }

    #[cfg(test)]
    pub(crate) fn test_helpers_nt_create_dir_delete_on_close(
        parent_dir: &Path,
        segment: &str,
    ) -> io::Result<Option<SafeHandle>> {
        let parent_h = open_existing_dir_handle_no_reparse(parent_dir)?;
        nt_create_dir_delete_on_close(parent_h.raw(), OsStr::new(segment))
    }

    #[cfg(test)]
    pub(crate) fn test_helpers_open_shared_delete_dir_handle(
        path: &Path,
    ) -> io::Result<SafeHandle> {
        let wide = to_wide_null(path);
        let raw_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        SafeHandle::from_raw(raw_handle).ok_or_else(io::Error::last_os_error)
    }

    #[cfg(test)]
    pub(crate) fn test_helpers_apply_and_protect_for_recovery(
        root: &Path,
        protected: &Path,
        profile_name: &str,
    ) -> Result<(String, bool, String), String> {
        let profile = AppContainerProfile::create_or_open(Some(profile_name))?;
        let sid_str = sid_to_string(profile.sid())?;
        let created_by_us = profile.created_by_us();
        let inh = inheritance_for_path(root);
        apply_acl_entry(root, profile.sid(), GRANT_ACCESS, WRITE_ALLOW_MASK, inh)?;
        let saved = protect_and_restrict_path(
            protected,
            profile.sid(),
            Some(READ_EXEC_ALLOW_MASK),
            |_, _| Ok(()),
        )?;
        let restore_hex = encode_u32_words_hex(&saved.acl_words);
        // Intentionally leak `profile` via forget so Drop does NOT delete it — simulates hard kill!
        std::mem::forget(profile);
        Ok((sid_str, created_by_us, restore_hex))
    }

    #[cfg(test)]
    pub(crate) fn test_helpers_spawn_http_named_pipe_server(
        pipe_path: &str,
        allowed_sid: &str,
        response_body: &str,
    ) -> Result<(Arc<AtomicBool>, thread::JoinHandle<()>), String> {
        let sddl = format!("D:(A;;GA;;;WD)(A;;GRGW;;;{allowed_sid})");
        let sddl_w = to_wide_null(&sddl);
        let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok_sd = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut raw_sd,
                null_mut(),
            )
        };
        if ok_sd == FALSE || raw_sd.is_null() {
            return Err(last_error_msg(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        let sd_guard = LocalMem::new(raw_sd);

        let pipe_w = to_wide_null(pipe_path);
        let mut sa = SecurityAttributes {
            n_length: size_of::<SecurityAttributes>() as DWORD,
            lp_security_descriptor: raw_sd,
            b_inherit_handle: FALSE,
        };
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                4,
                65536,
                65536,
                0,
                &mut sa,
            )
        };
        drop(sd_guard);
        let pipe_handle = SafeHandle::from_raw(raw_pipe)
            .ok_or_else(|| last_error_msg("CreateNamedPipeW"))?;
        let shared_pipe = SharedHandle::new(pipe_handle);

        let saw_request = Arc::new(AtomicBool::new(false));
        let saw_request_bg = Arc::clone(&saw_request);
        let body_bytes = response_body.as_bytes().to_vec();

        let join = thread::spawn(move || {
            let connected = unsafe { ConnectNamedPipe(shared_pipe.raw(), null_mut()) };
            if connected == FALSE {
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_CONNECTED {
                    return;
                }
            }
            let mut req = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let mut n_read: DWORD = 0;
                let ok = unsafe {
                    ReadFile(
                        shared_pipe.raw(),
                        chunk.as_mut_ptr().cast::<c_void>(),
                        chunk.len() as DWORD,
                        &mut n_read,
                        null_mut(),
                    )
                };
                if ok == FALSE || n_read == 0 {
                    break;
                }
                req.extend_from_slice(&chunk[..n_read as usize]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            if req.starts_with(b"GET ") {
                saw_request_bg.store(true, Ordering::SeqCst);
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let mut resp = header.into_bytes();
            resp.extend_from_slice(&body_bytes);
            let mut offset = 0usize;
            while offset < resp.len() {
                let mut n_written: DWORD = 0;
                let ok = unsafe {
                    WriteFile(
                        shared_pipe.raw(),
                        resp[offset..].as_ptr().cast::<c_void>(),
                        (resp.len() - offset) as DWORD,
                        &mut n_written,
                        null_mut(),
                    )
                };
                if ok == FALSE || n_written == 0 {
                    break;
                }
                offset += n_written as usize;
            }
            unsafe {
                let _ = FlushFileBuffers(shared_pipe.raw());
            }
            // Close server handle without DisconnectNamedPipe so buffered bytes stay readable!
        });

        Ok((saw_request, join))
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

#[cfg(windows)]
fn execute_cli_command(command: CliCommand) -> ExitCode {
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
        CliCommand::RecoverAclJournal { reconcile_pending } => {
            let report = win32::recover_acl_journals_with_options(reconcile_pending);
            println!("{}", report.to_json());
            if report.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        CliCommand::InternalNetProbe(addr) => {
            exit_code_from_i32(win32::run_internal_net_probe(&addr))
        }
        CliCommand::InternalPipeProxyShim {
            pipe_path,
            program,
            args,
        } => match win32::run_internal_pipe_proxy_shim(&pipe_path, &program, &args) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("{}", format_json_error("proxy_shim_failed", &err));
                ExitCode::from(1)
            }
        },
        CliCommand::Run(cfg) => match win32::run_sandboxed(&cfg) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("{}", format_json_error("sandbox_execution_failed", &err));
                ExitCode::from(1)
            }
        },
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

        execute_cli_command(command)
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
            "--lock-timeout-ms",
            "45000",
            "--max-processes",
            "16",
            "--max-memory-mb",
            "512",
            "--status-file",
            "C:\\work\\status.json",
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
                lock_timeout_ms: Some(45_000),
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
                status_file: Some(PathBuf::from("C:\\work\\status.json")),
                program: "cmd.exe".into(),
                args: vec!["/C".into(), "echo hello".into()],
            }))
        );
    }

    #[test]
    fn parse_rejects_invalid_combinations_and_values() {
        assert!(parse_args::<[&str; 0], &str>([]).is_err());
        assert!(parse_args(["--probe", "--cwd", "."]).is_err());
        assert!(parse_args(["--probe", "--status-file", "status.json"]).is_err());
        assert!(parse_args(["--probe", "--lock-timeout-ms", "1000"]).is_err());
        assert!(parse_args(["--derive-sid", "abc", "--probe"]).is_err());
        assert!(parse_args(["--derive-sid", ""]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "full-access", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--timeout-ms", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--lock-timeout-ms", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--lock-timeout-ms", "abc", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--max-processes", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--max-memory-mb", "0", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--status-file", "", "--", "cmd"]).is_err());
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

        let _ = win32::delete_appcontainer_profile(&profile_name);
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

    #[test]
    fn parse_recover_acl_journal_and_pipe_proxy_shim_commands() {
        let rec = parse_args(["--recover-acl-journal"]).expect("recover-acl-journal should parse");
        assert_eq!(
            rec,
            CliCommand::RecoverAclJournal {
                reconcile_pending: false
            }
        );
        let rec_reconcile = parse_args(["--recover-acl-journal", "--reconcile-pending"])
            .expect("recover-acl-journal --reconcile-pending should parse");
        assert_eq!(
            rec_reconcile,
            CliCommand::RecoverAclJournal {
                reconcile_pending: true
            }
        );
        assert!(parse_args(["--reconcile-pending"]).is_err());
        assert!(parse_args(["--probe", "--reconcile-pending"]).is_err());
        assert!(parse_args(["--derive-sid", "abc", "--reconcile-pending"]).is_err());
        assert!(parse_args([
            "--cwd",
            ".",
            "--mode",
            "read-only",
            "--reconcile-pending",
            "--",
            "cmd"
        ])
        .is_err());
        assert!(parse_args(["--recover-acl-journal", "--probe"]).is_err());
        assert!(parse_args(["--recover-acl-journal", "--reconcile-pending", "--probe"]).is_err());
        assert!(parse_args(["--recover-acl-journal", "--cwd", "."]).is_err());
        assert!(parse_args(["--recover-acl-journal", "--reconcile-pending", "--cwd", "."]).is_err());

        let shim = parse_args([
            "--internal-pipe-proxy-shim",
            r"\\.\pipe\codex-proxy-test",
            "--",
            "cmd.exe",
            "/d",
            "/s",
            "/c",
            "curl http://example.com",
        ])
        .expect("internal-pipe-proxy-shim should parse");
        assert_eq!(
            shim,
            CliCommand::InternalPipeProxyShim {
                pipe_path: r"\\.\pipe\codex-proxy-test".into(),
                program: "cmd.exe".into(),
                args: vec![
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    "curl http://example.com".into(),
                ],
            }
        );
        assert!(parse_args(["--internal-pipe-proxy-shim", r"\\.\pipe\x"]).is_err());
        assert!(parse_args(["--internal-pipe-proxy-shim", r"\\.\pipe\x", "--"]).is_err());
        assert!(parse_args([
            "--internal-pipe-proxy-shim",
            r"\\.\pipe\x",
            "--cwd",
            ".",
            "--",
            "cmd.exe"
        ])
        .is_err());
    }

    #[test]
    fn mini_json_and_hex_round_trip() {
        let words = vec![0x0008_0002u32, 0xDEAD_BEEFu32];
        let hex = encode_u32_words_hex(&words);
        assert_eq!(decode_u32_words_hex(&hex).expect("decode hex"), words);
        assert!(decode_u32_words_hex("abc").is_err());

        let parsed = mini_json::parse(
            "{\"pid\": 42, \"ok\": true, \"arr\": [\"a\\\\b\", \"quote \\\"x\\\"\"]}",
        )
        .expect("parse json");
        assert_eq!(parsed.get("pid").and_then(mini_json::Value::as_u64), Some(42));
        assert_eq!(parsed.get("ok").and_then(mini_json::Value::as_bool), Some(true));
        let arr = parsed
            .get("arr")
            .and_then(mini_json::Value::as_array)
            .expect("array");
        assert_eq!(arr[0].as_str(), Some("a\\b"));
        assert_eq!(arr[1].as_str(), Some("quote \"x\""));
    }

    #[cfg(windows)]
    fn capture_icacls(path: &std::path::Path) -> String {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .expect("icacls should execute");
        assert!(
            output.status.success(),
            "icacls failed for '{}': {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[cfg(windows)]
    #[test]
    fn win32_h2_read_only_path_outside_granted_roots_rejected() {
        let parent = make_test_dir("h2-ro-outside");
        let workspace = parent.join("workspace");
        let outside = parent.join("outside-secret");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&outside).expect("create outside");
        let secret_file = outside.join("secret.txt");
        std::fs::write(&secret_file, "RO_PATH_SECRET_LEAK").expect("write secret");

        let before_icacls = capture_icacls(&outside);
        let marker = workspace.join("should_not_run.txt");

        // 1. Absolute --read-only-path pointing outside all granted roots MUST fail-closed.
        let mut cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                format!("type \"{}\" > \"{}\"", secret_file.display(), marker.display()),
            ],
        );
        cfg.read_only_paths.push(outside.clone());

        let err = win32::run_sandboxed(&cfg)
            .expect_err("H2: --read-only-path outside granted roots must return Err fail-closed");
        assert!(
            err.contains("outside all granted roots"),
            "unexpected H2 error message: {err}"
        );
        assert!(
            !marker.exists(),
            "child must never execute when --read-only-path is outside granted roots"
        );
        assert_eq!(
            capture_icacls(&outside),
            before_icacls,
            "outside path DACL must not be modified on H2 rejection"
        );

        // 2. Relative traversal (`..\outside-secret\secret.txt`) MUST ALSO fail-closed.
        let mut rel_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), "exit 0".into()],
        );
        rel_cfg
            .read_only_paths
            .push(PathBuf::from(r"..\outside-secret\secret.txt"));
        assert!(
            win32::run_sandboxed(&rel_cfg).is_err(),
            "H2: relative .. traversal in --read-only-path must be rejected"
        );

        let _ = std::fs::remove_dir_all(&parent);
    }

    #[cfg(windows)]
    #[test]
    fn win32_l2_explicit_profile_created_by_us_deleted_and_preexisting_preserved() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let workspace = make_test_dir("l2-profile");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;

        // 1. Explicit profile name newly created by run_sandboxed() MUST be deleted on exit.
        let fresh_profile = format!("codex.py.l2.fresh.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&fresh_profile);

        let mut cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), "exit 0".into()],
        );
        cfg.profile_name = Some(fresh_profile.clone());
        assert_eq!(win32::run_sandboxed(&cfg).expect("run must succeed"), 0);

        // Second CreateAppContainerProfile MUST return S_OK (created_by_us == true), NOT ALREADY_EXISTS.
        let probe_fresh = win32::AppContainerProfile::create_or_open(Some(&fresh_profile))
            .expect("re-creating deleted profile must succeed");
        assert!(
            probe_fresh.created_by_us(),
            "L2: newly created explicit profile '{fresh_profile}' was NOT deleted on exit!"
        );
        drop(probe_fresh);

        // 2. Genuinely preexisting explicit profile MUST be preserved on exit.
        let preexisting_profile = format!("codex.py.l2.exist.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&preexisting_profile);
        let holder = win32::AppContainerProfile::create_or_open(Some(&preexisting_profile))
            .expect("create preexisting profile");
        assert!(holder.created_by_us());

        let mut cfg2 = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), "exit 0".into()],
        );
        cfg2.profile_name = Some(preexisting_profile.clone());
        assert_eq!(win32::run_sandboxed(&cfg2).expect("run must succeed"), 0);

        // Profile must still exist (CreateAppContainerProfile returns ERROR_ALREADY_EXISTS -> created_by_us == false).
        let probe_exist = win32::AppContainerProfile::create_or_open(Some(&preexisting_profile))
            .expect("open preexisting profile");
        assert!(
            !probe_exist.created_by_us(),
            "L2: genuinely preexisting profile '{preexisting_profile}' must be preserved!"
        );
        drop(probe_exist);
        drop(holder); // cleans up preexisting_profile cleanly

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_h5_acl_recovery_journal_recovers_dead_pid_and_timeout_leaves_identical_icacls() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        // Part A: Live timeout test verifying zero stale ACEs and identical icacls output.
        let workspace = make_test_dir("h5-timeout-acl");
        let git_dir = workspace.join(".git");
        let env_file = workspace.join(".env");
        std::fs::create_dir_all(&git_dir).expect("create .git");
        std::fs::write(&env_file, "SECRET=timeout-check").expect("write .env");

        let before_ws = capture_icacls(&workspace);
        let before_git = capture_icacls(&git_dir);
        let before_env = capture_icacls(&env_file);

        let mut timeout_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                "for /L %i in (1,1,5000000) do @cd .".into(),
            ],
        );
        timeout_cfg.timeout_ms = Some(300);
        timeout_cfg.read_only_paths.push(git_dir.clone());
        timeout_cfg.deny_paths.push(env_file.clone());

        let exit = win32::run_sandboxed(&timeout_cfg).expect("timeout must return clean exit 124");
        assert_eq!(exit, 124);

        let after_ws = capture_icacls(&workspace);
        let after_git = capture_icacls(&git_dir);
        let after_env = capture_icacls(&env_file);
        assert_eq!(after_ws, before_ws, "H5: workspace icacls changed after timeout");
        assert_eq!(after_git, before_git, "H5: .git icacls changed after timeout");
        assert_eq!(after_env, before_env, "H5: .env icacls changed after timeout");
        assert!(!after_ws.contains("S-1-15-2-"));
        assert!(!after_git.contains("S-1-15-2-"));
        assert!(!after_env.contains("S-1-15-2-"));

        // Part B: Crash recovery journal recovers stale ACEs + protected path + profile from a dead PID.
        let journal_dir = make_test_dir("h5-journal");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;
        let crashed_profile = format!("codex.py.h5.crash.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&crashed_profile);

        // Spawn and wait on a short-lived process to get a guaranteed dead PID.
        let mut dead_child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dummy process");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        let (sid_str, created_by_us, restore_hex) =
            win32::test_helpers_apply_and_protect_for_recovery(
                &workspace,
                &git_dir,
                &crashed_profile,
            )
            .expect("simulate hard-killed DACL state");
        assert!(created_by_us);
        assert!(
            capture_icacls(&workspace).contains(&sid_str),
            "simulated stale ACE must exist before recovery"
        );

        let dead_journal = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: sid_str.clone(),
            profile_name: crashed_profile.clone(),
            created_by_us: true,
            granted_roots: vec![workspace.clone()],
            protected_paths: vec![win32::JournalProtectedPath {
                path: git_dir.clone(),
                was_protected: false,
                restore_acl_hex: Some(restore_hex),
            }],
            created_placeholders: vec![],
        };
        let dead_journal_file = journal_dir.join(format!("run-{dead_pid}-1.json"));
        std::fs::write(&dead_journal_file, dead_journal.to_json()).expect("write dead journal");

        // Also write a journal owned by our own live PID to ensure recovery skips live processes.
        let live_journal = win32::AclJournalEntry {
            pid: std::process::id(),
            pid_creation_time: win32::current_process_creation_time(),
            sid: sid_str.clone(),
            profile_name: "codex.py.h5.live.skip".into(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![],
        };
        let live_journal_file = journal_dir.join(format!("run-{}-2.json", std::process::id()));
        std::fs::write(&live_journal_file, live_journal.to_json()).expect("write live journal");

        let report = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(report.recovered, 1, "expected 1 dead journal recovered: {report:?}");
        assert_eq!(report.skipped_alive, 1, "expected 1 live journal skipped: {report:?}");
        assert!(report.errors.is_empty(), "expected zero recovery errors: {report:?}");
        assert!(!dead_journal_file.exists(), "dead journal file must be deleted after recovery");
        assert!(live_journal_file.exists(), "live journal file must remain untouched");

        assert_eq!(
            capture_icacls(&workspace),
            before_ws,
            "H5: recovered workspace icacls must match original"
        );
        assert_eq!(
            capture_icacls(&git_dir),
            before_git,
            "H5: recovered .git icacls must match original"
        );

        // Verify the crashed run's AppContainer profile was deleted during recovery.
        let recreate = win32::AppContainerProfile::create_or_open(Some(&crashed_profile))
            .expect("recreate recovered profile");
        assert!(
            recreate.created_by_us(),
            "H5: stale AppContainer profile must be deleted during journal recovery"
        );
        drop(recreate);

        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_appcontainer_proxy_pipe_shim_e2e() {
        // Trampoline mode: when invoked inside the AppContainer by run_appcontainer_with_stdio()
        // under `cargo test`, execute the exact production `--internal-pipe-proxy-shim` loop!
        if let Ok(pipe_path) = env::var("CODEX_TEST_SHIM_PIPE") {
            let program = env::var("CODEX_TEST_SHIM_PROGRAM").expect("CODEX_TEST_SHIM_PROGRAM");
            let args_json =
                env::var("CODEX_TEST_SHIM_ARGS_JSON").expect("CODEX_TEST_SHIM_ARGS_JSON");
            let parsed = mini_json::parse(&args_json).expect("valid args json");
            let args: Vec<String> = parsed
                .as_array()
                .expect("args json array")
                .iter()
                .map(|v| v.as_str().expect("arg string").to_string())
                .collect();
            let code = win32::run_internal_pipe_proxy_shim(&pipe_path, &program, &args)
                .unwrap_or_else(|e| {
                    eprintln!("shim error: {e}");
                    1
                });
            std::process::exit(code);
        }

        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let curl_path = std::path::Path::new(r"C:\Windows\System32\curl.exe");
        assert!(
            curl_path.exists(),
            "expected System32 curl.exe on Windows test host"
        );

        let workspace = make_test_dir("h6-proxy-shim");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;
        let profile_name = format!("codex.py.h6.shim.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&profile_name);
        let sid_str = win32::derive_appcontainer_sid_string(&profile_name)
            .expect("derive AppContainer SID for proxy-pipe test");
        let pipe_path = format!(r"\\.\pipe\codex-h6-test-{}-{nonce}", std::process::id());

        let (saw_request, server_thread) = win32::test_helpers_spawn_http_named_pipe_server(
            &pipe_path,
            &sid_str,
            "PROXY_SHIM_OK_200",
        )
        .expect("spawn local Named Pipe HTTP server");

        let out_file = workspace.join("proxy_response.txt");
        let mut cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            curl_path.to_string_lossy().into_owned(),
            vec![
                "-sS".into(),
                "--max-time".into(),
                "5".into(),
                "-o".into(),
                out_file.to_string_lossy().into_owned(),
                "http://allowed.test/hello".into(),
            ],
        );
        cfg.network = NetworkMode::ProxyPipe;
        cfg.proxy_pipe = Some(pipe_path.clone());
        cfg.profile_name = Some(profile_name.clone());
        cfg.timeout_ms = Some(10_000);

        let exit = win32::run_sandboxed(&cfg).expect("proxy-pipe AppContainer run must succeed");
        let _ = server_thread.join();

        assert_eq!(exit, 0, "unmodified curl.exe via HTTP_PROXY shim must exit 0");
        assert!(
            saw_request.load(Ordering::SeqCst),
            "Named Pipe proxy server must receive HTTP GET from AppContainer curl.exe"
        );
        let body = std::fs::read_to_string(&out_file).expect("read curl response output");
        assert_eq!(body, "PROXY_SHIM_OK_200");

        // Verify direct host TCP egress STILL remains 100% blocked inside AppContainer proxy-pipe mode!
        let direct_listener = TcpListener::bind("127.0.0.1:0").expect("bind direct host listener");
        let direct_addr = direct_listener.local_addr().expect("direct local_addr");
        direct_listener
            .set_nonblocking(true)
            .expect("set nonblocking");
        let direct_connected = Arc::new(AtomicBool::new(false));
        let stop_direct = Arc::new(AtomicBool::new(false));
        let direct_connected_bg = Arc::clone(&direct_connected);
        let stop_direct_bg = Arc::clone(&stop_direct);
        let direct_thread = std::thread::spawn(move || {
            while !stop_direct_bg.load(Ordering::Relaxed) {
                match direct_listener.accept() {
                    Ok(_) => {
                        direct_connected_bg.store(true, Ordering::SeqCst);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut direct_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            curl_path.to_string_lossy().into_owned(),
            vec![
                "--noproxy".into(),
                "*".into(),
                "-s".into(),
                "--connect-timeout".into(),
                "1".into(),
                format!("http://{direct_addr}/"),
            ],
        );
        direct_cfg.network = NetworkMode::ProxyPipe;
        direct_cfg.proxy_pipe = Some(pipe_path.clone());
        direct_cfg.profile_name = Some(profile_name.clone());
        direct_cfg.timeout_ms = Some(5_000);

        let direct_exit =
            win32::run_sandboxed(&direct_cfg).expect("direct-egress negative check must run");
        stop_direct.store(true, Ordering::SeqCst);
        let _ = direct_thread.join();

        assert_ne!(
            direct_exit, 0,
            "direct host TCP egress (--noproxy '*') must remain blocked inside AppContainer"
        );
        assert!(
            !direct_connected.load(Ordering::SeqCst),
            "host loopback TcpListener must receive ZERO direct connections from AppContainer"
        );

        // Verify current_exe() has zero stale AppContainer SID ACEs and profile was deleted.
        let current_exe = env::current_exe().expect("current_exe");
        let exe_icacls = capture_icacls(&current_exe);
        assert!(
            !exe_icacls.contains(&sid_str),
            "stale AppContainer ACE remained on current_exe():\n{exe_icacls}"
        );
        let recreate = win32::AppContainerProfile::create_or_open(Some(&profile_name))
            .expect("recreate deleted profile");
        assert!(
            recreate.created_by_us(),
            "L2: proxy-pipe explicit profile must be deleted on exit"
        );
        drop(recreate);

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r2_concurrent_processes_coordinate_acls_and_leave_clean_icacls() {
        use std::process::Command;

        // Child worker trampoline mode: run a real sandboxed command in a separate OS process
        // concurrently with a sibling process targeting the exact same workspace/.git/.env.
        if let Ok(ws_raw) = env::var("CODEX_TEST_R2_WORKSPACE") {
            let tag = env::var("CODEX_TEST_R2_TAG").expect("CODEX_TEST_R2_TAG");
            let workspace = PathBuf::from(ws_raw);
            let git_dir = workspace.join(".git");
            let git_config = git_dir.join("config");
            let env_file = workspace.join(".env");
            let leak_file = workspace.join(format!("leaked_{tag}.txt"));
            let allowed_file = workspace.join(format!("allowed_{tag}.txt"));

            // Hold the sandbox active while repeatedly trying to tamper .git/config and read .env,
            // then prove normal workspace writes still succeed.
            let script = format!(
                "(echo TAMPER_PRE_{tag} >> \"{git}\" 2>nul) & (type \"{envf}\" > \"{leak}\" 2>nul) & (for /L %i in (1,1,15000) do @cd .) & (echo TAMPER_POST_{tag} >> \"{git}\" 2>nul) & (type \"{envf}\" >> \"{leak}\" 2>nul) & (echo OK_{tag} > \"{ok}\")",
                tag = tag,
                git = git_config.display(),
                envf = env_file.display(),
                leak = leak_file.display(),
                ok = allowed_file.display(),
            );
            let mut cfg = RunConfig::minimal(
                workspace.clone(),
                SandboxMode::WorkspaceWrite,
                "cmd.exe",
                vec!["/d".into(), "/s".into(), "/c".into(), script],
            );
            cfg.timeout_ms = Some(20_000);
            cfg.writable_roots.push(workspace);
            cfg.read_only_paths.push(git_dir);
            cfg.deny_paths.push(env_file);

            let exit = win32::run_sandboxed(&cfg).expect("R2 worker run_sandboxed must succeed");
            assert_eq!(exit, 0, "R2 worker {tag} final allowed write should exit 0");
            return;
        }

        let workspace = make_test_dir("r2-concurrent-acl");
        let git_dir = workspace.join(".git");
        let git_config = git_dir.join("config");
        let env_file = workspace.join(".env");
        std::fs::create_dir_all(&git_dir).expect("create .git");
        let original_git_config = "[core]\n\trepositoryformatversion = 0\n";
        std::fs::write(&git_config, original_git_config).expect("write .git/config");
        std::fs::write(&env_file, "SECRET_TOKEN=R2_TOP_SECRET_VALUE\r\n").expect("write .env");

        let before_ws = capture_icacls(&workspace);
        let before_git = capture_icacls(&git_dir);
        let before_env = capture_icacls(&env_file);

        let exe = env::current_exe().expect("current_exe");
        let mut child_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r2_concurrent_processes_coordinate_acls_and_leave_clean_icacls",
                "--nocapture",
            ])
            .env("CODEX_TEST_R2_WORKSPACE", &workspace)
            .env("CODEX_TEST_R2_TAG", "A")
            .spawn()
            .expect("spawn R2 worker A");
        let mut child_b = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r2_concurrent_processes_coordinate_acls_and_leave_clean_icacls",
                "--nocapture",
            ])
            .env("CODEX_TEST_R2_WORKSPACE", &workspace)
            .env("CODEX_TEST_R2_TAG", "B")
            .spawn()
            .expect("spawn R2 worker B");

        let status_a = child_a.wait().expect("wait R2 worker A");
        let status_b = child_b.wait().expect("wait R2 worker B");
        assert!(status_a.success(), "R2 worker A failed: {status_a:?}");
        assert!(status_b.success(), "R2 worker B failed: {status_b:?}");

        // Both workers must have completed their normal workspace writes.
        assert_eq!(
            std::fs::read_to_string(workspace.join("allowed_A.txt"))
                .expect("read allowed_A.txt")
                .trim(),
            "OK_A"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("allowed_B.txt"))
                .expect("read allowed_B.txt")
                .trim(),
            "OK_B"
        );

        // NEITHER worker may tamper .git/config or read .env.
        let after_git_config = std::fs::read_to_string(&git_config).expect("read .git/config");
        assert_eq!(
            after_git_config, original_git_config,
            "R2: concurrent sandbox run tampered with protected .git/config!"
        );
        for tag in ["A", "B"] {
            let leaked =
                std::fs::read_to_string(workspace.join(format!("leaked_{tag}.txt"))).unwrap_or_default();
            assert!(
                !leaked.contains("R2_TOP_SECRET_VALUE"),
                "R2: concurrent sandbox worker {tag} read denied .env: {leaked:?}"
            );
        }

        // DACLs on workspace, .git, and .env must be 100% identical to before with ZERO S-1-15-2-* ACEs.
        let after_ws = capture_icacls(&workspace);
        let after_git = capture_icacls(&git_dir);
        let after_env = capture_icacls(&env_file);
        assert_eq!(after_ws, before_ws, "R2: workspace icacls changed after concurrent runs");
        assert_eq!(after_git, before_git, "R2: .git icacls changed after concurrent runs");
        assert_eq!(after_env, before_env, "R2: .env icacls changed after concurrent runs");
        assert!(!after_ws.contains("S-1-15-2-"));
        assert!(!after_git.contains("S-1-15-2-"));
        assert!(!after_env.contains("S-1-15-2-"));

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r4_unwritable_journal_dir_fails_closed_without_dacl_mutation() {
        use std::process::Command;

        // Isolated child trampoline so CODEX_WIN_SANDBOX_JOURNAL_DIR never mutates parent env.
        if let Ok(ws_raw) = env::var("CODEX_TEST_R4_WORKSPACE") {
            let workspace = PathBuf::from(ws_raw);
            let git_dir = workspace.join(".git");
            let env_file = workspace.join(".env");
            let marker = workspace.join("should_not_run.txt");

            let mut cfg = RunConfig::minimal(
                workspace.clone(),
                SandboxMode::WorkspaceWrite,
                "cmd.exe",
                vec![
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    format!("echo ran > \"{}\"", marker.display()),
                ],
            );
            cfg.writable_roots.push(workspace);
            cfg.read_only_paths.push(git_dir);
            cfg.deny_paths.push(env_file);

            let err = win32::run_sandboxed(&cfg)
                .expect_err("R4: unwritable journal directory must abort fail-closed");
            assert!(
                err.contains("ACL journal"),
                "R4: expected ACL journal failure message, got: {err}"
            );
            return;
        }

        let parent = make_test_dir("r4-unwritable-journal");
        let workspace = parent.join("workspace");
        let git_dir = workspace.join(".git");
        let env_file = workspace.join(".env");
        std::fs::create_dir_all(&git_dir).expect("create .git");
        std::fs::write(git_dir.join("config"), "[core]\n").expect("write .git/config");
        std::fs::write(&env_file, "SECRET=r4").expect("write .env");

        // Regular file occupying CODEX_WIN_SANDBOX_JOURNAL_DIR makes journal creation fail.
        let blocking_file = parent.join("journal_dir_is_a_regular_file.txt");
        std::fs::write(&blocking_file, "not-a-directory").expect("create blocking file");

        let before_ws = capture_icacls(&workspace);
        let before_git = capture_icacls(&git_dir);
        let before_env = capture_icacls(&env_file);

        let exe = env::current_exe().expect("current_exe");
        let output = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r4_unwritable_journal_dir_fails_closed_without_dacl_mutation",
                "--nocapture",
            ])
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &blocking_file)
            .env("CODEX_TEST_R4_WORKSPACE", &workspace)
            .output()
            .expect("spawn R4 child test");
        assert!(
            output.status.success(),
            "R4 child assertion failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        assert!(
            !workspace.join("should_not_run.txt").exists(),
            "R4: child command must never execute when journal cannot be written"
        );
        let after_ws = capture_icacls(&workspace);
        let after_git = capture_icacls(&git_dir);
        let after_env = capture_icacls(&env_file);
        assert_eq!(after_ws, before_ws, "R4: workspace DACL was mutated despite journal failure");
        assert_eq!(after_git, before_git, "R4: .git DACL was mutated despite journal failure");
        assert_eq!(after_env, before_env, "R4: .env DACL was mutated despite journal failure");
        assert!(!after_ws.contains("S-1-15-2-"));
        assert!(!after_git.contains("S-1-15-2-"));
        assert!(!after_env.contains("S-1-15-2-"));

        let _ = std::fs::remove_dir_all(&parent);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r11_checked_profile_deletion_and_journal_retention() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;

        // 1. Checked delete_appcontainer_profile: ERROR_FILE_NOT_FOUND -> Ok(()), invalid name -> Err.
        let nonexistent = format!("codex.py.r11.missing.{}.{nonce}", std::process::id());
        assert!(
            win32::delete_appcontainer_profile(&nonexistent).is_ok(),
            "R11: deleting a nonexistent valid profile (ERROR_FILE_NOT_FOUND) should return Ok(())"
        );
        assert!(
            win32::delete_appcontainer_profile("").is_err(),
            "R11: empty profile name must return Err"
        );
        let overlong_profile = "x".repeat(128);
        assert!(
            win32::delete_appcontainer_profile(&overlong_profile).is_err(),
            "R11: overlong (>64 char) profile name must return Err with failing HRESULT"
        );

        // 2. Simulate crashed run with real DACLs + real created_by_us profile.
        let workspace = make_test_dir("r11-ws");
        let git_dir = workspace.join(".git");
        std::fs::create_dir_all(&git_dir).expect("create .git");
        let journal_dir = make_test_dir("r11-journal");

        let before_ws = capture_icacls(&workspace);
        let before_git = capture_icacls(&git_dir);

        let mut dead_child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dummy process");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        let crashed_profile = format!("codex.py.r11.crash.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&crashed_profile);

        let (sid_str, created_by_us, restore_hex) =
            win32::test_helpers_apply_and_protect_for_recovery(
                &workspace,
                &git_dir,
                &crashed_profile,
            )
            .expect("simulate crashed DACLs + profile");
        assert!(created_by_us);

        let journal_file = journal_dir.join(format!("run-{dead_pid}-1.json"));
        let entry = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: sid_str.clone(),
            profile_name: crashed_profile.clone(),
            created_by_us: true,
            granted_roots: vec![workspace.clone()],
            protected_paths: vec![win32::JournalProtectedPath {
                path: git_dir.clone(),
                was_protected: false,
                restore_acl_hex: Some(restore_hex),
            }],
            created_placeholders: vec![],
        };
        std::fs::write(&journal_file, entry.to_json()).expect("write journal");

        // 2a. First recovery fails profile deletion -> DACLs restored, error reported, journal RETAINED
        //     with empty granted_roots/protected_paths and preserved profile_name + created_by_us=true!
        let failed_report = win32::recover_acl_journals_in_dir_with_deleter(
            &journal_dir,
            5_000,
            |_name| Err("simulated transient DeleteAppContainerProfile failure".into()),
        );
        assert_eq!(failed_report.recovered, 0, "journal must not count as recovered when profile delete failed");
        assert!(
            failed_report
                .errors
                .iter()
                .any(|e| e.contains("simulated transient DeleteAppContainerProfile failure")),
            "R11: profile deletion error must be included in RecoveryReport.errors: {failed_report:?}"
        );
        assert!(
            journal_file.exists(),
            "R11: journal file MUST be retained on disk when profile deletion fails"
        );
        assert_eq!(capture_icacls(&workspace), before_ws, "DACL on workspace must still be restored");
        assert_eq!(capture_icacls(&git_dir), before_git, "DACL on .git must still be restored");

        let retained_raw = std::fs::read_to_string(&journal_file).expect("read retained journal");
        let retained = win32::AclJournalEntry::from_json(&retained_raw).expect("parse retained journal");
        assert!(retained.granted_roots.is_empty(), "retained journal should clear restored granted_roots");
        assert!(retained.protected_paths.is_empty(), "retained journal should clear restored protected_paths");
        assert_eq!(retained.profile_name, crashed_profile);
        assert!(retained.created_by_us);

        // 2b. Second recovery uses real delete_appcontainer_profile -> deletes profile AND removes journal!
        let ok_report = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(ok_report.recovered, 1, "expected 1 recovered journal on retry: {ok_report:?}");
        assert!(ok_report.errors.is_empty(), "expected zero errors on retry: {ok_report:?}");
        assert!(
            !journal_file.exists(),
            "R11: journal file must be deleted once both DACLs and profile cleanup succeed"
        );

        let recreate = win32::AppContainerProfile::create_or_open(Some(&crashed_profile))
            .expect("recreate profile after recovery");
        assert!(
            recreate.created_by_us(),
            "R11: AppContainer profile must actually be deleted by recovery"
        );
        drop(recreate);

        // 3. Real Win32 failing profile deletion inside recover_acl_journals_in_dir retains journal & errors.
        let bad_journal_file = journal_dir.join(format!("run-{dead_pid}-badprof.json"));
        let bad_entry = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: sid_str.clone(),
            profile_name: overlong_profile,
            created_by_us: true,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![],
        };
        std::fs::write(&bad_journal_file, bad_entry.to_json()).expect("write bad-profile journal");
        let real_fail_report = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(real_fail_report.recovered, 0);
        assert!(
            !real_fail_report.errors.is_empty(),
            "R11: real Win32 DeleteAppContainerProfile failure must populate report.errors"
        );
        assert!(
            bad_journal_file.exists(),
            "R11: journal must remain on disk after real Win32 profile deletion failure"
        );

        // 4. Normal AclGuard finalizer helper: retains rewritten journal when profile_ok == false,
        //    deletes journal only when dacl_ok && placeholders_ok && profile_ok.
        let guard_journal = journal_dir.join("guard-finalize.json");
        let mut guard_entry = win32::AclJournalEntry {
            pid: std::process::id(),
            pid_creation_time: win32::current_process_creation_time(),
            sid: sid_str,
            profile_name: "codex.py.r11.guard.test".into(),
            created_by_us: true,
            granted_roots: vec![workspace.clone()],
            protected_paths: vec![],
            created_placeholders: vec![],
        };
        std::fs::write(&guard_journal, guard_entry.to_json()).expect("write guard journal");
        win32::finalize_journal_after_cleanup(
            Some(&guard_journal),
            &mut guard_entry,
            true,
            true,
            false,
        )
        .expect("profile-only journal rewrite should succeed");
        assert!(guard_journal.exists(), "journal must remain when profile_ok == false");
        let rewritten = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&guard_journal).expect("read rewritten guard journal"),
        )
        .expect("parse rewritten guard journal");
        assert!(rewritten.granted_roots.is_empty());
        assert_eq!(rewritten.profile_name, "codex.py.r11.guard.test");
        assert!(rewritten.created_by_us);

        win32::finalize_journal_after_cleanup(
            Some(&guard_journal),
            &mut guard_entry,
            true,
            true,
            true,
        )
        .expect("journal deletion should succeed");
        assert!(!guard_journal.exists(), "journal must be deleted once dacl_ok && placeholders_ok && profile_ok");

        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r12_status_file_distinguishes_exit_124_from_timeout() {
        let workspace = make_test_dir("r12-status-file");
        let status_dir = make_test_dir("r12-status-out");
        let normal_status_path = status_dir.join("normal_124.json");
        let timeout_status_path = status_dir.join("real_timeout.json");

        // 1. Child intentionally exits with code 124 (NOT a timeout).
        let mut normal_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), "exit 124".into()],
        );
        normal_cfg.timeout_ms = Some(10_000);
        normal_cfg.status_file = Some(normal_status_path.clone());

        let normal_exit = win32::run_sandboxed(&normal_cfg).expect("exit 124 run should succeed");
        assert_eq!(normal_exit, 124);
        let normal_json =
            std::fs::read_to_string(&normal_status_path).expect("read normal status file");
        let normal_val = mini_json::parse(&normal_json).expect("parse normal status JSON");
        assert_eq!(
            normal_val.get("timed_out").and_then(mini_json::Value::as_bool),
            Some(false),
            "R12: normal `exit 124` must record timed_out=false, got: {normal_json}"
        );
        assert_eq!(
            normal_val.get("exit_code").and_then(mini_json::Value::as_u64),
            Some(124),
            "R12: normal `exit 124` must record exit_code=124, got: {normal_json}"
        );
        assert_eq!(
            normal_val
                .get("lock_timed_out")
                .and_then(mini_json::Value::as_bool),
            Some(false),
            "T9: normal status payload must record lock_timed_out=false, got: {normal_json}"
        );

        // 2. Child actually times out and is terminated by Job Object.
        let mut timeout_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::ReadOnly,
            "cmd.exe",
            vec![
                "/d".into(),
                "/s".into(),
                "/c".into(),
                "for /L %i in (1,1,5000000) do @cd .".into(),
            ],
        );
        timeout_cfg.timeout_ms = Some(300);
        timeout_cfg.status_file = Some(timeout_status_path.clone());

        let timeout_exit =
            win32::run_sandboxed(&timeout_cfg).expect("timed-out run should return 124");
        assert_eq!(timeout_exit, 124);
        let timeout_json =
            std::fs::read_to_string(&timeout_status_path).expect("read timeout status file");
        let timeout_val = mini_json::parse(&timeout_json).expect("parse timeout status JSON");
        assert_eq!(
            timeout_val.get("timed_out").and_then(mini_json::Value::as_bool),
            Some(true),
            "R12: real timeout must record timed_out=true, got: {timeout_json}"
        );
        assert_eq!(
            timeout_val.get("exit_code").and_then(mini_json::Value::as_u64),
            Some(124),
            "R12: real timeout must record exit_code=124, got: {timeout_json}"
        );
        assert_eq!(
            timeout_val
                .get("lock_timed_out")
                .and_then(mini_json::Value::as_bool),
            Some(false),
            "T9: child timeout status payload must record lock_timed_out=false, got: {timeout_json}"
        );

        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&status_dir);
    }

    #[test]
    fn t5_effective_lock_timeout_defaults_and_override() {
        let base = RunConfig {
            cwd: PathBuf::from("."),
            mode: SandboxMode::ReadOnly,
            timeout_ms: Some(2_000),
            lock_timeout_ms: None,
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
            status_file: None,
            program: "cmd.exe".into(),
            args: Vec::new(),
        };
        assert_eq!(
            effective_lock_timeout_ms(&base),
            30_000,
            "short child timeout_ms (2s) must default lock_timeout_ms to at least 30_000ms"
        );

        let mut long_child = base.clone();
        long_child.timeout_ms = Some(20_000);
        assert_eq!(
            effective_lock_timeout_ms(&long_child),
            60_000,
            "default lock_timeout_ms must scale as timeout_ms * 3 when > 30_000ms"
        );

        let mut no_timeout = base.clone();
        no_timeout.timeout_ms = None;
        assert_eq!(effective_lock_timeout_ms(&no_timeout), 30_000);

        let mut explicit = base;
        explicit.lock_timeout_ms = Some(1_500);
        assert_eq!(effective_lock_timeout_ms(&explicit), 1_500);
    }

    #[cfg(windows)]
    #[test]
    fn win32_t1_missing_read_only_path_placeholder_atomic_concurrent_and_recovery() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        // Concurrent worker trampoline: run on a workspace WITHOUT `.codex` and repeatedly try to
        // write `.codex/config.toml` while proving normal workspace writes still succeed.
        if let Ok(ws_raw) = env::var("CODEX_TEST_T1_WORKSPACE") {
            let tag = env::var("CODEX_TEST_T1_TAG").expect("CODEX_TEST_T1_TAG");
            let workspace = PathBuf::from(ws_raw);
            let codex_dir = workspace.join(".codex");
            let codex_cfg = codex_dir.join("config.toml");
            let allowed = workspace.join(format!("allowed_{tag}.txt"));
            let script = format!(
                "(echo TAMPER_PRE_{tag} > \"{cfg}\" 2>nul) & (for /L %i in (1,1,15000) do @cd .) & (echo TAMPER_POST_{tag} > \"{cfg}\" 2>nul) & (echo OK_{tag} > \"{ok}\")",
                tag = tag,
                cfg = codex_cfg.display(),
                ok = allowed.display(),
            );
            let mut cfg = RunConfig::minimal(
                workspace.clone(),
                SandboxMode::WorkspaceWrite,
                "cmd.exe",
                vec!["/d".into(), "/s".into(), "/c".into(), script],
            );
            cfg.timeout_ms = Some(20_000);
            cfg.writable_roots.push(workspace);
            cfg.read_only_paths.push(codex_dir);
            let exit = win32::run_sandboxed(&cfg).expect("T1 worker run_sandboxed must succeed");
            assert_eq!(exit, 0, "T1 worker {tag} final allowed write should exit 0");
            return;
        }

        // Part 1: Single run with missing `.codex` and nested `nested/.codex`.
        let parent = make_test_dir("t1-placeholder");
        let workspace = parent.join("ws");
        let outside = parent.join("outside");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&outside).expect("create outside");

        let codex_dir = workspace.join(".codex");
        let nested_dir = workspace.join("nested");
        let nested_codex = nested_dir.join(".codex");
        assert!(!codex_dir.exists());
        assert!(!nested_dir.exists());

        let before_ws = capture_icacls(&workspace);
        let script = format!(
            "(echo BAD1 > \"{c1}\" 2>nul) & (echo BAD2 > \"{c2}\" 2>nul) & (echo OK_NESTED > \"{ok}\")",
            c1 = codex_dir.join("config.toml").display(),
            c2 = nested_codex.join("config.toml").display(),
            ok = nested_dir.join("allowed.txt").display(),
        );
        let mut single_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), script],
        );
        single_cfg.writable_roots.push(workspace.clone());
        single_cfg.read_only_paths.push(codex_dir.clone());
        single_cfg.read_only_paths.push(nested_codex.clone());

        let exit = win32::run_sandboxed(&single_cfg).expect("T1 single run should succeed");
        assert_eq!(exit, 0);
        assert!(
            !codex_dir.exists(),
            "T1: placeholder .codex must be removed after run"
        );
        assert!(
            !nested_codex.exists(),
            "T1: nested placeholder nested/.codex must be removed after run"
        );
        assert_eq!(
            std::fs::read_to_string(nested_dir.join("allowed.txt"))
                .expect("read nested/allowed.txt")
                .trim(),
            "OK_NESTED",
            "T1: non-protected intermediate dir with child-created file must NOT be removed"
        );
        assert_eq!(
            capture_icacls(&workspace),
            before_ws,
            "T1: workspace DACL must match original after placeholder lifecycle"
        );
        let _ = std::fs::remove_dir_all(&nested_dir);

        // Part 2: Two concurrent OS processes on the SAME workspace WITHOUT `.codex`.
        let exe = env::current_exe().expect("current_exe");
        let mut child_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t1_missing_read_only_path_placeholder_atomic_concurrent_and_recovery",
                "--nocapture",
            ])
            .env("CODEX_TEST_T1_WORKSPACE", &workspace)
            .env("CODEX_TEST_T1_TAG", "A")
            .spawn()
            .expect("spawn T1 worker A");
        let mut child_b = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t1_missing_read_only_path_placeholder_atomic_concurrent_and_recovery",
                "--nocapture",
            ])
            .env("CODEX_TEST_T1_WORKSPACE", &workspace)
            .env("CODEX_TEST_T1_TAG", "B")
            .spawn()
            .expect("spawn T1 worker B");

        let status_a = child_a.wait().expect("wait T1 worker A");
        let status_b = child_b.wait().expect("wait T1 worker B");
        assert!(status_a.success(), "T1 worker A failed: {status_a:?}");
        assert!(status_b.success(), "T1 worker B failed: {status_b:?}");

        assert_eq!(
            std::fs::read_to_string(workspace.join("allowed_A.txt"))
                .expect("read allowed_A.txt")
                .trim(),
            "OK_A"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("allowed_B.txt"))
                .expect("read allowed_B.txt")
                .trim(),
            "OK_B"
        );
        assert!(
            !codex_dir.join("config.toml").exists(),
            "T1: neither concurrent worker may create .codex/config.toml!"
        );
        assert!(
            !codex_dir.exists(),
            "T1: .codex placeholder must be absent after both concurrent runs finish"
        );
        assert_eq!(
            capture_icacls(&workspace),
            before_ws,
            "T1: workspace icacls changed after concurrent placeholder runs"
        );

        // Part 3: Symlink/reparse containment via NTFS junction escaping workspace MUST fail closed.
        let escape_link = workspace.join("escape_link");
        let mklink_out = Command::new("cmd.exe")
            .args([
                "/d",
                "/c",
                "mklink",
                "/J",
                &escape_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .output()
            .expect("create NTFS junction for T1 containment test");
        assert!(
            mklink_out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&mklink_out.stderr)
        );
        let before_outside = capture_icacls(&outside);
        let mut escape_cfg = RunConfig::minimal(
            workspace.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), "exit 0".into()],
        );
        escape_cfg.writable_roots.push(workspace.clone());
        escape_cfg
            .read_only_paths
            .push(escape_link.join(".codex"));
        let err = win32::run_sandboxed(&escape_cfg)
            .expect_err("T1: missing --read-only-path through escaping junction MUST be rejected");
        assert!(
            err.contains("outside all granted roots"),
            "unexpected T1 junction escape error: {err}"
        );
        assert!(
            !outside.join(".codex").exists(),
            "T1: escaping junction target must NEVER have placeholder created inside it"
        );
        assert_eq!(capture_icacls(&outside), before_outside);
        let _ = std::fs::remove_dir(&escape_link);

        // Part 4: Backward-compatible ACL journal JSON parsing + dead-PID placeholder recovery.
        let legacy_json = "{\"pid\": 42, \"sid\": \"S-1-15-2-1-2-3-4-5-6-7\", \"profile_name\": \"old\", \"created_by_us\": false, \"granted_roots\": [], \"protected_paths\": []}";
        let parsed_legacy =
            win32::AclJournalEntry::from_json(legacy_json).expect("legacy journal must parse");
        assert!(
            parsed_legacy.created_placeholders.is_empty(),
            "legacy journal without created_placeholders must default to empty vec"
        );

        let journal_dir = make_test_dir("t1-recovery-journal");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;
        let crashed_profile = format!("codex.py.t1.crash.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&crashed_profile);

        let mut dead_child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dummy process");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        std::fs::create_dir(&codex_dir).expect("simulate crashed placeholder .codex");
        let codex_identity =
            win32::query_dir_identity(&codex_dir).expect("query created placeholder identity");
        let (sid_str, created_by_us, restore_hex) =
            win32::test_helpers_apply_and_protect_for_recovery(
                &workspace,
                &codex_dir,
                &crashed_profile,
            )
            .expect("simulate crashed DACL + placeholder");
        assert!(created_by_us);

        let dead_journal = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: sid_str,
            profile_name: crashed_profile,
            created_by_us: true,
            granted_roots: vec![workspace.clone()],
            protected_paths: vec![win32::JournalProtectedPath {
                path: codex_dir.clone(),
                was_protected: false,
                restore_acl_hex: Some(restore_hex),
            }],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: codex_dir.clone(),
                staging_path: None,
                identity: Some(codex_identity),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let journal_file = journal_dir.join(format!("run-{dead_pid}-1.json"));
        std::fs::write(&journal_file, dead_journal.to_json()).expect("write dead T1 journal");

        let report = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(report.recovered, 1, "expected 1 recovered T1 journal: {report:?}");
        assert!(report.errors.is_empty(), "expected 0 errors in T1 recovery: {report:?}");
        assert!(
            !codex_dir.exists(),
            "T1: dead-PID recovery must remove crashed placeholder directory"
        );
        assert!(!journal_file.exists());
        assert_eq!(capture_icacls(&workspace), before_ws);

        let _ = std::fs::remove_dir_all(&journal_dir);
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[cfg(windows)]
    #[test]
    fn win32_t2_recover_acl_journal_reports_non_notfound_dir_errors_and_nonzero_exit() {
        use std::process::Command;

        if env::var_os("CODEX_TEST_T2_CLI_RECOVER").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            if code == ExitCode::SUCCESS {
                std::process::exit(0);
            }
            std::process::exit(1);
        }

        let dir = make_test_dir("t2-recover-dir-err");
        // 1. Nonexistent directory (NotFound) is still a clean empty recovery.
        let missing_dir = dir.join("does-not-exist-yet");
        let missing_report = win32::recover_acl_journals_in_dir_with_deleter(
            &missing_dir,
            1_000,
            win32::delete_appcontainer_profile,
        );
        assert_eq!(missing_report.recovered, 0);
        assert!(
            missing_report.errors.is_empty(),
            "T2: NotFound journal dir must remain a clean empty recovery: {missing_report:?}"
        );

        // 2. Journal directory path replaced by a regular file MUST report an error.
        let blocking_file = dir.join("journal_dir_replaced_with_file");
        std::fs::write(&blocking_file, "regular-file-not-dir").expect("create regular file");
        let file_report = win32::recover_acl_journals_in_dir_with_deleter(
            &blocking_file,
            1_000,
            win32::delete_appcontainer_profile,
        );
        assert_eq!(file_report.recovered, 0);
        assert!(
            !file_report.errors.is_empty(),
            "T2: regular file at journal dir path must populate report.errors: {file_report:?}"
        );

        // 3. CLI --recover-acl-journal with CODEX_WIN_SANDBOX_JOURNAL_DIR pointing to a regular file
        //    prints JSON with non-empty errors AND exits non-zero.
        let exe = env::current_exe().expect("current_exe");
        let output = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t2_recover_acl_journal_reports_non_notfound_dir_errors_and_nonzero_exit",
                "--nocapture",
            ])
            .env("CODEX_TEST_T2_CLI_RECOVER", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &blocking_file)
            .output()
            .expect("spawn T2 CLI child");
        assert!(
            !output.status.success(),
            "T2: --recover-acl-journal must exit non-zero when journal dir is a regular file"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json_line = stdout
            .lines()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("expected JSON report on stdout, got:\n{stdout}"));
        let parsed = mini_json::parse(json_line).expect("parse T2 JSON report");
        let errs = parsed
            .get("errors")
            .and_then(mini_json::Value::as_array)
            .expect("T2 JSON report must contain errors array");
        assert!(
            !errs.is_empty(),
            "T2: CLI JSON report errors array must be non-empty, got: {json_line}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_t5_concurrent_runs_separate_lock_timeout_from_child_timeout() {
        use std::process::Command;
        use std::time::Duration;

        // Inner AppContainer child trampoline: deterministically sleeps N ms and writes marker.
        if let Ok(sleep_raw) = env::var("CODEX_TEST_T5_INNER_SLEEP_MS") {
            let sleep_ms: u64 = sleep_raw.trim().parse().expect("valid sleep ms");
            let marker = env::var("CODEX_TEST_T5_INNER_MARKER").expect("marker path");
            std::thread::sleep(Duration::from_millis(sleep_ms));
            std::fs::write(marker.trim(), "SLEEP_OK").expect("write marker inside AppContainer");
            std::process::exit(0);
        }

        // Outer sibling worker trampoline: invokes run_sandboxed on the shared workspace.
        if let Ok(ws_raw) = env::var("CODEX_TEST_T5_WORKER_WORKSPACE") {
            let tag = env::var("CODEX_TEST_T5_WORKER_TAG").expect("tag");
            let sleep_ms = env::var("CODEX_TEST_T5_WORKER_SLEEP_MS").expect("sleep_ms");
            let timeout_ms: u32 = env::var("CODEX_TEST_T5_WORKER_TIMEOUT_MS")
                .expect("timeout_ms")
                .parse()
                .expect("u32 timeout_ms");
            let lock_timeout_ms: Option<u64> = env::var("CODEX_TEST_T5_WORKER_LOCK_TIMEOUT_MS")
                .ok()
                .and_then(|v| v.parse().ok());
            let status_file = env::var("CODEX_TEST_T5_WORKER_STATUS_FILE")
                .ok()
                .map(PathBuf::from);

            let workspace = PathBuf::from(ws_raw);
            let exe = env::current_exe().expect("current_exe");
            let exe_dir = exe.parent().expect("exe parent").to_path_buf();
            let marker = workspace.join(format!("ok_{tag}.txt"));
            let inner_cmd = format!(
                "set CODEX_TEST_T5_INNER_SLEEP_MS={sleep_ms}&& set CODEX_TEST_T5_INNER_MARKER={}&& \"{}\" --exact tests::win32_t5_concurrent_runs_separate_lock_timeout_from_child_timeout --nocapture",
                marker.display(),
                exe.display(),
            );
            let mut cfg = RunConfig::minimal(
                workspace.clone(),
                SandboxMode::WorkspaceWrite,
                "cmd.exe",
                vec!["/d".into(), "/s".into(), "/c".into(), inner_cmd],
            );
            cfg.timeout_ms = Some(timeout_ms);
            cfg.lock_timeout_ms = lock_timeout_ms;
            cfg.status_file = status_file;
            cfg.readable_roots.push(exe_dir);
            cfg.writable_roots.push(workspace);

            let exit = win32::run_sandboxed(&cfg).expect("T5 worker run_sandboxed returned Err");
            std::process::exit(exit);
        }

        let workspace = make_test_dir("t5-concurrent-timeout");
        let status_dir = make_test_dir("t5-status");
        let exe = env::current_exe().expect("current_exe");

        // Part 1: Two concurrent runs each sleeping 1.6s with --timeout-ms 2500 (default lock
        // timeout >= 30s) MUST BOTH execute and succeed!
        let child_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t5_concurrent_runs_separate_lock_timeout_from_child_timeout",
                "--nocapture",
            ])
            .env("CODEX_TEST_T5_WORKER_WORKSPACE", &workspace)
            .env("CODEX_TEST_T5_WORKER_TAG", "A")
            .env("CODEX_TEST_T5_WORKER_SLEEP_MS", "1600")
            .env("CODEX_TEST_T5_WORKER_TIMEOUT_MS", "2500")
            .spawn()
            .expect("spawn T5 worker A");
        let child_b = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t5_concurrent_runs_separate_lock_timeout_from_child_timeout",
                "--nocapture",
            ])
            .env("CODEX_TEST_T5_WORKER_WORKSPACE", &workspace)
            .env("CODEX_TEST_T5_WORKER_TAG", "B")
            .env("CODEX_TEST_T5_WORKER_SLEEP_MS", "1600")
            .env("CODEX_TEST_T5_WORKER_TIMEOUT_MS", "2500")
            .spawn()
            .expect("spawn T5 worker B");

        let out_a = child_a.wait_with_output().expect("wait T5 worker A");
        let out_b = child_b.wait_with_output().expect("wait T5 worker B");
        assert!(
            out_a.status.success(),
            "T5 worker A must succeed: status={:?}\nstderr:\n{}",
            out_a.status,
            String::from_utf8_lossy(&out_a.stderr)
        );
        assert!(
            out_b.status.success(),
            "T5 worker B must succeed after waiting for lock: status={:?}\nstderr:\n{}",
            out_b.status,
            String::from_utf8_lossy(&out_b.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("ok_A.txt"))
                .expect("read ok_A.txt")
                .trim(),
            "SLEEP_OK"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("ok_B.txt"))
                .expect("read ok_B.txt")
                .trim(),
            "SLEEP_OK"
        );

        // Part 2: Explicit short --lock-timeout-ms times out with exit 124 and writes
        // lock_timed_out=true, timed_out=true, exit_code=124 to --status-file.
        let lock_status = status_dir.join("lock_timeout.json");
        let mut holder = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t5_concurrent_runs_separate_lock_timeout_from_child_timeout",
                "--nocapture",
            ])
            .env("CODEX_TEST_T5_WORKER_WORKSPACE", &workspace)
            .env("CODEX_TEST_T5_WORKER_TAG", "HOLD")
            .env("CODEX_TEST_T5_WORKER_SLEEP_MS", "1800")
            .env("CODEX_TEST_T5_WORKER_TIMEOUT_MS", "5000")
            .spawn()
            .expect("spawn T5 holder");
        // Give holder a brief moment to acquire CrossProcessAclLock.
        std::thread::sleep(Duration::from_millis(250));
        let waiter_out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t5_concurrent_runs_separate_lock_timeout_from_child_timeout",
                "--nocapture",
            ])
            .env("CODEX_TEST_T5_WORKER_WORKSPACE", &workspace)
            .env("CODEX_TEST_T5_WORKER_TAG", "WAIT")
            .env("CODEX_TEST_T5_WORKER_SLEEP_MS", "100")
            .env("CODEX_TEST_T5_WORKER_TIMEOUT_MS", "5000")
            .env("CODEX_TEST_T5_WORKER_LOCK_TIMEOUT_MS", "200")
            .env("CODEX_TEST_T5_WORKER_STATUS_FILE", &lock_status)
            .output()
            .expect("run T5 short lock-timeout waiter");
        let holder_status = holder.wait().expect("wait T5 holder");
        assert!(holder_status.success(), "T5 holder failed: {holder_status:?}");

        assert_eq!(
            waiter_out.status.code(),
            Some(124),
            "T5: lock timeout must exit with code 124, got {:?}\nstderr:\n{}",
            waiter_out.status,
            String::from_utf8_lossy(&waiter_out.stderr)
        );
        let waiter_stderr = String::from_utf8_lossy(&waiter_out.stderr);
        assert!(
            waiter_stderr.contains("sandbox_lock_timeout"),
            "T5: lock timeout must emit sandbox_lock_timeout JSON on stderr, got:\n{waiter_stderr}"
        );
        let lock_json =
            std::fs::read_to_string(&lock_status).expect("read lock timeout status file");
        let parsed = mini_json::parse(&lock_json).expect("parse lock timeout status JSON");
        assert_eq!(parsed.get("exit_code").and_then(mini_json::Value::as_u64), Some(124));
        assert_eq!(parsed.get("timed_out").and_then(mini_json::Value::as_bool), Some(true));
        assert_eq!(
            parsed.get("lock_timed_out").and_then(mini_json::Value::as_bool),
            Some(true)
        );
        assert!(
            parsed
                .get("error")
                .and_then(mini_json::Value::as_str)
                .unwrap_or("")
                .contains("timed out after 200 ms"),
            "T5: lock timeout status file missing error details: {lock_json}"
        );

        let _ = std::fs::remove_dir_all(&workspace);
        let _ = std::fs::remove_dir_all(&status_dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_t8_acl_guard_finish_surfaces_profile_and_journal_errors() {
        let dir = make_test_dir("t8-acl-guard-finish");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&journal_dir).expect("create journals dir");

        // 1. Profile deletion failure: finish() returns Err with exact profile error AND
        //    retains rewritten profile-only journal on disk.
        let profile1 = win32::AppContainerProfile::create_or_open(None).expect("create profile 1");
        let mut guard1 =
            win32::AclGuard::new_in_journal_dir(profile1, &journal_dir).expect("create guard 1");
        let jp1 = guard1.journal_path().expect("journal path 1").to_path_buf();
        guard1
            .profile_mut()
            .set_test_delete_error("simulated T8 DeleteAppContainerProfile HRESULT 0x80070005");
        let err1 = guard1
            .finish()
            .expect_err("T8: finish() must surface profile deletion failure");
        assert!(
            err1.contains("simulated T8 DeleteAppContainerProfile HRESULT 0x80070005"),
            "T8: exact profile error must be preserved, got: {err1}"
        );
        assert!(jp1.exists(), "T8: profile-only journal must remain on disk");
        let retained1 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp1).expect("read retained journal 1"),
        )
        .expect("parse retained journal 1");
        assert!(retained1.granted_roots.is_empty());
        assert!(retained1.protected_paths.is_empty());
        assert!(retained1.created_placeholders.is_empty());
        assert!(retained1.created_by_us);

        // 2. Profile deletion failure + failed profile-only journal rewrite: finish() returns Err
        //    containing BOTH the profile-delete error AND the journal-rewrite error!
        let blocking_file = dir.join("not_a_dir.txt");
        std::fs::write(&blocking_file, "blocker").expect("create blocking file");
        let profile2 = win32::AppContainerProfile::create_or_open(None).expect("create profile 2");
        let mut guard2 =
            win32::AclGuard::new_in_journal_dir(profile2, &journal_dir).expect("create guard 2");
        let jp2_orig = guard2.journal_path().expect("journal path 2").to_path_buf();
        guard2
            .profile_mut()
            .set_test_delete_error("simulated T8 profile err #2");
        guard2.set_journal_path(blocking_file.join("unwritable.json"));
        let err2 = guard2
            .finish()
            .expect_err("T8: finish() must surface both profile delete and journal rewrite errors");
        assert!(
            err2.contains("simulated T8 profile err #2"),
            "T8: missing profile error in combined Err: {err2}"
        );
        assert!(
            err2.contains("failed to rewrite retained ACL journal"),
            "T8: missing journal-rewrite error in combined Err: {err2}"
        );
        let _ = std::fs::remove_file(&jp2_orig);

        // 3. Clean profile deletion + failed journal file deletion (journal path replaced with
        //    a non-empty directory so fs::remove_file fails): finish() returns Err!
        let profile3 = win32::AppContainerProfile::create_or_open(None).expect("create profile 3");
        let guard3 =
            win32::AclGuard::new_in_journal_dir(profile3, &journal_dir).expect("create guard 3");
        let jp3 = guard3.journal_path().expect("journal path 3").to_path_buf();
        std::fs::remove_file(&jp3).expect("remove original journal 3");
        std::fs::create_dir(&jp3).expect("replace journal 3 with directory");
        std::fs::write(jp3.join("keep.txt"), "keep").expect("make directory non-empty");
        let err3 = guard3
            .finish()
            .expect_err("T8: finish() must surface journal removal failure");
        assert!(
            err3.contains("failed to remove ACL journal"),
            "T8: missing journal removal error, got: {err3}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_t9_unwritable_status_file_preserves_real_timeout_via_stderr_fallback() {
        use std::process::Command;

        if let Ok(mode) = env::var("CODEX_TEST_T9_EXEC_MODE") {
            let ws = PathBuf::from(env::var("CODEX_TEST_T9_WS").expect("ws"));
            let status_file = PathBuf::from(env::var("CODEX_TEST_T9_STATUS_FILE").expect("sf"));
            let mut cfg = if mode == "timeout" {
                let mut c = RunConfig::minimal(
                    ws,
                    SandboxMode::ReadOnly,
                    "cmd.exe",
                    vec![
                        "/d".into(),
                        "/s".into(),
                        "/c".into(),
                        "for /L %i in (1,1,5000000) do @cd .".into(),
                    ],
                );
                c.timeout_ms = Some(300);
                c
            } else {
                let mut c = RunConfig::minimal(
                    ws,
                    SandboxMode::ReadOnly,
                    "cmd.exe",
                    vec!["/d".into(), "/s".into(), "/c".into(), "exit 0".into()],
                );
                c.timeout_ms = Some(5_000);
                c
            };
            cfg.status_file = Some(status_file);
            match win32::run_sandboxed(&cfg) {
                Ok(code) => std::process::exit(code),
                Err(err) => {
                    eprintln!("{}", format_json_error("sandbox_execution_failed", &err));
                    std::process::exit(1);
                }
            }
        }

        let dir = make_test_dir("t9-unwritable-status");
        let workspace = dir.join("ws");
        std::fs::create_dir_all(&workspace).expect("create ws");
        // Status file path placed under a regular file so write_status_file_atomic fails.
        let blocking_file = dir.join("blocking_regular_file.txt");
        std::fs::write(&blocking_file, "not-a-dir").expect("create blocking file");
        let unwritable_status = blocking_file.join("status.json");

        let exe = env::current_exe().expect("current_exe");

        // 1. Real timeout + unwritable --status-file MUST return exit code 124 AND emit
        //    CODEX_SANDBOX_STATUS:{"exit_code":124,"timed_out":true,"lock_timed_out":false,...}
        let timeout_out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t9_unwritable_status_file_preserves_real_timeout_via_stderr_fallback",
                "--nocapture",
            ])
            .env("CODEX_TEST_T9_EXEC_MODE", "timeout")
            .env("CODEX_TEST_T9_WS", &workspace)
            .env("CODEX_TEST_T9_STATUS_FILE", &unwritable_status)
            .output()
            .expect("spawn T9 timeout child");
        assert_eq!(
            timeout_out.status.code(),
            Some(124),
            "T9: real timeout with unwritable status file must preserve exit code 124, stderr:\n{}",
            String::from_utf8_lossy(&timeout_out.stderr)
        );
        let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
        let fallback_line = timeout_stderr
            .lines()
            .find_map(|line| line.strip_prefix("CODEX_SANDBOX_STATUS:"))
            .unwrap_or_else(|| {
                panic!("T9: missing CODEX_SANDBOX_STATUS fallback line on stderr:\n{timeout_stderr}")
            });
        let parsed = mini_json::parse(fallback_line).expect("parse CODEX_SANDBOX_STATUS JSON");
        assert_eq!(parsed.get("exit_code").and_then(mini_json::Value::as_u64), Some(124));
        assert_eq!(parsed.get("timed_out").and_then(mini_json::Value::as_bool), Some(true));
        assert_eq!(
            parsed.get("lock_timed_out").and_then(mini_json::Value::as_bool),
            Some(false)
        );
        assert!(
            !parsed
                .get("status_file_error")
                .and_then(mini_json::Value::as_str)
                .unwrap_or("")
                .is_empty(),
            "T9: status_file_error must be non-empty: {fallback_line}"
        );

        // 2. Normal exit 0 + unwritable --status-file MUST emit CODEX_SANDBOX_STATUS with
        //    timed_out=false and return non-zero exit code 1.
        let normal_out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_t9_unwritable_status_file_preserves_real_timeout_via_stderr_fallback",
                "--nocapture",
            ])
            .env("CODEX_TEST_T9_EXEC_MODE", "normal")
            .env("CODEX_TEST_T9_WS", &workspace)
            .env("CODEX_TEST_T9_STATUS_FILE", &unwritable_status)
            .output()
            .expect("spawn T9 normal child");
        assert_eq!(
            normal_out.status.code(),
            Some(1),
            "T9: unwritable status file on non-timeout must exit 1, stderr:\n{}",
            String::from_utf8_lossy(&normal_out.stderr)
        );
        let normal_stderr = String::from_utf8_lossy(&normal_out.stderr);
        let normal_line = normal_stderr
            .lines()
            .find_map(|line| line.strip_prefix("CODEX_SANDBOX_STATUS:"))
            .unwrap_or_else(|| {
                panic!("T9: missing CODEX_SANDBOX_STATUS fallback line on stderr:\n{normal_stderr}")
            });
        let normal_parsed =
            mini_json::parse(normal_line).expect("parse normal CODEX_SANDBOX_STATUS JSON");
        assert_eq!(
            normal_parsed.get("exit_code").and_then(mini_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            normal_parsed
                .get("timed_out")
                .and_then(mini_json::Value::as_bool),
            Some(false)
        );
        assert_eq!(
            normal_parsed
                .get("lock_timed_out")
                .and_then(mini_json::Value::as_bool),
            Some(false)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_u1_placeholder_identity_protects_replacement_dir_and_acls() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        if env::var_os("CODEX_TEST_U1_CLI_RECOVER").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            if code == ExitCode::SUCCESS {
                std::process::exit(0);
            }
            std::process::exit(1);
        }

        let dir = make_test_dir("u1-placeholder-identity");
        let workspace = dir.join("ws");
        let outside = dir.join("outside");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&outside).expect("create outside");
        std::fs::create_dir_all(&journal_dir).expect("create journals");
        let before_ws = capture_icacls(&workspace);

        let spawn_dead_pid = || {
            let mut child = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 0"])
                .spawn()
                .expect("spawn dummy dead pid");
            let pid = child.id();
            let _ = child.wait();
            pid
        };

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;

        // 1. Replacement empty directory at the exact same path MUST NOT be deleted by
        //    --recover-acl-journal, and its custom ACLs MUST NOT be clobbered!
        let codex_dir = workspace.join(".codex");
        std::fs::create_dir(&codex_dir).expect("create original placeholder .codex");
        let orig_identity =
            win32::query_dir_identity(&codex_dir).expect("query original .codex identity");
        let profile_a = format!("codex.py.u1.repl.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&profile_a);
        let (sid_a, created_a, restore_hex_a) = win32::test_helpers_apply_and_protect_for_recovery(
            &workspace,
            &codex_dir,
            &profile_a,
        )
        .expect("simulate crashed run A");
        assert!(created_a);

        // Simulate user removing old placeholder and immediately creating a brand-new empty
        // replacement directory (even within NTFS tunneling window) with custom protected ACLs.
        std::fs::remove_dir(&codex_dir).expect("remove original placeholder .codex");
        std::fs::create_dir(&codex_dir).expect("create replacement empty .codex");
        let repl_identity =
            win32::query_dir_identity(&codex_dir).expect("query replacement .codex identity");
        assert_ne!(
            orig_identity, repl_identity,
            "U1: fresh replacement dir at same path must have distinct Win32 DirIdentity"
        );
        // Disable inheritance on replacement dir to give it a distinctive custom ACL.
        let icacls_custom = Command::new("icacls")
            .args([codex_dir.to_string_lossy().as_ref(), "/inheritance:d"])
            .output()
            .expect("set custom protected ACL on replacement dir");
        assert!(icacls_custom.status.success());
        let before_repl_icacls = capture_icacls(&codex_dir);

        let dead_pid_a = spawn_dead_pid();
        let journal_a = win32::AclJournalEntry {
            pid: dead_pid_a,
            pid_creation_time: Some(1),
            sid: sid_a,
            profile_name: profile_a,
            created_by_us: true,
            granted_roots: vec![workspace.clone()],
            protected_paths: vec![win32::JournalProtectedPath {
                path: codex_dir.clone(),
                was_protected: false,
                restore_acl_hex: Some(restore_hex_a),
            }],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: codex_dir.clone(),
                staging_path: None,
                identity: Some(orig_identity),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let journal_file_a = journal_dir.join(format!("run-{dead_pid_a}-1.json"));
        std::fs::write(&journal_file_a, journal_a.to_json()).expect("write U1 journal A");

        let exe = env::current_exe().expect("current_exe");
        let out_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_u1_placeholder_identity_protects_replacement_dir_and_acls",
                "--nocapture",
            ])
            .env("CODEX_TEST_U1_CLI_RECOVER", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("run --recover-acl-journal for U1 replacement");
        assert!(
            out_a.status.success(),
            "U1: --recover-acl-journal must exit 0 for replaced placeholder, stdout={} stderr={}",
            String::from_utf8_lossy(&out_a.stdout),
            String::from_utf8_lossy(&out_a.stderr)
        );
        let stdout_a = String::from_utf8_lossy(&out_a.stdout);
        let json_line_a = stdout_a
            .lines()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("expected JSON report, got:\n{stdout_a}"));
        let parsed_a = mini_json::parse(json_line_a).expect("parse U1 JSON report");
        assert_eq!(
            parsed_a.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "U1: expected recovered=1, got {json_line_a}"
        );
        assert_eq!(
            parsed_a
                .get("errors")
                .and_then(mini_json::Value::as_array)
                .map(<[mini_json::Value]>::len),
            Some(0),
            "U1: expected errors=[], got {json_line_a}"
        );
        assert!(
            codex_dir.exists(),
            "U1: replacement empty .codex directory MUST still exist after recovery"
        );
        assert_eq!(
            capture_icacls(&codex_dir),
            before_repl_icacls,
            "U1: replacement directory ACLs MUST NOT be clobbered by recovery"
        );
        assert!(!journal_file_a.exists(), "U1: journal must be removed after releasing ownership");
        assert_eq!(capture_icacls(&workspace), before_ws);
        std::fs::remove_dir(&codex_dir).expect("clean up replacement .codex");

        // 2. Original (non-replaced) placeholder directory IS verified and deleted cleanly!
        std::fs::create_dir(&codex_dir).expect("create original non-replaced .codex");
        let non_replaced_id =
            win32::query_dir_identity(&codex_dir).expect("query non-replaced .codex identity");
        let profile_b = format!("codex.py.u1.orig.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&profile_b);
        let (sid_b, created_b, restore_hex_b) = win32::test_helpers_apply_and_protect_for_recovery(
            &workspace,
            &codex_dir,
            &profile_b,
        )
        .expect("simulate crashed run B");
        assert!(created_b);
        let dead_pid_b = spawn_dead_pid();
        let journal_b = win32::AclJournalEntry {
            pid: dead_pid_b,
            pid_creation_time: Some(1),
            sid: sid_b,
            profile_name: profile_b,
            created_by_us: true,
            granted_roots: vec![workspace.clone()],
            protected_paths: vec![win32::JournalProtectedPath {
                path: codex_dir.clone(),
                was_protected: false,
                restore_acl_hex: Some(restore_hex_b),
            }],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: codex_dir.clone(),
                staging_path: None,
                identity: Some(non_replaced_id),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let journal_file_b = journal_dir.join(format!("run-{dead_pid_b}-2.json"));
        std::fs::write(&journal_file_b, journal_b.to_json()).expect("write U1 journal B");
        let report_b = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(report_b.recovered, 1, "U1: original placeholder recovery failed: {report_b:?}");
        assert!(report_b.errors.is_empty(), "U1: unexpected errors: {report_b:?}");
        assert!(
            !codex_dir.exists(),
            "U1: non-replaced original placeholder .codex MUST be deleted cleanly"
        );
        assert_eq!(capture_icacls(&workspace), before_ws);

        // 3. Legacy journal with only created_placeholders: [String] (NO identity, NO pid_creation_time)
        //    MUST NOT delete directory blindly!
        std::fs::create_dir(&codex_dir).expect("create dir for legacy journal test");
        let mut report_c = None;
        for attempt in 0..6u32 {
            let dead_pid_c = spawn_dead_pid();
            let legacy_json = format!(
                "{{\"pid\": {dead_pid_c}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-7\", \"profile_name\": \"\", \"created_by_us\": false, \"granted_roots\": [], \"protected_paths\": [], \"created_placeholders\": [\"{}\"]}}",
                json_escape(&codex_dir.to_string_lossy())
            );
            let parsed_legacy =
                win32::AclJournalEntry::from_json(&legacy_json).expect("parse legacy U1 journal");
            assert_eq!(parsed_legacy.created_placeholders.len(), 1);
            assert!(parsed_legacy.created_placeholders[0].identity.is_none());
            assert!(parsed_legacy.pid_creation_time.is_none());
            let journal_file_c = journal_dir.join(format!("run-{dead_pid_c}-3-{attempt}.json"));
            std::fs::write(&journal_file_c, legacy_json).expect("write legacy journal");
            let rep = win32::recover_acl_journals_in_dir(&journal_dir);
            if rep.skipped_alive == 1 && journal_file_c.exists() {
                let _ = std::fs::remove_file(&journal_file_c);
                continue;
            }
            report_c = Some(rep);
            break;
        }
        let report_c = report_c.expect("legacy journal recovery should run without PID recycling");
        assert_eq!(report_c.recovered, 1, "legacy journal recovery should release cleanly: {report_c:?}");
        assert!(report_c.errors.is_empty(), "legacy journal recovery must not error: {report_c:?}");
        assert!(
            codex_dir.exists(),
            "U1: legacy journal lacking identity MUST NOT blindly delete directory"
        );
        std::fs::remove_dir(&codex_dir).expect("remove legacy test dir");

        // 4. While AclGuard holds the exclusive FILE_DELETE_ON_CLOSE handle on `.codex`, external
        //    removal/replacement with a junction is blocked by NT kernel (ERROR_SHARING_VIOLATION).
        //    And when a dead-PID journal references a path later replaced by a reparse point (NTFS
        //    junction), `query_dir_identity` rejects it and recovery preserves the junction cleanly!
        let profile_d = win32::AppContainerProfile::create_or_open(None).expect("create profile D");
        let mut guard_d =
            win32::AclGuard::new_in_journal_dir(profile_d, &journal_dir).expect("create guard D");
        let ensured = guard_d
            .ensure_placeholder_dir(&codex_dir, std::slice::from_ref(&workspace))
            .expect("ensure_placeholder_dir");
        assert_eq!(ensured, codex_dir);
        let orig_d_id = win32::query_dir_identity(&codex_dir).expect("query guard_d .codex id");
        let rm_while_held = std::fs::remove_dir(&codex_dir)
            .expect_err("V8: remove_dir MUST fail while AclGuard holds exclusive placeholder handle");
        assert_eq!(
            rm_while_held.raw_os_error(),
            Some(32),
            "V8: expected ERROR_SHARING_VIOLATION (32), got {rm_while_held:?}"
        );
        guard_d
            .finish()
            .expect("AclGuard::finish must atomically remove held placeholder");
        assert!(!codex_dir.exists(), "held placeholder must be deleted on finish");

        // Now place a junction pointing to `outside` at `codex_dir` and verify recovery rejects &
        // preserves it cleanly without following or deleting it.
        let mklink_out = Command::new("cmd.exe")
            .args([
                "/d",
                "/c",
                "mklink",
                "/J",
                &codex_dir.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .output()
            .expect("create junction replacement");
        assert!(mklink_out.status.success());
        assert_eq!(
            win32::query_dir_identity(&codex_dir).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData,
            "U1: query_dir_identity MUST reject reparse points"
        );
        let dead_pid_d = spawn_dead_pid();
        let journal_d = win32::AclJournalEntry {
            pid: dead_pid_d,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-8".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: codex_dir.clone(),
                staging_path: None,
                identity: Some(orig_d_id),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let jf_d = journal_dir.join(format!("run-{dead_pid_d}-4.json"));
        std::fs::write(&jf_d, journal_d.to_json()).expect("write junction recovery journal");
        let report_d = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(report_d.recovered, 1, "U1: junction recovery must release ownership cleanly: {report_d:?}");
        assert!(report_d.errors.is_empty(), "U1: unexpected errors: {report_d:?}");
        assert!(
            std::fs::symlink_metadata(&codex_dir).is_ok(),
            "U1: junction replacement must NOT be deleted by recovery"
        );
        std::fs::remove_dir(&codex_dir).expect("remove test junction");

        // 5. ensure_placeholder_dir rolls back just-created dir and fails closed if journal persist fails.
        let blocking_file = dir.join("unwritable_journal_parent.txt");
        std::fs::write(&blocking_file, "blocker").expect("create blocking file");
        let profile_e = win32::AppContainerProfile::create_or_open(None).expect("create profile E");
        let mut guard_e =
            win32::AclGuard::new_in_journal_dir(profile_e, &journal_dir).expect("create guard E");
        let orig_jp_e = guard_e.journal_path().expect("jp E").to_path_buf();
        guard_e.set_journal_path(blocking_file.join("fail.json"));
        let ensure_err = guard_e
            .ensure_placeholder_dir(&codex_dir, std::slice::from_ref(&workspace))
            .expect_err("U1: ensure_placeholder_dir must fail closed when journal persist fails");
        assert!(
            ensure_err.contains("ACL journal") || ensure_err.contains("MoveFileExW"),
            "unexpected persist-failure error: {ensure_err}"
        );
        assert!(
            !codex_dir.exists(),
            "U1: just-created placeholder dir must be immediately rolled back on journal persist failure"
        );
        assert_eq!(
            std::fs::read_dir(&workspace)
                .expect("read ws after persist failure")
                .count(),
            0,
            "U1b: failed Stage 1 journal persist must not leak any staging or target dir"
        );
        guard_e.set_journal_path(orig_jp_e);
        guard_e.finish().expect("finish guard E");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_u5_concurrent_recover_acl_journal_is_serialized_and_idempotent() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        if env::var_os("CODEX_TEST_U5_CLI_RECOVER").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            if code == ExitCode::SUCCESS {
                std::process::exit(0);
            }
            std::process::exit(1);
        }

        let dir = make_test_dir("u5-concurrent-recover");
        let workspace = dir.join("ws");
        let git_dir = workspace.join(".git");
        let codex_dir = workspace.join(".codex");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&git_dir).expect("create .git");
        std::fs::create_dir_all(&journal_dir).expect("create journals");
        let before_ws = capture_icacls(&workspace);
        let before_git = capture_icacls(&git_dir);

        let exe = env::current_exe().expect("current_exe");

        for round in 0..3u32 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
                % 1_000_000_000;
            let profile_name = format!(
                "codex.py.u5.conc.{}.{round}.{nonce}",
                std::process::id()
            );
            let _ = win32::delete_appcontainer_profile(&profile_name);

            let mut dead_child = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 0"])
                .spawn()
                .expect("spawn dummy dead process");
            let dead_pid = dead_child.id();
            let _ = dead_child.wait();

            std::fs::create_dir(&codex_dir).expect("create crashed placeholder .codex");
            let codex_id = win32::query_dir_identity(&codex_dir).expect("query .codex id");

            let (sid_str, created_by_us, restore_hex) =
                win32::test_helpers_apply_and_protect_for_recovery(
                    &workspace,
                    &git_dir,
                    &profile_name,
                )
                .expect("simulate crashed DACLs for U5");
            assert!(created_by_us);

            let dead_journal = win32::AclJournalEntry {
                pid: dead_pid,
                pid_creation_time: Some(1),
                sid: sid_str,
                profile_name,
                created_by_us: true,
                granted_roots: vec![workspace.clone()],
                protected_paths: vec![win32::JournalProtectedPath {
                    path: git_dir.clone(),
                    was_protected: false,
                    restore_acl_hex: Some(restore_hex),
                }],
                created_placeholders: vec![win32::JournalPlaceholder {
                    path: codex_dir.clone(),
                    staging_path: None,
                    identity: Some(codex_id),
                    pending_create: false,
                    unconfirmed_post_drop: false,
                }],
            };
            let journal_file = journal_dir.join(format!("run-{dead_pid}-{round}.json"));
            std::fs::write(&journal_file, dead_journal.to_json()).expect("write U5 dead journal");

            // Spawn 8 concurrent --recover-acl-journal OS processes simultaneously!
            let mut children = Vec::with_capacity(8);
            for _ in 0..8 {
                let child = Command::new(&exe)
                    .args([
                        "--exact",
                        "tests::win32_u5_concurrent_recover_acl_journal_is_serialized_and_idempotent",
                        "--nocapture",
                    ])
                    .env("CODEX_TEST_U5_CLI_RECOVER", "1")
                    .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("spawn concurrent --recover-acl-journal worker");
                children.push(child);
            }

            let mut total_recovered: u64 = 0;
            for (idx, child) in children.into_iter().enumerate() {
                let out = child.wait_with_output().expect("wait U5 worker");
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    out.status.success(),
                    "U5 round {round} worker {idx} exited non-zero {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    out.status
                );
                let json_line = stdout
                    .lines()
                    .find(|l| l.trim_start().starts_with('{'))
                    .unwrap_or_else(|| {
                        panic!("U5 round {round} worker {idx} missing JSON stdout:\n{stdout}")
                    });
                let parsed = mini_json::parse(json_line).expect("parse U5 worker JSON");
                let errs = parsed
                    .get("errors")
                    .and_then(mini_json::Value::as_array)
                    .expect("U5 worker JSON missing errors array");
                assert!(
                    errs.is_empty(),
                    "U5 round {round} worker {idx} reported errors: {json_line}"
                );
                let rec = parsed
                    .get("recovered")
                    .and_then(mini_json::Value::as_u64)
                    .expect("U5 worker JSON missing recovered count");
                total_recovered += rec;
            }

            assert_eq!(
                total_recovered, 1,
                "U5 round {round}: exactly 1 of the 8 concurrent recovery processes must recover the journal"
            );
            assert!(
                !journal_file.exists(),
                "U5 round {round}: journal file must be deleted"
            );
            assert!(
                !codex_dir.exists(),
                "U5 round {round}: crashed placeholder must be removed"
            );
            assert_eq!(
                capture_icacls(&workspace),
                before_ws,
                "U5 round {round}: workspace DACL mismatch after concurrent recovery"
            );
            assert_eq!(
                capture_icacls(&git_dir),
                before_git,
                "U5 round {round}: .git DACL mismatch after concurrent recovery"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_u6_descendant_rw_regrade_over_ancestor_ro_and_clean_icacls() {
        let dir = make_test_dir("u6-descendant-rw-regrade");
        let external = dir.join("external");
        let nested = external.join("nested");
        let deep = nested.join("deep");
        let deep_git = deep.join(".git");
        let deep_env = deep.join(".env");
        std::fs::create_dir_all(&deep_git).expect("create external/nested/deep/.git");

        let nested_read = nested.join("read.txt");
        let deep_existing = deep.join("existing.txt");
        let deep_git_head = deep_git.join("HEAD");
        std::fs::write(&nested_read, "NESTED_READ_OK\n").expect("write nested/read.txt");
        std::fs::write(&deep_existing, "BEFORE_REGRADE\n").expect("write deep/existing.txt");
        std::fs::write(&deep_git_head, "ref: refs/heads/main\n").expect("write deep/.git/HEAD");
        std::fs::write(&deep_env, "TOP_SECRET=1\n").expect("write deep/.env");

        let before_external = capture_icacls(&external);
        let before_nested = capture_icacls(&nested);
        let before_deep = capture_icacls(&deep);
        let before_deep_git = capture_icacls(&deep_git);
        let before_deep_env = capture_icacls(&deep_env);

        let external_ok = external.join("ok.txt");
        let nested_blocked = nested.join("blocked.txt");
        let deep_regraded = deep.join("regraded.txt");
        let deep_git_blocked = deep_git.join("blocked.txt");
        let nested_read_probe = deep.join("nested_read_echo.txt");
        let env_read_probe = deep.join("env_leaked.txt");

        let script = format!(
            "(echo EXT_OK > \"{ext_ok}\") & \
             (type \"{n_read}\" > \"{n_read_out}\") & \
             (echo NO > \"{n_blk}\" 2>nul) & \
             (echo DEEP_REGRADED_OK > \"{d_ok}\") & \
             (echo AFTER_REGRADE > \"{d_exist}\") & \
             (echo NO > \"{dg_blk}\" 2>nul) & \
             (type \"{d_env}\" 1>nul 2>nul && echo LEAKED > \"{env_out}\") & \
             exit /b 0",
            ext_ok = external_ok.display(),
            n_read = nested_read.display(),
            n_read_out = nested_read_probe.display(),
            n_blk = nested_blocked.display(),
            d_ok = deep_regraded.display(),
            d_exist = deep_existing.display(),
            dg_blk = deep_git_blocked.display(),
            d_env = deep_env.display(),
            env_out = env_read_probe.display(),
        );

        let mut cfg = RunConfig::minimal(
            external.clone(),
            SandboxMode::WorkspaceWrite,
            "cmd.exe",
            vec!["/d".into(), "/s".into(), "/c".into(), script],
        );
        // Supply rules in adversarial order to prove depth-ascending sorting + equal-depth precedence.
        cfg.writable_roots.push(deep.clone());
        cfg.writable_roots.push(external.clone());
        cfg.read_only_paths.push(deep_git.clone());
        cfg.read_only_paths.push(nested.clone());
        cfg.deny_paths.push(deep_env.clone());

        let exit = win32::run_sandboxed(&cfg).expect("U6 run_sandboxed should succeed");
        assert_eq!(exit, 0);

        assert_eq!(
            std::fs::read_to_string(&external_ok)
                .expect("external/ok.txt must be written")
                .trim(),
            "EXT_OK",
            "U6: writing external/ok.txt MUST succeed"
        );
        assert!(
            !nested_blocked.exists(),
            "U6: writing external/nested/blocked.txt MUST fail (Access is denied)"
        );
        assert_eq!(
            std::fs::read_to_string(&nested_read_probe)
                .expect("reading external/nested/read.txt must succeed")
                .trim(),
            "NESTED_READ_OK",
            "U6: reading external/nested/read.txt MUST succeed"
        );
        assert_eq!(
            std::fs::read_to_string(&deep_regraded)
                .expect("external/nested/deep/regraded.txt must be written")
                .trim(),
            "DEEP_REGRADED_OK",
            "U6: writing external/nested/deep/regraded.txt MUST succeed"
        );
        assert_eq!(
            std::fs::read_to_string(&deep_existing)
                .expect("external/nested/deep/existing.txt must be overwritten")
                .trim(),
            "AFTER_REGRADE",
            "U6: overwriting existing file under regraded RW root MUST succeed"
        );
        assert!(
            !deep_git_blocked.exists(),
            "U6: deeper --read-only-path external/nested/deep/.git MUST remain strictly read-only"
        );
        assert!(
            !env_read_probe.exists(),
            "U6: deeper --deny-path external/nested/deep/.env MUST remain unreadable"
        );

        // Verify icacls on ALL directories/files are 100% identical before & after!
        assert_eq!(
            capture_icacls(&external),
            before_external,
            "U6: icacls on external changed after run"
        );
        assert_eq!(
            capture_icacls(&nested),
            before_nested,
            "U6: icacls on external/nested changed after run"
        );
        assert_eq!(
            capture_icacls(&deep),
            before_deep,
            "U6: icacls on external/nested/deep changed after run"
        );
        assert_eq!(
            capture_icacls(&deep_git),
            before_deep_git,
            "U6: icacls on external/nested/deep/.git changed after run"
        );
        assert_eq!(
            capture_icacls(&deep_env),
            before_deep_env,
            "U6: icacls on external/nested/deep/.env changed after run"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_u8_fallback_status_marker_starts_at_column_zero_after_partial_stderr_line() {
        use std::io::Write;
        use std::process::Command;

        if env::var_os("CODEX_TEST_U8_INNER").is_some() {
            let mut stderr = std::io::stderr();
            stderr
                .write_all(b"NOISY_PARTIAL_STDERR_LINE")
                .expect("write partial stderr");
            stderr.flush().expect("flush partial stderr");
            std::process::exit(0);
        }

        if env::var_os("CODEX_TEST_U8_RUN").is_some() {
            let ws = PathBuf::from(env::var("CODEX_TEST_U8_WS").expect("ws"));
            let status_file = PathBuf::from(env::var("CODEX_TEST_U8_STATUS_FILE").expect("sf"));
            let exe = env::current_exe().expect("current_exe");
            let exe_dir = exe.parent().expect("exe parent").to_path_buf();
            let inner_cmd = format!(
                "set CODEX_TEST_U8_INNER=1&& \"{}\" --exact tests::win32_u8_fallback_status_marker_starts_at_column_zero_after_partial_stderr_line --nocapture",
                exe.display(),
            );
            let mut cfg = RunConfig::minimal(
                ws,
                SandboxMode::ReadOnly,
                "cmd.exe",
                vec!["/d".into(), "/s".into(), "/c".into(), inner_cmd],
            );
            cfg.timeout_ms = Some(5_000);
            cfg.readable_roots.push(exe_dir);
            cfg.status_file = Some(status_file);
            match win32::run_sandboxed(&cfg) {
                Ok(code) => std::process::exit(code),
                Err(err) => {
                    eprintln!("{}", format_json_error("sandbox_execution_failed", &err));
                    std::process::exit(1);
                }
            }
        }

        let dir = make_test_dir("u8-leading-newline-status");
        let workspace = dir.join("ws");
        std::fs::create_dir_all(&workspace).expect("create ws");
        let blocking_file = dir.join("blocking_file.txt");
        std::fs::write(&blocking_file, "not-a-dir").expect("create blocking file");
        let unwritable_status = blocking_file.join("status.json");

        let exe = env::current_exe().expect("current_exe");
        let out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_u8_fallback_status_marker_starts_at_column_zero_after_partial_stderr_line",
                "--nocapture",
            ])
            .env("CODEX_TEST_U8_RUN", "1")
            .env("CODEX_TEST_U8_WS", &workspace)
            .env("CODEX_TEST_U8_STATUS_FILE", &unwritable_status)
            .output()
            .expect("spawn U8 child");
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("NOISY_PARTIAL_STDERR_LINE"),
            "expected partial stderr output from child, got:\n{stderr}"
        );
        let status_json = stderr
            .lines()
            .find_map(|line| line.strip_prefix("CODEX_SANDBOX_STATUS:"))
            .unwrap_or_else(|| {
                panic!(
                    "U8: CODEX_SANDBOX_STATUS: MUST start at column 0 of its own line even after partial child stderr, got:\n{stderr}"
                )
            });
        let parsed = mini_json::parse(status_json).expect("parse U8 fallback status JSON");
        assert_eq!(parsed.get("exit_code").and_then(mini_json::Value::as_u64), Some(0));
        assert_eq!(
            parsed.get("timed_out").and_then(mini_json::Value::as_bool),
            Some(false)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_u1a_handle_verified_delete_and_dacl_restore_block_toctou_and_fallback_preserves_replacement()
    {
        use std::cell::RefCell;
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        const ERROR_SHARING_VIOLATION_OS: i32 = 32;

        let dir = make_test_dir("u1a-handle-toctou");
        let workspace = dir.join("ws");
        let dummy_root = dir.join("dummy_root");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&dummy_root).expect("create dummy_root");

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000_000;

        // -------------------------------------------------------------------------
        // Part A: Normal mode deletion — interposition hook runs AFTER handle
        // verification and BEFORE SetFileInformationByHandle while handle excludes
        // FILE_SHARE_DELETE. Attacker's remove_dir and rename MUST both fail with
        // ERROR_SHARING_VIOLATION (32)!
        // -------------------------------------------------------------------------
        let target_a = workspace.join("target_a");
        let moved_a = workspace.join("target_a_stolen");
        std::fs::create_dir(&target_a).expect("create target_a");
        let id_a = win32::query_dir_identity(&target_a).expect("query id_a");

        let hook_ran_a = RefCell::new(false);
        let del_outcome_a = win32::delete_verified_placeholder_by_handle(
            &target_a,
            &id_a,
            false,
            Some(&|| {
                *hook_ran_a.borrow_mut() = true;
                let rm_err = std::fs::remove_dir(&target_a)
                    .expect_err("U1a: remove_dir MUST be blocked while verified handle is held");
                assert_eq!(
                    rm_err.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION_OS),
                    "U1a: expected ERROR_SHARING_VIOLATION (32) on remove_dir, got {rm_err:?}"
                );
                let rn_err = std::fs::rename(&target_a, &moved_a)
                    .expect_err("U1a: rename MUST be blocked while verified handle is held");
                assert_eq!(
                    rn_err.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION_OS),
                    "U1a: expected ERROR_SHARING_VIOLATION (32) on rename, got {rn_err:?}"
                );
            }),
        )
        .expect("U1a Part A delete_verified_placeholder_by_handle must succeed");
        assert!(*hook_ran_a.borrow(), "U1a Part A interposition hook must run");
        assert_eq!(del_outcome_a, win32::VerifiedDeleteOutcome::Deleted);
        assert!(!target_a.exists(), "U1a Part A target_a must be deleted");
        assert!(!moved_a.exists(), "U1a Part A moved_a must not exist");

        // -------------------------------------------------------------------------
        // Part B: Normal mode DACL restore — interposition hook runs AFTER handle
        // verification and BEFORE SetSecurityInfo while handle excludes
        // FILE_SHARE_DELETE. Attacker's remove_dir and rename MUST both fail with
        // ERROR_SHARING_VIOLATION (32), and original DACL is cleanly restored!
        // -------------------------------------------------------------------------
        let target_b = workspace.join("target_b");
        let moved_b = workspace.join("target_b_stolen");
        std::fs::create_dir(&target_b).expect("create target_b");
        let id_b = win32::query_dir_identity(&target_b).expect("query id_b");
        let before_b_icacls = capture_icacls(&target_b);

        let profile_b = format!("codex.py.u1a.b.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&profile_b);
        let (_sid_b, _created_b, restore_hex_b) =
            win32::test_helpers_apply_and_protect_for_recovery(&dummy_root, &target_b, &profile_b)
                .expect("protect target_b");
        assert_ne!(
            capture_icacls(&target_b),
            before_b_icacls,
            "target_b DACL should be modified before restore"
        );
        let saved_b = win32::SavedDacl {
            path: target_b.clone(),
            was_protected: false,
            acl_words: decode_u32_words_hex(&restore_hex_b).expect("decode restore_hex_b"),
        };

        let hook_ran_b = RefCell::new(false);
        let restored_b = win32::restore_verified_placeholder_dacl_by_handle(
            &saved_b,
            &id_b,
            Some(&|| {
                *hook_ran_b.borrow_mut() = true;
                let rm_err = std::fs::remove_dir(&target_b).expect_err(
                    "U1a: remove_dir MUST be blocked while DACL-restore handle is held",
                );
                assert_eq!(
                    rm_err.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION_OS),
                    "U1a: expected ERROR_SHARING_VIOLATION (32) on remove_dir, got {rm_err:?}"
                );
                let rn_err = std::fs::rename(&target_b, &moved_b)
                    .expect_err("U1a: rename MUST be blocked while DACL-restore handle is held");
                assert_eq!(
                    rn_err.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION_OS),
                    "U1a: expected ERROR_SHARING_VIOLATION (32) on rename, got {rn_err:?}"
                );
            }),
        )
        .expect("U1a Part B restore_verified_placeholder_dacl_by_handle must succeed");
        assert!(*hook_ran_b.borrow(), "U1a Part B interposition hook must run");
        assert!(restored_b, "U1a Part B must report restored=true");
        assert_eq!(
            capture_icacls(&target_b),
            before_b_icacls,
            "U1a Part B DACL must be restored identically via SetSecurityInfo"
        );
        let _ = win32::delete_appcontainer_profile(&profile_b);

        // -------------------------------------------------------------------------
        // Part C1 (V10): NO cancellable FILE_SHARE_DELETE fallback for deletion!
        // When an external handle already holds DELETE | FILE_SHARE_DELETE access,
        // delete_verified_placeholder_by_handle MUST fail with ERROR_SHARING_VIOLATION
        // (32) WITHOUT setting delete-pending. Once the external handle closes, a
        // subsequent call deletes target_c1 irrevocably!
        // -------------------------------------------------------------------------
        let target_c1 = workspace.join("target_c1");
        std::fs::create_dir(&target_c1).expect("create target_c1");
        let orig_id_c1 = win32::query_dir_identity(&target_c1).expect("query orig_id_c1");
        let ext_delete_handle_c1 = win32::test_helpers_open_shared_delete_dir_handle(&target_c1)
            .expect("open external shared DELETE handle on target_c1");

        let del_err_c1 = win32::delete_verified_placeholder_by_handle(
            &target_c1,
            &orig_id_c1,
            false,
            None,
        )
        .expect_err("V10: delete_verified_placeholder_by_handle MUST reject external DELETE handle with sharing violation");
        assert!(
            del_err_c1.contains("os error 32") || del_err_c1.contains("being used by another process"),
            "V10: expected ERROR_SHARING_VIOLATION (32), got: {del_err_c1}"
        );
        assert!(
            target_c1.exists(),
            "V10: target_c1 MUST still exist when external DELETE handle blocks deletion"
        );
        assert_eq!(
            win32::query_dir_identity(&target_c1).expect("re-query target_c1"),
            orig_id_c1,
            "V10: target_c1 identity must remain intact"
        );
        // Release external DELETE handle and verify retry now deletes target_c1 cleanly.
        drop(ext_delete_handle_c1);
        let del_outcome_c1 = win32::delete_verified_placeholder_by_handle(
            &target_c1,
            &orig_id_c1,
            false,
            None,
        )
        .expect("V10: retry after closing external DELETE handle must succeed");
        assert_eq!(del_outcome_c1, win32::VerifiedDeleteOutcome::Deleted);
        assert!(
            !target_c1.exists(),
            "V10: target_c1 MUST be irrevocably deleted after retry"
        );

        // -------------------------------------------------------------------------
        // Part C2: Fallback FILE_SHARE_DELETE mode (DACL restoration) — external
        // DELETE handle forces fallback sharing; attacker renames original dir and
        // creates a replacement dir with custom protected ACLs right between
        // verification and SetSecurityInfo. SetSecurityInfo MUST restore ONLY the
        // original MFT object (moved_c2) and leave replacement target_c2's ACLs
        // 100% untouched!
        // -------------------------------------------------------------------------
        let target_c2 = workspace.join("target_c2");
        let moved_c2 = workspace.join("target_c2_moved_orig");
        std::fs::create_dir(&target_c2).expect("create target_c2");
        let orig_id_c2 = win32::query_dir_identity(&target_c2).expect("query orig_id_c2");

        let profile_c2 = format!("codex.py.u1a.c2.{}.{nonce}", std::process::id());
        let _ = win32::delete_appcontainer_profile(&profile_c2);
        let (sid_c2, _created_c2, restore_hex_c2) =
            win32::test_helpers_apply_and_protect_for_recovery(&dummy_root, &target_c2, &profile_c2)
                .expect("protect target_c2");
        let protected_c2_icacls = capture_icacls(&target_c2);
        assert!(
            protected_c2_icacls.contains(&sid_c2),
            "target_c2 should contain AppContainer SID before restore"
        );
        let saved_c2 = win32::SavedDacl {
            path: target_c2.clone(),
            was_protected: false,
            acl_words: decode_u32_words_hex(&restore_hex_c2).expect("decode restore_hex_c2"),
        };

        let ext_delete_handle_c2 = win32::test_helpers_open_shared_delete_dir_handle(&target_c2)
            .expect("open external shared DELETE handle on target_c2");

        let repl_state_c2: RefCell<Option<(win32::DirIdentity, String)>> = RefCell::new(None);
        let restored_c2 = win32::restore_verified_placeholder_dacl_by_handle(
            &saved_c2,
            &orig_id_c2,
            Some(&|| {
                std::fs::rename(&target_c2, &moved_c2)
                    .expect("U1a C2: external holder renames original dir in fallback sharing mode");
                std::fs::create_dir(&target_c2)
                    .expect("U1a C2: attacker creates replacement dir at exact same path");
                let repl_id =
                    win32::query_dir_identity(&target_c2).expect("query replacement id C2");
                assert_ne!(repl_id, orig_id_c2);
                let icacls_out = Command::new("icacls")
                    .args([target_c2.to_string_lossy().as_ref(), "/inheritance:d"])
                    .output()
                    .expect("set custom protected ACL on C2 replacement");
                assert!(icacls_out.status.success());
                let repl_acl = capture_icacls(&target_c2);
                *repl_state_c2.borrow_mut() = Some((repl_id, repl_acl));
            }),
        )
        .expect("U1a Part C2 restore_verified_placeholder_dacl_by_handle must succeed");
        drop(ext_delete_handle_c2);
        assert!(restored_c2, "U1a Part C2 must report restored=true");
        let (expected_repl_id_c2, expected_repl_acl_c2) = repl_state_c2
            .into_inner()
            .expect("U1a C2 interposition hook must have run");
        assert_eq!(
            win32::query_dir_identity(&target_c2).expect("query surviving target_c2"),
            expected_repl_id_c2
        );
        assert_eq!(
            capture_icacls(&target_c2),
            expected_repl_acl_c2,
            "U1a C2: replacement directory ACLs MUST remain 100% untouched by handle SetSecurityInfo"
        );
        let moved_c2_icacls = capture_icacls(&moved_c2);
        assert!(
            !moved_c2_icacls.contains(&sid_c2),
            "U1a C2: original verified object (moved_c2) MUST have its DACL restored via handle, got:\n{moved_c2_icacls}"
        );

        let _ = win32::delete_appcontainer_profile(&profile_c2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_u1b_staged_placeholder_creation_and_crash_recovery() {
        use std::process::Command;

        let dir = make_test_dir("u1b-staged-creation");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        let spawn_dead_pid = || {
            let mut child = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 0"])
                .spawn()
                .expect("spawn dummy dead pid");
            let pid = child.id();
            let _ = child.wait();
            pid
        };

        // -------------------------------------------------------------------------
        // Case 1 (V1): External/legacy Stage 1 journal (staging_path: Some(s),
        // identity: None) MUST NEVER delete surviving staging dir (nor mutate its
        // DACLs). Recovery conservatively preserves it and finalizes the journal
        // cleanly with zero errors.
        // -------------------------------------------------------------------------
        let target_1 = workspace.join(".codex_stage1");
        let staging_1 = workspace.join(".codex-sandbox-stage-dead-1-0");
        std::fs::create_dir(&staging_1).expect("create Stage 1 staging dir");
        let staging_id_1 = win32::query_dir_identity(&staging_1).expect("query staging_1 id");
        let dead_pid_1 = spawn_dead_pid();
        let journal_1 = win32::AclJournalEntry {
            pid: dead_pid_1,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-1".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: target_1.clone(),
                staging_path: Some(staging_1.clone()),
                identity: None,
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let raw_1 = journal_1.to_json();
        let parsed_1 = win32::AclJournalEntry::from_json(&raw_1).expect("parse Stage 1 journal");
        assert_eq!(parsed_1.created_placeholders.len(), 1);
        assert_eq!(
            parsed_1.created_placeholders[0].staging_path.as_deref(),
            Some(staging_1.as_path())
        );
        assert!(parsed_1.created_placeholders[0].identity.is_none());

        let jf_1 = journal_dir.join(format!("run-{dead_pid_1}-1.json"));
        std::fs::write(&jf_1, raw_1).expect("write Stage 1 journal");
        let rep_1 = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(rep_1.recovered, 1, "U1b Case 1 recovery failed: {rep_1:?}");
        assert!(rep_1.errors.is_empty(), "U1b Case 1 errors: {rep_1:?}");
        assert!(
            staging_1.exists(),
            "V1 Case 1: identity-less Stage 1 staging dir MUST be conservatively preserved"
        );
        assert_eq!(
            win32::query_dir_identity(&staging_1).expect("re-query staging_1"),
            staging_id_1
        );
        assert!(!target_1.exists(), "U1b Case 1: target dir never existed");
        assert!(!jf_1.exists(), "U1b Case 1: journal must be deleted");
        std::fs::remove_dir(&staging_1).expect("clean up preserved staging_1");

        // Case 1b (V1): Identity-less Stage 1 recovery with an existing unrelated target MUST
        // preserve BOTH staging and target untouched!
        let target_1b = workspace.join(".codex_stage1_unrelated_target");
        let staging_1b = workspace.join(".codex-sandbox-stage-dead-1b-0");
        std::fs::create_dir(&staging_1b).expect("create Stage 1b staging dir");
        std::fs::create_dir(&target_1b).expect("create unrelated target_1b");
        let dead_pid_1b = spawn_dead_pid();
        let journal_1b = win32::AclJournalEntry {
            pid: dead_pid_1b,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-1".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: target_1b.clone(),
                staging_path: Some(staging_1b.clone()),
                identity: None,
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let jf_1b = journal_dir.join(format!("run-{dead_pid_1b}-1b.json"));
        std::fs::write(&jf_1b, journal_1b.to_json()).expect("write Stage 1b journal");
        let rep_1b = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(rep_1b.recovered, 1, "U1b Case 1b recovery failed: {rep_1b:?}");
        assert!(rep_1b.errors.is_empty(), "U1b Case 1b errors: {rep_1b:?}");
        assert!(
            staging_1b.exists(),
            "V1 Case 1b: identity-less staging dir MUST be conservatively preserved"
        );
        assert!(target_1b.exists(), "U1b Case 1b: unrelated target MUST NOT be touched");
        std::fs::remove_dir(&staging_1b).expect("clean up preserved staging_1b");
        std::fs::remove_dir(&target_1b).expect("clean up target_1b");

        // -------------------------------------------------------------------------
        // Case 2: Crash after Stage 2 (staging, target, id) persisted BEFORE
        // MoveFileExW -> recovery deletes verified staging dir and leaves an
        // unrelated target directory intact!
        // -------------------------------------------------------------------------
        let target_2 = workspace.join(".codex_stage2_before_move");
        let staging_2 = workspace.join(".codex-sandbox-stage-dead-2-0");
        std::fs::create_dir(&staging_2).expect("create Stage 2 staging dir");
        let staging_id_2 = win32::query_dir_identity(&staging_2).expect("query staging_2 id");
        // Unrelated target directory with distinct identity:
        std::fs::create_dir(&target_2).expect("create unrelated target_2");
        let unrelated_id_2 = win32::query_dir_identity(&target_2).expect("query target_2 id");
        assert_ne!(staging_id_2, unrelated_id_2);

        let dead_pid_2 = spawn_dead_pid();
        let journal_2 = win32::AclJournalEntry {
            pid: dead_pid_2,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-2".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: target_2.clone(),
                staging_path: Some(staging_2.clone()),
                identity: Some(staging_id_2),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let raw_2 = journal_2.to_json();
        let parsed_2 = win32::AclJournalEntry::from_json(&raw_2).expect("parse Stage 2 journal");
        assert_eq!(
            parsed_2.created_placeholders[0].staging_path.as_deref(),
            Some(staging_2.as_path())
        );
        assert_eq!(parsed_2.created_placeholders[0].identity, Some(staging_id_2));

        let jf_2 = journal_dir.join(format!("run-{dead_pid_2}-2.json"));
        std::fs::write(&jf_2, raw_2).expect("write Stage 2a journal");
        let rep_2 = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(rep_2.recovered, 1, "U1b Case 2 recovery failed: {rep_2:?}");
        assert!(rep_2.errors.is_empty(), "U1b Case 2 errors: {rep_2:?}");
        assert!(!staging_2.exists(), "U1b Case 2: verified staging dir MUST be deleted");
        assert!(
            target_2.exists(),
            "U1b Case 2: unrelated target dir MUST remain intact"
        );
        assert_eq!(
            win32::query_dir_identity(&target_2).expect("re-query target_2"),
            unrelated_id_2
        );
        std::fs::remove_dir(&target_2).expect("clean up unrelated target_2");

        // -------------------------------------------------------------------------
        // Case 3: Crash right AFTER MoveFileExW(staging -> target) BEFORE
        // staging_path was cleared -> recovery sees staging gone, verifies target
        // matches id, and deletes target cleanly!
        // -------------------------------------------------------------------------
        let target_3 = workspace.join(".codex_stage2_after_move");
        let staging_3 = workspace.join(".codex-sandbox-stage-dead-3-0");
        std::fs::create_dir(&staging_3).expect("create Stage 2b staging dir");
        let staging_id_3 = win32::query_dir_identity(&staging_3).expect("query staging_3 id");
        std::fs::rename(&staging_3, &target_3).expect("simulate MoveFileExW(staging -> target)");
        assert!(!staging_3.exists());
        assert_eq!(
            win32::query_dir_identity(&target_3).expect("query renamed target_3 id"),
            staging_id_3,
            "U1b: same-volume NTFS rename must preserve DirIdentity identically"
        );

        let dead_pid_3 = spawn_dead_pid();
        let journal_3 = win32::AclJournalEntry {
            pid: dead_pid_3,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-3".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: target_3.clone(),
                staging_path: Some(staging_3.clone()),
                identity: Some(staging_id_3),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let jf_3 = journal_dir.join(format!("run-{dead_pid_3}-3.json"));
        std::fs::write(&jf_3, journal_3.to_json()).expect("write Stage 2b journal");
        let rep_3 = win32::recover_acl_journals_in_dir(&journal_dir);
        assert_eq!(rep_3.recovered, 1, "U1b Case 3 recovery failed: {rep_3:?}");
        assert!(rep_3.errors.is_empty(), "U1b Case 3 errors: {rep_3:?}");
        assert!(!staging_3.exists());
        assert!(
            !target_3.exists(),
            "U1b Case 3: post-move target matching Stage 2 identity MUST be deleted cleanly"
        );
        assert!(!jf_3.exists());

        // -------------------------------------------------------------------------
        // Case 4 (V7): Concurrent external creation of target right BEFORE atomic
        // NtCreateFile(FILE_CREATE) -> STATUS_OBJECT_NAME_COLLISION, zero staging
        // directory created, pre-existing external target is preserved (and AclGuard
        // does NOT take delete ownership of it)!
        // -------------------------------------------------------------------------
        let target_4 = workspace.join(".codex_concurrent");
        let profile_4 = win32::AppContainerProfile::create_or_open(None).expect("create profile 4");
        let mut guard_4 =
            win32::AclGuard::new_in_journal_dir(profile_4, &journal_dir).expect("create guard 4");

        let mut external_target_id_4: Option<win32::DirIdentity> = None;
        let marker_file_4 = target_4.join("external_user.txt");

        let ensured_4 = guard_4
            .ensure_placeholder_dir_with_hook(
                &target_4,
                std::slice::from_ref(&workspace),
                Some(&mut |tgt| {
                    std::fs::create_dir(tgt)
                        .expect("U1b Case 4: external process creates target before NtCreateFile");
                    std::fs::write(&marker_file_4, "EXTERNAL_USER_DATA")
                        .expect("write external marker file");
                    external_target_id_4 =
                        Some(win32::query_dir_identity(tgt).expect("query external target id"));
                }),
            )
            .expect("U1b Case 4: ensure_placeholder_dir must recover cleanly on concurrent creation");
        assert_eq!(ensured_4, target_4);
        assert!(target_4.exists(), "U1b Case 4: external target must exist");
        assert_eq!(
            std::fs::read_to_string(&marker_file_4).expect("read external marker"),
            "EXTERNAL_USER_DATA"
        );
        // Remove marker file so external target is empty, then finish guard_4:
        // guard_4 MUST NOT delete external target because it never took delete ownership!
        std::fs::remove_file(&marker_file_4).expect("remove marker file");
        guard_4.finish().expect("finish guard 4");
        assert!(
            target_4.exists(),
            "U1b Case 4: AclGuard::finish MUST NOT delete concurrently created external target"
        );
        assert_eq!(
            win32::query_dir_identity(&target_4).expect("re-query external target after finish"),
            external_target_id_4.expect("external id")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v1_stage1_identityless_replacement_staging_preserved_with_custom_acls() {
        use std::process::Command;

        if env::var_os("CODEX_TEST_V1_RECOVER_CLI").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            if code == ExitCode::SUCCESS {
                std::process::exit(0);
            }
            std::process::exit(1);
        }

        let dir = make_test_dir("v1-stage1-replacement-staging");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dead pid");
        let dead_pid = child.id();
        let _ = child.wait();

        let target = workspace.join(".codex_v1_target");
        let staging = workspace.join(".codex-sandbox-stage-dead-v1-0");

        // Create original staging dir, capture its identity, then replace it with a fresh
        // empty directory having custom protected ACLs (exact V1 live probe!).
        std::fs::create_dir(&staging).expect("create original staging");
        let original_id = win32::query_dir_identity(&staging).expect("query original staging id");
        std::fs::remove_dir(&staging).expect("remove original staging");
        std::fs::create_dir(&staging).expect("create replacement staging");
        let replacement_id =
            win32::query_dir_identity(&staging).expect("query replacement staging id");
        assert_ne!(
            original_id, replacement_id,
            "V1 test setup: replacement staging must have a distinct DirIdentity"
        );
        let icacls_out = Command::new("icacls")
            .args([staging.to_string_lossy().as_ref(), "/inheritance:d"])
            .output()
            .expect("set custom protected ACL on replacement staging");
        assert!(
            icacls_out.status.success(),
            "icacls /inheritance:d failed: {}",
            String::from_utf8_lossy(&icacls_out.stderr)
        );
        let replacement_acl_before = capture_icacls(&staging);

        // Write a dead-PID Stage 1 journal (staging_path: Some(staging), identity: None).
        let journal = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-11".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: target.clone(),
                staging_path: Some(staging.clone()),
                identity: None,
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let jf = journal_dir.join(format!("run-{dead_pid}-v1.json"));
        std::fs::write(&jf, journal.to_json()).expect("write V1 Stage 1 journal");

        // Run production `--recover-acl-journal` CLI path in a subprocess.
        let exe = env::current_exe().expect("current_exe");
        let out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v1_stage1_identityless_replacement_staging_preserved_with_custom_acls",
                "--nocapture",
            ])
            .env("CODEX_TEST_V1_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn --recover-acl-journal child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "V1: --recover-acl-journal must exit 0; stdout={stdout}\nstderr={stderr}"
        );
        let json_line = stdout
            .lines()
            .find(|line| line.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("expected JSON report on stdout, got:\n{stdout}"));
        let parsed = mini_json::parse(json_line).expect("parse --recover-acl-journal JSON");
        assert_eq!(
            parsed.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            parsed.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            parsed
                .get("errors")
                .and_then(mini_json::Value::as_array)
                .map(|a| a.len()),
            Some(0),
            "V1: --recover-acl-journal must report errors == [], got: {json_line}"
        );

        assert!(
            staging.exists(),
            "V1: replacement staging directory MUST survive identity-less Stage 1 recovery"
        );
        assert_eq!(
            win32::query_dir_identity(&staging).expect("re-query replacement staging id"),
            replacement_id,
            "V1: replacement staging identity must be unchanged"
        );
        assert_eq!(
            capture_icacls(&staging),
            replacement_acl_before,
            "V1: replacement staging custom protected ACLs MUST remain byte-identical"
        );
        assert!(
            !jf.exists(),
            "V1: dead-PID Stage 1 journal must be finalized cleanly after conservative preservation"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v1_delete_on_close_persist_failure_leaves_zero_leak() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let dir = make_test_dir("v1-delete-on-close-persist-fail");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        // -------------------------------------------------------------------------
        // Subcase 1 (R8-2 pre-create write-ahead persist failure):
        // 1st persist (`pending_create: true, identity: None`) runs BEFORE NtCreateFile!
        // Failing here creates ZERO directory on disk and leaves journal clean.
        // -------------------------------------------------------------------------
        let profile_pre =
            win32::AppContainerProfile::create_or_open(None).expect("create profile_pre");
        let mut guard_pre = win32::AclGuard::new_in_journal_dir(profile_pre, &journal_dir)
            .expect("create guard_pre");
        let jp_pre = guard_pre.journal_path().expect("jp_pre").to_path_buf();
        let target_pre = workspace.join(".codex_v1_pre");
        let saw_pre_hook = Rc::new(RefCell::new(false));
        let saw_pre_hook_clone = Rc::clone(&saw_pre_hook);
        guard_pre.set_on_persist_journal(Some(Box::new(move |entry| {
            let ph = entry
                .created_placeholders
                .last()
                .expect("pending placeholder must be staged before pre-create persist");
            assert!(ph.pending_create, "1st persist must be pending_create=true");
            assert!(ph.identity.is_none(), "1st persist must be pre-identity");
            assert!(
                std::fs::symlink_metadata(&ph.path).is_err(),
                "R8-2: pre-create write-ahead persist MUST run before NtCreateFile creates directory"
            );
            *saw_pre_hook_clone.borrow_mut() = true;
            Err("injected pre-create journal persist failure".to_string())
        })));
        let err_pre = guard_pre
            .ensure_placeholder_dir_with_hook(&target_pre, std::slice::from_ref(&workspace), None)
            .expect_err("pre-create persist failure must return Err");
        assert!(err_pre.contains("injected pre-create journal persist failure"));
        guard_pre.set_on_persist_journal(None);
        assert!(*saw_pre_hook.borrow());
        assert!(!target_pre.exists(), "no directory may be created when pre-create persist fails");
        let disk_pre = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_pre).expect("read jp_pre"),
        )
        .expect("parse jp_pre");
        assert!(disk_pre.created_placeholders.is_empty());
        guard_pre.finish().expect("finish guard_pre");
        assert!(!jp_pre.exists());

        // -------------------------------------------------------------------------
        // Subcase 2 (Post-create identity persist failure):
        // 1st persist (`pending_create: true`) succeeds, NtCreateFile creates `target`
        // with exclusive held handle, 2nd persist (`identity: Some(seg_id)`) fails ->
        // handle drop atomically auto-deletes empty `target` and cleans up journal!
        // -------------------------------------------------------------------------
        let profile = win32::AppContainerProfile::create_or_open(None).expect("create profile");
        let mut guard =
            win32::AclGuard::new_in_journal_dir(profile, &journal_dir).expect("create guard");
        let jp = guard.journal_path().expect("journal path").to_path_buf();

        let target = workspace.join(".codex_v1_doc");
        let observed_target: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(None));
        let observed_target_hook = Rc::clone(&observed_target);
        let injected_post = Rc::new(RefCell::new(false));
        let injected_post_hook = Rc::clone(&injected_post);
        let stolen_path = workspace.join(".codex_v1_stolen");

        guard.set_on_persist_journal(Some(Box::new(move |entry| {
            let Some(ph) = entry.created_placeholders.last() else {
                // Best-effort rollback persist after popping `created_placeholders`.
                return Ok(());
            };
            if ph.pending_create {
                assert!(
                    ph.identity.is_none() && std::fs::symlink_metadata(&ph.path).is_err(),
                    "R8-2: 1st persist must be pre-create write-ahead intent"
                );
                return Ok(());
            }
            if *injected_post_hook.borrow() {
                return Ok(());
            }
            *injected_post_hook.borrow_mut() = true;
            assert!(
                ph.staging_path.is_none(),
                "V7/V8: atomic NtCreateFile must not use staging directories"
            );
            assert!(
                ph.identity.is_some(),
                "V1: post-create journal persist MUST carry verified DirIdentity"
            );
            // Prove `target` exists right now AND is exclusively held with FILE_DELETE_ON_CLOSE
            // and NO FILE_SHARE_DELETE on the open handle:
            assert!(
                std::fs::symlink_metadata(&ph.path).is_ok(),
                "V1: placeholder directory must exist while delete-on-close handle is held"
            );
            let rn_err = std::fs::rename(&ph.path, &stolen_path)
                .expect_err("V1/V8: external rename MUST fail while exclusive handle is held");
            assert_eq!(rn_err.raw_os_error(), Some(32));
            let rm_err = std::fs::remove_dir(&ph.path)
                .expect_err("V1/V8: external remove_dir MUST fail while exclusive handle is held");
            assert_eq!(rm_err.raw_os_error(), Some(32));
            *observed_target_hook.borrow_mut() = Some(ph.path.clone());
            Err("injected journal persist failure".to_string())
        })));

        let err = guard
            .ensure_placeholder_dir_with_hook(&target, std::slice::from_ref(&workspace), None)
            .expect_err("V1: persist failure must return Err");
        assert!(
            err.contains("injected journal persist failure"),
            "unexpected persist failure error: {err}"
        );
        guard.set_on_persist_journal(None);

        let observed = observed_target
            .borrow()
            .clone()
            .expect("V1: persist hook must have executed");
        assert_eq!(observed, target);
        assert!(
            !target.exists(),
            "V1/V9: NT kernel MUST auto-delete target on handle drop (zero crash/error leak!)"
        );
        assert_eq!(
            std::fs::read_dir(&workspace)
                .expect("read ws after persist failure")
                .count(),
            0,
            "V1: workspace must contain zero leaked directories"
        );

        let disk_entry = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp).expect("read journal"),
        )
        .expect("parse journal");
        assert!(
            disk_entry.created_placeholders.is_empty(),
            "V1: failed persist must not leave phantom placeholder in journal"
        );

        guard
            .finish()
            .expect("V1: AclGuard::finish must succeed cleanly after NT kernel auto-deleted target");
        assert!(!jp.exists(), "V1: journal must be removed after clean finish");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v4_blocked_persist_rollback_and_finish_retain_journal_and_recover_later() {
        use std::cell::RefCell;
        use std::process::Command;
        use std::rc::Rc;

        if env::var_os("CODEX_TEST_V4_RECOVER_CLI").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            if code == ExitCode::SUCCESS {
                std::process::exit(0);
            }
            std::process::exit(1);
        }

        let dir = make_test_dir("v4-blocked-rollback-retains-journal");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        let spawn_dead_pid = || {
            let mut child = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 0"])
                .spawn()
                .expect("spawn dead pid");
            let pid = child.id();
            let _ = child.wait();
            pid
        };

        // -------------------------------------------------------------------------
        // Case A0: Pre-create persist fails BEFORE NtCreateFile -> zero directory
        // created on disk, nothing retained, finish() cleans up cleanly.
        // -------------------------------------------------------------------------
        let target_a0 = workspace.join(".codex_v4_pre_persist_fail");
        let profile_a0 =
            win32::AppContainerProfile::create_or_open(None).expect("create profile A0");
        let mut guard_a0 = win32::AclGuard::new_in_journal_dir(profile_a0, &journal_dir)
            .expect("create guard A0");
        let jp_a0 = guard_a0.journal_path().expect("jp A0").to_path_buf();
        guard_a0.set_on_persist_journal(Some(Box::new(|entry| {
            let ph = entry.created_placeholders.last().expect("pending ph");
            assert!(ph.pending_create && ph.identity.is_none());
            Err("injected pre-create persist failure".to_string())
        })));
        let err_a0 = guard_a0
            .ensure_placeholder_dir_with_hook(&target_a0, std::slice::from_ref(&workspace), None)
            .expect_err("V4 Case A0: pre-create persist failure must return Err");
        assert!(err_a0.contains("injected pre-create persist failure"));
        guard_a0.set_on_persist_journal(None);
        assert!(!target_a0.exists(), "V4 Case A0: directory must never be created");
        guard_a0.finish().expect("V4 Case A0: finish must succeed cleanly");
        assert!(!jp_a0.exists());

        // -------------------------------------------------------------------------
        // Case A: Post-create identity persist fails AND a file was dropped into `target`
        // before handle drop (so NT kernel cannot delete non-empty `target`).
        // ensure_placeholder_dir MUST retain verified ownership, AclGuard::finish()
        // MUST return Err and persist the retained journal, and `--recover-acl-journal`
        // cleans up once unblocked!
        // -------------------------------------------------------------------------
        let target_a = workspace.join(".codex_v4_persist_blocked");
        let profile_a = win32::AppContainerProfile::create_or_open(None).expect("create profile A");
        let mut guard_a =
            win32::AclGuard::new_in_journal_dir(profile_a, &journal_dir).expect("create guard A");
        let jp_a = guard_a.journal_path().expect("jp A").to_path_buf();

        let captured_id_a: Rc<RefCell<Option<win32::DirIdentity>>> = Rc::new(RefCell::new(None));
        let captured_id_a_hook = Rc::clone(&captured_id_a);
        let injected_a = Rc::new(RefCell::new(false));
        let injected_a_hook = Rc::clone(&injected_a);
        let target_a_hook = target_a.clone();
        guard_a.set_on_persist_journal(Some(Box::new(move |entry| {
            let Some(ph) = entry.created_placeholders.last() else {
                return Ok(());
            };
            if ph.pending_create {
                return Ok(());
            }
            if !*injected_a_hook.borrow() {
                *injected_a_hook.borrow_mut() = true;
                *captured_id_a_hook.borrow_mut() = ph.identity;
                std::fs::write(target_a_hook.join("blocker.txt"), "BLOCK_ROLLBACK")
                    .expect("drop blocking file inside target_a");
            }
            Err("injected persist failure with blocked rollback".to_string())
        })));

        let ensure_err_a = guard_a
            .ensure_placeholder_dir_with_hook(&target_a, std::slice::from_ref(&workspace), None)
            .expect_err("V4 Case A: persist failure + non-empty target must return Err");
        guard_a.set_on_persist_journal(None);
        assert!(
            ensure_err_a.contains("injected persist failure")
                && ensure_err_a.contains("retained in ACL journal"),
            "V4 Case A: unexpected error: {ensure_err_a}"
        );
        let id_a = captured_id_a.borrow().expect("captured id_a");
        assert!(target_a.exists());
        assert_eq!(win32::query_dir_identity(&target_a).expect("query target_a"), id_a);

        let finish_err_a = guard_a
            .finish()
            .expect_err("V4 Case A: AclGuard::finish MUST return Err while target_a is non-empty");
        assert!(
            finish_err_a.contains("remove placeholder") || finish_err_a.contains("not empty"),
            "unexpected finish error: {finish_err_a}"
        );
        assert!(jp_a.exists(), "V4 Case A: retained journal must remain on disk");
        let mut retained_a = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_a).expect("read retained journal A"),
        )
        .expect("parse retained journal A");
        assert_eq!(retained_a.created_placeholders.len(), 1);
        assert_eq!(retained_a.created_placeholders[0].path, target_a);
        assert_eq!(retained_a.created_placeholders[0].identity, Some(id_a));

        let dead_pid_a = spawn_dead_pid();
        retained_a.pid = dead_pid_a;
        retained_a.pid_creation_time = Some(1);
        let dead_jf_a = journal_dir.join(format!("run-{dead_pid_a}-v4a.json"));
        std::fs::remove_file(&jp_a).expect("remove live journal A");
        std::fs::write(&dead_jf_a, retained_a.to_json()).expect("write dead journal A");
        std::fs::remove_file(target_a.join("blocker.txt")).expect("unblock target_a");

        let exe = env::current_exe().expect("current_exe");
        let out_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v4_blocked_persist_rollback_and_finish_retain_journal_and_recover_later",
                "--nocapture",
            ])
            .env("CODEX_TEST_V4_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn --recover-acl-journal for V4 Case A");
        assert_eq!(out_a.status.code(), Some(0));
        assert!(!target_a.exists(), "V4 Case A: recovery must delete unblocked target_a");
        assert!(!dead_jf_a.exists(), "V4 Case A: recovery must finalize journal A");

        // -------------------------------------------------------------------------
        // Case B: Normal ensure_placeholder_dir succeeds, then a blocking file is
        // dropped into protected leaf `target_b` before `AclGuard::finish()`.
        // `finish()` MUST fail, retain the journal with verified DirIdentity, and
        // `--recover-acl-journal` cleans up once unblocked!
        // -------------------------------------------------------------------------
        let target_b = workspace.join(".codex_v4_finish_blocked");
        let profile_b = win32::AppContainerProfile::create_or_open(None).expect("create profile B");
        let mut guard_b =
            win32::AclGuard::new_in_journal_dir(profile_b, &journal_dir).expect("create guard B");
        let jp_b = guard_b.journal_path().expect("jp B").to_path_buf();
        guard_b
            .ensure_placeholder_dir(&target_b, std::slice::from_ref(&workspace))
            .expect("ensure target_b");
        let id_b = win32::query_dir_identity(&target_b).expect("query id_b");
        std::fs::write(target_b.join("blocker.txt"), "BLOCK_FINISH").expect("drop blocker B");

        let finish_err_b = guard_b
            .finish()
            .expect_err("V4 Case B: finish MUST fail while target_b is non-empty");
        assert!(
            finish_err_b.contains("remove placeholder") || finish_err_b.contains("not empty"),
            "unexpected finish_err_b: {finish_err_b}"
        );
        assert!(jp_b.exists(), "V4 Case B: retained journal B must remain on disk");
        let mut retained_b = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_b).expect("read retained journal B"),
        )
        .expect("parse retained journal B");
        assert_eq!(retained_b.created_placeholders.len(), 1);
        assert_eq!(retained_b.created_placeholders[0].identity, Some(id_b));

        let dead_pid_b = spawn_dead_pid();
        retained_b.pid = dead_pid_b;
        retained_b.pid_creation_time = Some(1);
        let dead_jf_b = journal_dir.join(format!("run-{dead_pid_b}-v4b.json"));
        std::fs::remove_file(&jp_b).expect("remove live journal B");
        std::fs::write(&dead_jf_b, retained_b.to_json()).expect("write dead journal B");
        std::fs::remove_file(target_b.join("blocker.txt")).expect("unblock target_b");

        let out_b = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v4_blocked_persist_rollback_and_finish_retain_journal_and_recover_later",
                "--nocapture",
            ])
            .env("CODEX_TEST_V4_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn --recover-acl-journal for V4 Case B");
        assert_eq!(out_b.status.code(), Some(0));
        assert!(!target_b.exists(), "V4 Case B: recovery must delete unblocked target_b");
        assert!(!dead_jf_b.exists(), "V4 Case B: recovery must finalize journal B");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v7_atomic_nt_create_collision_preserves_external_target_with_zero_path_deletion() {
        use std::process::Command;

        let dir = make_test_dir("v7-atomic-nt-create-collision");
        let workspace = dir.join("ws");
        let outside = dir.join("outside");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&outside).expect("create outside");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        // 1. Concurrent external directory creation + external DELETE handle right before
        //    NtCreateFile(FILE_CREATE): returns STATUS_OBJECT_NAME_COLLISION, zero path-based
        //    deletion ever runs, external directory & contents survive intact, and AclGuard
        //    does NOT take delete ownership!
        let target_dir = workspace.join(".codex_v7_dir");
        let marker_file = target_dir.join("external_user.txt");
        let profile_1 = win32::AppContainerProfile::create_or_open(None).expect("create profile 1");
        let mut guard_1 =
            win32::AclGuard::new_in_journal_dir(profile_1, &journal_dir).expect("create guard 1");
        let jp_1 = guard_1.journal_path().expect("jp 1").to_path_buf();

        let mut ext_handle: Option<win32::SafeHandle> = None;
        let mut ext_id: Option<win32::DirIdentity> = None;
        let ensured = guard_1
            .ensure_placeholder_dir_with_hook(
                &target_dir,
                std::slice::from_ref(&workspace),
                Some(&mut |cur| {
                    std::fs::create_dir(cur).expect("V7: concurrent external create_dir");
                    std::fs::write(&marker_file, "V7_EXTERNAL_DATA")
                        .expect("V7: write external marker");
                    ext_id = Some(win32::query_dir_identity(cur).expect("query ext_id"));
                    ext_handle = Some(
                        win32::test_helpers_open_shared_delete_dir_handle(cur)
                            .expect("V7: open external shared DELETE handle on colliding target"),
                    );
                }),
            )
            .expect("V7: STATUS_OBJECT_NAME_COLLISION on real dir must succeed cleanly");
        assert_eq!(ensured, target_dir);
        let expected_id = ext_id.expect("V7 hook must have run");
        drop(ext_handle);

        let disk_entry = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_1).expect("read journal 1"),
        )
        .expect("parse journal 1");
        assert!(
            disk_entry.created_placeholders.is_empty(),
            "V7: collision on pre-existing dir must NOT record placeholder delete ownership"
        );
        assert_eq!(
            std::fs::read_to_string(&marker_file).expect("read external marker"),
            "V7_EXTERNAL_DATA"
        );
        // Empty the directory and finish guard_1: external dir MUST STILL survive!
        std::fs::remove_file(&marker_file).expect("remove marker");
        guard_1.finish().expect("finish guard 1");
        assert!(
            target_dir.exists(),
            "V7: pre-existing colliding dir MUST survive AclGuard::finish"
        );
        assert_eq!(
            win32::query_dir_identity(&target_dir).expect("re-query colliding dir"),
            expected_id
        );

        // 2. Concurrent external creation of a regular file at `target`: MUST fail closed
        //    WITHOUT deleting or mutating the external file!
        let target_file = workspace.join(".codex_v7_file");
        let profile_2 = win32::AppContainerProfile::create_or_open(None).expect("create profile 2");
        let mut guard_2 =
            win32::AclGuard::new_in_journal_dir(profile_2, &journal_dir).expect("create guard 2");
        let file_err = guard_2
            .ensure_placeholder_dir_with_hook(
                &target_file,
                std::slice::from_ref(&workspace),
                Some(&mut |cur| {
                    std::fs::write(cur, "V7_REGULAR_FILE").expect("create concurrent file");
                }),
            )
            .expect_err("V7: collision with regular file MUST fail closed");
        assert!(
            file_err.contains("not a valid non-reparse directory")
                || file_err.contains("not a directory"),
            "V7: unexpected file collision error: {file_err}"
        );
        guard_2.finish().expect("finish guard 2");
        assert_eq!(
            std::fs::read_to_string(&target_file).expect("external file must survive intact"),
            "V7_REGULAR_FILE"
        );

        // 3. Concurrent external creation of an NTFS junction at `target`: MUST fail closed
        //    WITHOUT deleting or following the junction!
        let target_junc = workspace.join(".codex_v7_junction");
        let profile_3 = win32::AppContainerProfile::create_or_open(None).expect("create profile 3");
        let mut guard_3 =
            win32::AclGuard::new_in_journal_dir(profile_3, &journal_dir).expect("create guard 3");
        let junc_err = guard_3
            .ensure_placeholder_dir_with_hook(
                &target_junc,
                std::slice::from_ref(&workspace),
                Some(&mut |cur| {
                    let out = Command::new("cmd.exe")
                        .args([
                            "/d",
                            "/c",
                            "mklink",
                            "/J",
                            &cur.to_string_lossy(),
                            &outside.to_string_lossy(),
                        ])
                        .output()
                        .expect("create concurrent junction");
                    assert!(out.status.success());
                }),
            )
            .expect_err("V7: collision with NTFS junction MUST fail closed");
        assert!(
            junc_err.contains("reparse") || junc_err.contains("not a valid non-reparse directory"),
            "V7: unexpected junction collision error: {junc_err}"
        );
        guard_3.finish().expect("finish guard 3");
        assert!(
            std::fs::symlink_metadata(&target_junc).is_ok(),
            "V7: colliding NTFS junction MUST survive untouched"
        );
        std::fs::remove_dir(&target_junc).expect("remove test junction");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v8_held_exclusive_placeholder_handle_blocks_rename_and_rmdir_substitution() {
        const ERROR_SHARING_VIOLATION_OS: i32 = 32;

        let dir = make_test_dir("v8-held-handle-blocks-substitution");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        let target = workspace.join(".codex_v8");
        let stolen = workspace.join(".codex_v8_stolen");
        let before_ws = capture_icacls(&workspace);

        let profile = win32::AppContainerProfile::create_or_open(None).expect("create profile");
        let mut guard =
            win32::AclGuard::new_in_journal_dir(profile, &journal_dir).expect("create guard");
        let jp = guard.journal_path().expect("jp").to_path_buf();

        let ensured = guard
            .ensure_placeholder_dir(&target, std::slice::from_ref(&workspace))
            .expect("V8: ensure_placeholder_dir must succeed");
        assert_eq!(ensured, target);
        let orig_id = win32::query_dir_identity(&target).expect("V8: query target identity");

        // While AclGuard holds the NtCreateFile handle (NO FILE_SHARE_DELETE), external
        // rename, remove_dir, and CreateFileW(DELETE) MUST ALL fail with ERROR_SHARING_VIOLATION (32)!
        let rn_err = std::fs::rename(&target, &stolen)
            .expect_err("V8: external rename MUST be blocked while AclGuard holds handle");
        assert_eq!(
            rn_err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION_OS),
            "V8: expected ERROR_SHARING_VIOLATION (32) on rename, got {rn_err:?}"
        );
        let rm_err = std::fs::remove_dir(&target)
            .expect_err("V8: external remove_dir MUST be blocked while AclGuard holds handle");
        assert_eq!(
            rm_err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION_OS),
            "V8: expected ERROR_SHARING_VIOLATION (32) on remove_dir, got {rm_err:?}"
        );
        let ext_del_err = win32::test_helpers_open_shared_delete_dir_handle(&target)
            .err()
            .expect("V8: external CreateFileW(DELETE) MUST be blocked while AclGuard holds handle");
        assert_eq!(
            ext_del_err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION_OS),
            "V8: expected ERROR_SHARING_VIOLATION (32) on CreateFileW(DELETE), got {ext_del_err:?}"
        );

        // Apply DACL protection directly on the held handle and re-verify substitution is STILL blocked!
        guard
            .deny_write_delete(&target)
            .expect("V8: deny_write_delete on held placeholder handle must succeed");
        assert_eq!(
            std::fs::rename(&target, &stolen)
                .expect_err("V8: rename must stay blocked after deny_write_delete")
                .raw_os_error(),
            Some(ERROR_SHARING_VIOLATION_OS)
        );
        assert_eq!(
            win32::query_dir_identity(&target).expect("re-query target identity"),
            orig_id
        );

        // Finish guard: restores DACL on held handle, drops FILE_DELETE_ON_CLOSE handle -> target gone!
        guard
            .finish()
            .expect("V8: AclGuard::finish must cleanly restore DACL and atomically delete target");
        assert!(!target.exists(), "V8: target must be atomically gone after finish");
        assert!(!stolen.exists(), "V8: stolen path must never exist");
        assert!(!jp.exists(), "V8: journal must be finalized cleanly");
        assert_eq!(capture_icacls(&workspace), before_ws);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v9_hard_kill_after_nt_create_auto_deletes_placeholder_and_recovers_multilevel() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        if let Some(mode) = env::var_os("CODEX_TEST_V9_CHILD_MODE") {
            let mode = mode.to_string_lossy().into_owned();
            if mode == "recover" {
                let cmd =
                    parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "single_pre_journal" {
                let ws = PathBuf::from(env::var("CODEX_TEST_V9_WS").expect("ws"));
                let _held = win32::test_helpers_nt_create_dir_delete_on_close(&ws, ".codex_v9_single")
                    .expect("V9 child NtCreateFile")
                    .expect("V9 child must freshly create .codex_v9_single");
                println!("V9_READY");
                // Block until parent kills us with TerminateProcess (child.kill()).
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            } else if mode == "multilevel_held" {
                let ws = PathBuf::from(env::var("CODEX_TEST_V9_WS").expect("ws"));
                let journal_dir = PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));
                let target = ws.join("new_parent").join(".codex");
                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("V9 child profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("V9 child guard");
                guard
                    .ensure_placeholder_dir(&target, std::slice::from_ref(&ws))
                    .expect("V9 child ensure_placeholder_dir");
                println!("V9_READY");
                // Hold `guard` (and both FILE_DELETE_ON_CLOSE handles) until hard-killed!
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }

        let dir = make_test_dir("v9-hard-kill-auto-delete");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");
        let exe = env::current_exe().expect("current_exe");

        // -------------------------------------------------------------------------
        // Part A: Hard-kill (`TerminateProcess`) right after NtCreateFile(FILE_DELETE_ON_CLOSE)
        // BEFORE ANY journal persist -> NT kernel automatically deletes `.codex_v9_single`!
        // -------------------------------------------------------------------------
        let single_codex = workspace.join(".codex_v9_single");
        let mut child_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v9_hard_kill_after_nt_create_auto_deletes_placeholder_and_recovers_multilevel",
                "--nocapture",
            ])
            .env("CODEX_TEST_V9_CHILD_MODE", "single_pre_journal")
            .env("CODEX_TEST_V9_WS", &workspace)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn V9 Part A child");
        {
            let mut reader = BufReader::new(child_a.stdout.take().expect("child_a stdout"));
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read child_a ready");
                assert!(n > 0, "V9 Part A child exited before V9_READY");
                if line.trim() == "V9_READY" {
                    break;
                }
            }
        }
        assert!(
            single_codex.exists(),
            "V9 Part A: .codex_v9_single must exist while child holds handle"
        );
        child_a.kill().expect("V9 Part A: TerminateProcess child_a");
        let _ = child_a.wait();
        assert!(
            !single_codex.exists(),
            "V9 Part A: NT kernel MUST automatically delete .codex_v9_single upon hard-kill (ZERO untracked leak!)"
        );

        // -------------------------------------------------------------------------
        // Part B: Multi-level `new_parent/.codex` hard-kill -> NT kernel auto-deletes
        // `.codex`, and production `--recover-acl-journal` cleans up now-empty
        // `new_parent` using its verified DirIdentity and finalizes the journal!
        // -------------------------------------------------------------------------
        let new_parent = workspace.join("new_parent");
        let nested_codex = new_parent.join(".codex");
        let mut child_b = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v9_hard_kill_after_nt_create_auto_deletes_placeholder_and_recovers_multilevel",
                "--nocapture",
            ])
            .env("CODEX_TEST_V9_CHILD_MODE", "multilevel_held")
            .env("CODEX_TEST_V9_WS", &workspace)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn V9 Part B child");
        {
            let mut reader = BufReader::new(child_b.stdout.take().expect("child_b stdout"));
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read child_b ready");
                assert!(n > 0, "V9 Part B child exited before V9_READY");
                if line.trim() == "V9_READY" {
                    break;
                }
            }
        }
        assert!(new_parent.exists(), "V9 Part B: new_parent must exist while child is alive");
        assert!(nested_codex.exists(), "V9 Part B: new_parent/.codex must exist while child is alive");
        child_b.kill().expect("V9 Part B: TerminateProcess child_b");
        let _ = child_b.wait();

        assert!(
            !nested_codex.exists(),
            "V9 Part B: NT kernel MUST automatically delete leaf .codex upon hard-kill"
        );

        let rec_out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v9_hard_kill_after_nt_create_auto_deletes_placeholder_and_recovers_multilevel",
                "--nocapture",
            ])
            .env("CODEX_TEST_V9_CHILD_MODE", "recover")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn V9 Part B --recover-acl-journal");
        let stdout = String::from_utf8_lossy(&rec_out.stdout);
        let stderr = String::from_utf8_lossy(&rec_out.stderr);
        assert_eq!(
            rec_out.status.code(),
            Some(0),
            "V9 Part B: --recover-acl-journal must exit 0; stdout={stdout}\nstderr={stderr}"
        );
        let json_line = stdout
            .lines()
            .find(|line| line.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("expected JSON report, got:\n{stdout}"));
        let parsed = mini_json::parse(json_line).expect("parse V9 recovery JSON");
        assert_eq!(parsed.get("recovered").and_then(mini_json::Value::as_u64), Some(1));
        assert_eq!(
            parsed
                .get("errors")
                .and_then(mini_json::Value::as_array)
                .map(<[mini_json::Value]>::len),
            Some(0),
            "V9 Part B: recovery errors must be empty, got: {json_line}"
        );
        assert!(
            !new_parent.exists(),
            "V9 Part B: --recover-acl-journal MUST clean up now-empty new_parent"
        );
        assert_eq!(
            std::fs::read_dir(&journal_dir).expect("read journal_dir").count(),
            0,
            "V9 Part B: journal must be finalized after recovery"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_v10_external_shared_delete_handle_blocks_recovery_and_retains_journal_until_closed() {
        use std::process::Command;

        if env::var_os("CODEX_TEST_V10_RECOVER_CLI").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
        }

        let dir = make_test_dir("v10-shared-delete-blocks-recovery");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");

        let codex_dir = workspace.join(".codex_v10");
        std::fs::create_dir(&codex_dir).expect("create .codex_v10");
        let orig_id = win32::query_dir_identity(&codex_dir).expect("query orig_id");

        let mut dead_child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dead pid");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        let journal = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-10".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: codex_dir.clone(),
                staging_path: None,
                identity: Some(orig_id),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let jf = journal_dir.join(format!("run-{dead_pid}-v10.json"));
        std::fs::write(&jf, journal.to_json()).expect("write V10 dead-PID journal");

        // Exact reviewer V10 production-recovery probe: hold an external DELETE |
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE handle on `.codex_v10`.
        let ext_delete_handle = win32::test_helpers_open_shared_delete_dir_handle(&codex_dir)
            .expect("open external shared DELETE handle on .codex_v10");

        let exe = env::current_exe().expect("current_exe");
        let out_blocked = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v10_external_shared_delete_handle_blocks_recovery_and_retains_journal_until_closed",
                "--nocapture",
            ])
            .env("CODEX_TEST_V10_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn blocked --recover-acl-journal");
        let stdout_blocked = String::from_utf8_lossy(&out_blocked.stdout);
        let stderr_blocked = String::from_utf8_lossy(&out_blocked.stderr);
        assert_eq!(
            out_blocked.status.code(),
            Some(1),
            "V10: --recover-acl-journal MUST exit 1 when external DELETE handle blocks deletion; stdout={stdout_blocked}\nstderr={stderr_blocked}"
        );
        let json_blocked = stdout_blocked
            .lines()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("expected JSON report, got:\n{stdout_blocked}"));
        let parsed_blocked = mini_json::parse(json_blocked).expect("parse blocked recovery JSON");
        assert_eq!(
            parsed_blocked
                .get("recovered")
                .and_then(mini_json::Value::as_u64),
            Some(0),
            "V10: recovered MUST be 0 while blocked: {json_blocked}"
        );
        let errs_blocked = parsed_blocked
            .get("errors")
            .and_then(mini_json::Value::as_array)
            .expect("V10: errors array");
        assert!(
            !errs_blocked.is_empty(),
            "V10: errors MUST be non-empty on sharing violation: {json_blocked}"
        );
        assert!(
            errs_blocked.iter().any(|e| {
                let s = e.as_str().unwrap_or("");
                s.contains("os error 32") || s.contains("being used by another process")
            }),
            "V10: error must report ERROR_SHARING_VIOLATION (32), got: {json_blocked}"
        );
        assert!(
            jf.exists(),
            "V10: ACL journal file MUST remain on disk (NOT finalized/deleted) while blocked"
        );
        assert!(
            codex_dir.exists(),
            "V10: directory MUST still exist while external DELETE handle is open"
        );
        assert_eq!(
            win32::query_dir_identity(&codex_dir).expect("re-query .codex_v10"),
            orig_id,
            "V10: directory identity must remain unchanged"
        );
        // Prove delete-pending was NOT set: creating and removing a probe file inside `.codex_v10`
        // would fail with STATUS_DELETE_PENDING (ERROR_ACCESS_DENIED) if delete-pending had been set!
        let probe_file = codex_dir.join("not_delete_pending.txt");
        std::fs::write(&probe_file, "OK")
            .expect("V10: delete-pending MUST NOT have been set on .codex_v10");
        std::fs::remove_file(&probe_file).expect("remove probe file");

        // Close external handle and re-run `--recover-acl-journal`: now MUST succeed cleanly!
        drop(ext_delete_handle);
        let out_ok = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_v10_external_shared_delete_handle_blocks_recovery_and_retains_journal_until_closed",
                "--nocapture",
            ])
            .env("CODEX_TEST_V10_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn unblocked --recover-acl-journal");
        let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
        let stderr_ok = String::from_utf8_lossy(&out_ok.stderr);
        assert_eq!(
            out_ok.status.code(),
            Some(0),
            "V10: --recover-acl-journal MUST exit 0 once external handle closes; stdout={stdout_ok}\nstderr={stderr_ok}"
        );
        let json_ok = stdout_ok
            .lines()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("expected JSON report, got:\n{stdout_ok}"));
        let parsed_ok = mini_json::parse(json_ok).expect("parse unblocked recovery JSON");
        assert_eq!(
            parsed_ok.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "V10: expected recovered=1 after closing handle: {json_ok}"
        );
        assert_eq!(
            parsed_ok
                .get("errors")
                .and_then(mini_json::Value::as_array)
                .map(<[mini_json::Value]>::len),
            Some(0),
            "V10: expected errors=[] after closing handle: {json_ok}"
        );
        assert!(
            !codex_dir.exists(),
            "V10: .codex_v10 MUST be irrevocably deleted once external handle is closed"
        );
        assert!(
            !jf.exists(),
            "V10: ACL journal MUST be finalized/deleted after successful recovery"
        );

        // Part B: Also verify AclGuard::finish() fallback cleanup rejects an external shared
        // DELETE handle (ERROR_SHARING_VIOLATION) and retains the journal without setting
        // delete-pending, then recovers cleanly once the external handle closes!
        let target_b = workspace.join(".codex_v10_finish");
        let profile_b = win32::AppContainerProfile::create_or_open(None).expect("create profile B");
        let mut guard_b =
            win32::AclGuard::new_in_journal_dir(profile_b, &journal_dir).expect("create guard B");
        let jp_b = guard_b.journal_path().expect("jp_b").to_path_buf();
        let target_b_hook = target_b.clone();
        let injected_b = std::rc::Rc::new(std::cell::RefCell::new(false));
        let injected_b_hook = std::rc::Rc::clone(&injected_b);
        guard_b.set_on_persist_journal(Some(Box::new(move |entry| {
            let Some(ph) = entry.created_placeholders.last() else {
                return Ok(());
            };
            if ph.pending_create {
                return Ok(());
            }
            if !*injected_b_hook.borrow() {
                *injected_b_hook.borrow_mut() = true;
                std::fs::write(target_b_hook.join("tmp.txt"), "x").expect("create blocker");
            }
            Err("injected persist failure for V10 finish test".to_string())
        })));
        let _ = guard_b
            .ensure_placeholder_dir(&target_b, std::slice::from_ref(&workspace))
            .expect_err("persist failure expected");
        guard_b.set_on_persist_journal(None);
        // Remove blocker file so target_b is now empty, then open an external shared DELETE handle!
        std::fs::remove_file(target_b.join("tmp.txt")).expect("remove blocker");
        let ext_finish_handle = win32::test_helpers_open_shared_delete_dir_handle(&target_b)
            .expect("open external shared DELETE handle before finish");
        let finish_err = guard_b
            .finish()
            .expect_err("V10: AclGuard::finish MUST return Err on external DELETE sharing violation");
        assert!(
            finish_err.contains("os error 32") || finish_err.contains("being used by another process"),
            "V10 finish error must report sharing violation, got: {finish_err}"
        );
        assert!(jp_b.exists(), "V10: finish MUST retain journal when blocked by external DELETE handle");
        assert!(target_b.exists(), "V10: target_b MUST survive while blocked");
        // Verify delete-pending was NOT set on target_b.
        let probe_b = target_b.join("probe_b.txt");
        std::fs::write(&probe_b, "OK").expect("V10: delete-pending must not be set on target_b");
        std::fs::remove_file(&probe_b).expect("remove probe_b");
        drop(ext_finish_handle);
        let _ = std::fs::remove_file(&jp_b);
        let _ = std::fs::remove_dir(&target_b);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r8_1_failed_persist_post_drop_rename_retains_journal_when_disp_not_ok() {
        use std::cell::RefCell;
        use std::process::Command;
        use std::rc::Rc;

        if env::var_os("CODEX_TEST_R8_1_RECOVER_CLI").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
        }

        let dir = make_test_dir("r8-1-post-drop-rename");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");
        let exe = env::current_exe().expect("current_exe");

        let spawn_dead_pid = || {
            let mut child = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 0"])
                .spawn()
                .expect("spawn dead pid");
            let pid = child.id();
            let _ = child.wait();
            pid
        };

        // -------------------------------------------------------------------------
        // Subcase A (`disp_ok == false` + post-drop rename -> `NotFound`):
        // Make created placeholder non-empty before post-create `persist_journal()`
        // fails so `disp_ok == false`, then rename `cur` to `moved_original` right
        // after `drop(seg_h)` before the post-drop probe!
        // -------------------------------------------------------------------------
        let target_a = workspace.join(".codex_r8_1_a");
        let moved_original = workspace.join(".codex_r8_1_a_moved_original");
        let profile_a = win32::AppContainerProfile::create_or_open(None).expect("profile A");
        let mut guard_a =
            win32::AclGuard::new_in_journal_dir(profile_a, &journal_dir).expect("guard A");
        let jp_a = guard_a.journal_path().expect("jp A").to_path_buf();

        let captured_id_a: Rc<RefCell<Option<win32::DirIdentity>>> = Rc::new(RefCell::new(None));
        let captured_id_a_hook = Rc::clone(&captured_id_a);
        let injected_a = Rc::new(RefCell::new(false));
        let injected_a_hook = Rc::clone(&injected_a);
        let target_a_persist = target_a.clone();
        guard_a.set_on_persist_journal(Some(Box::new(move |entry| {
            let Some(ph) = entry.created_placeholders.last() else {
                return Ok(());
            };
            if ph.pending_create {
                return Ok(());
            }
            if !*injected_a_hook.borrow() {
                *injected_a_hook.borrow_mut() = true;
                *captured_id_a_hook.borrow_mut() = ph.identity;
                std::fs::write(target_a_persist.join("marker.txt"), "SURVIVING_ORIGINAL")
                    .expect("R8-1 A: write file inside placeholder so disp_ok == false");
            }
            Err("review8 forced persist failure".to_string())
        })));

        let drop_observed_a = Rc::new(RefCell::new(None));
        let drop_observed_a_hook = Rc::clone(&drop_observed_a);
        let moved_original_hook = moved_original.clone();
        guard_a.set_on_after_rollback_handle_drop(Some(Box::new(move |cur, disp_ok| {
            *drop_observed_a_hook.borrow_mut() = Some(disp_ok);
            assert!(
                !disp_ok,
                "R8-1 Subcase A: disp_ok MUST be false on non-empty placeholder"
            );
            std::fs::rename(cur, &moved_original_hook)
                .expect("R8-1 Subcase A: external rename right after drop(seg_h)");
        })));

        let err_a = guard_a
            .ensure_placeholder_dir(&target_a, std::slice::from_ref(&workspace))
            .expect_err("R8-1 Subcase A: ensure_placeholder_dir must return Err");
        guard_a.set_on_persist_journal(None);
        guard_a.set_on_after_rollback_handle_drop(None);

        assert_eq!(*drop_observed_a.borrow(), Some(false));
        assert!(
            err_a.contains("review8 forced persist failure")
                && err_a.contains("could not be confirmed"),
            "R8-1 Subcase A: unexpected ensure_placeholder_dir error: {err_a}"
        );
        assert!(!target_a.exists(), "target_a was renamed away");
        assert!(
            moved_original.exists(),
            "R8-1 Subcase A: moved_original MUST survive"
        );
        assert_eq!(
            std::fs::read_to_string(moved_original.join("marker.txt")).expect("read marker"),
            "SURVIVING_ORIGINAL"
        );
        let orig_id_a = captured_id_a.borrow().expect("orig_id_a");
        assert_eq!(
            win32::query_dir_identity(&moved_original).expect("query moved_original"),
            orig_id_a
        );

        // Critical R8-1 check: AclGuard::finish() MUST return Err and RETAIN the journal on disk!
        let finish_err_a = guard_a.finish().expect_err(
            "R8-1 Subcase A: AclGuard::finish MUST return Err when unconfirmed post-drop placeholder disappeared",
        );
        assert!(
            finish_err_a.contains("unconfirmed delete-on-close handle drop")
                && finish_err_a.contains("retaining journal ownership"),
            "R8-1 Subcase A: unexpected finish error: {finish_err_a}"
        );
        assert!(
            jp_a.exists(),
            "R8-1 Subcase A: ACL journal MUST remain on disk (NOT deleted by finish)"
        );
        assert!(
            moved_original.exists(),
            "R8-1 Subcase A: moved_original must still survive after finish"
        );
        let mut retained_a = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_a).expect("read retained journal A"),
        )
        .expect("parse retained journal A");
        assert_eq!(retained_a.created_placeholders.len(), 1);
        assert_eq!(retained_a.created_placeholders[0].path, target_a);
        assert_eq!(retained_a.created_placeholders[0].identity, Some(orig_id_a));
        assert!(
            retained_a.created_placeholders[0].unconfirmed_post_drop,
            "retained journal must persist unconfirmed_post_drop=true"
        );

        // Verify `--recover-acl-journal` ALSO refuses to finalize while moved_original is missing
        // (even if an unrelated replacement directory now occupies `target_a`!), and finalizes
        // cleanly once `moved_original` is returned to `target_a` and emptied!
        let dead_pid_a = spawn_dead_pid();
        retained_a.pid = dead_pid_a;
        retained_a.pid_creation_time = Some(1);
        let dead_jf_a = journal_dir.join(format!("run-{dead_pid_a}-r8-1a.json"));
        std::fs::remove_file(&jp_a).expect("remove live jp_a");
        std::fs::write(&dead_jf_a, retained_a.to_json()).expect("write dead_jf_a");

        std::fs::create_dir(&target_a).expect("create unrelated replacement at target_a");
        let repl_id_a = win32::query_dir_identity(&target_a).expect("query repl_id_a");
        assert_ne!(repl_id_a, orig_id_a);

        let rec_missing = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r8_1_failed_persist_post_drop_rename_retains_journal_when_disp_not_ok",
                "--nocapture",
            ])
            .env("CODEX_TEST_R8_1_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn --recover-acl-journal while moved away");
        assert_eq!(
            rec_missing.status.code(),
            Some(1),
            "R8-1: --recover-acl-journal MUST exit 1 when unconfirmed post-drop placeholder was replaced"
        );
        assert!(
            dead_jf_a.exists(),
            "R8-1: --recover-acl-journal MUST retain journal when unconfirmed post-drop original is missing/replaced"
        );
        assert!(
            target_a.exists()
                && win32::query_dir_identity(&target_a).expect("re-query replacement") == repl_id_a,
            "R8-1: unrelated replacement at target_a MUST NOT be deleted"
        );

        // Now remove replacement, move original back to `target_a`, empty it, and recover cleanly.
        std::fs::remove_dir(&target_a).expect("remove unrelated replacement");
        std::fs::rename(&moved_original, &target_a).expect("move original back to target_a");
        std::fs::remove_file(target_a.join("marker.txt")).expect("empty returned original");
        let rec_returned = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r8_1_failed_persist_post_drop_rename_retains_journal_when_disp_not_ok",
                "--nocapture",
            ])
            .env("CODEX_TEST_R8_1_RECOVER_CLI", "1")
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
            .output()
            .expect("spawn --recover-acl-journal after returning original");
        assert_eq!(rec_returned.status.code(), Some(0));
        assert!(!target_a.exists(), "returned & emptied verified original must be deleted");
        assert!(!dead_jf_a.exists(), "journal must be finalized once verified original is deleted");

        // Also check `cleanup_inner()`'s own failed delete-disposition + post-drop rename path!
        let target_a2 = workspace.join(".codex_r8_1_finish_drop_rename");
        let moved_a2 = workspace.join(".codex_r8_1_finish_moved");
        let profile_a2 = win32::AppContainerProfile::create_or_open(None).expect("profile A2");
        let mut guard_a2 =
            win32::AclGuard::new_in_journal_dir(profile_a2, &journal_dir).expect("guard A2");
        let jp_a2 = guard_a2.journal_path().expect("jp A2").to_path_buf();
        guard_a2
            .ensure_placeholder_dir(&target_a2, std::slice::from_ref(&workspace))
            .expect("ensure target_a2");
        std::fs::write(target_a2.join("keep.txt"), "NON_EMPTY_AT_FINISH").expect("write keep.txt");
        let moved_a2_hook = moved_a2.clone();
        guard_a2.set_on_after_rollback_handle_drop(Some(Box::new(move |cur, disp_ok| {
            assert!(!disp_ok);
            std::fs::rename(cur, &moved_a2_hook).expect("rename right after finish handle drop");
        })));
        let _ = guard_a2
            .finish()
            .expect_err("finish must fail when target_a2 was non-empty at handle drop");
        assert!(jp_a2.exists(), "jp_a2 must be retained");
        let parsed_a2 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_a2).expect("read jp_a2"),
        )
        .expect("parse jp_a2");
        assert_eq!(parsed_a2.created_placeholders.len(), 1);
        assert!(
            parsed_a2.created_placeholders[0].unconfirmed_post_drop,
            "cleanup_inner post-drop rename must record unconfirmed_post_drop=true"
        );
        let _ = std::fs::remove_file(&jp_a2);
        let _ = std::fs::remove_dir_all(&moved_a2);

        // -------------------------------------------------------------------------
        // Subcase B (`disp_ok == true` + post-drop `NotFound` / `Replaced`):
        // Empty created placeholder, post-create `persist_journal()` fails,
        // `disp_ok == true` deletes `cur` on handle drop -> even if a brand-new
        // replacement is created right after `drop(seg_h)`, `ensure_placeholder_dir`
        // pops cleanly and `AclGuard::finish()` finalizes cleanly leaving replacement
        // untouched!
        // -------------------------------------------------------------------------
        for create_replacement in [false, true] {
            let suffix = if create_replacement { "replaced" } else { "notfound" };
            let target_b = workspace.join(format!(".codex_r8_1_b_{suffix}"));
            let profile_b = win32::AppContainerProfile::create_or_open(None).expect("profile B");
            let mut guard_b =
                win32::AclGuard::new_in_journal_dir(profile_b, &journal_dir).expect("guard B");
            let jp_b = guard_b.journal_path().expect("jp B").to_path_buf();

            let orig_id_b: Rc<RefCell<Option<win32::DirIdentity>>> = Rc::new(RefCell::new(None));
            let orig_id_b_hook = Rc::clone(&orig_id_b);
            let injected_b = Rc::new(RefCell::new(false));
            let injected_b_hook = Rc::clone(&injected_b);
            guard_b.set_on_persist_journal(Some(Box::new(move |entry| {
                let Some(ph) = entry.created_placeholders.last() else {
                    return Ok(());
                };
                if ph.pending_create || *injected_b_hook.borrow() {
                    return Ok(());
                }
                *injected_b_hook.borrow_mut() = true;
                *orig_id_b_hook.borrow_mut() = ph.identity;
                Err("review8 forced persist failure on empty dir".to_string())
            })));

            let repl_id_b: Rc<RefCell<Option<win32::DirIdentity>>> = Rc::new(RefCell::new(None));
            let repl_id_b_hook = Rc::clone(&repl_id_b);
            guard_b.set_on_after_rollback_handle_drop(Some(Box::new(move |cur, disp_ok| {
                assert!(disp_ok, "R8-1 Subcase B: disp_ok MUST be true on empty placeholder");
                assert!(
                    !cur.exists(),
                    "R8-1 Subcase B: NT kernel must delete empty placeholder immediately on drop(seg_h)"
                );
                if create_replacement {
                    std::fs::create_dir(cur).expect("create immediate post-drop replacement");
                    std::fs::write(cur.join("user_repl.txt"), "USER_REPLACEMENT")
                        .expect("write replacement marker");
                    *repl_id_b_hook.borrow_mut() =
                        Some(win32::query_dir_identity(cur).expect("query replacement id"));
                }
            })));

            let err_b = guard_b
                .ensure_placeholder_dir(&target_b, std::slice::from_ref(&workspace))
                .expect_err("R8-1 Subcase B: persist failure must return Err");
            guard_b.set_on_persist_journal(None);
            guard_b.set_on_after_rollback_handle_drop(None);
            assert!(
                err_b.contains("review8 forced persist failure on empty dir")
                    && !err_b.contains("retained in ACL journal"),
                "R8-1 Subcase B ({suffix}): unexpected error: {err_b}"
            );

            guard_b
                .finish()
                .expect("R8-1 Subcase B: AclGuard::finish MUST finalize cleanly when disp_ok == true");
            assert!(
                !jp_b.exists(),
                "R8-1 Subcase B ({suffix}): journal must be deleted on clean finish"
            );
            if create_replacement {
                let rid = repl_id_b.borrow().expect("repl_id_b");
                assert_ne!(rid, orig_id_b.borrow().expect("orig_id_b"));
                assert!(target_b.exists(), "replacement must survive untouched");
                assert_eq!(
                    std::fs::read_to_string(target_b.join("user_repl.txt")).expect("read repl"),
                    "USER_REPLACEMENT"
                );
                assert_eq!(win32::query_dir_identity(&target_b).expect("re-query repl"), rid);
                std::fs::remove_dir_all(&target_b).expect("clean up replacement");
            } else {
                assert!(!target_b.exists());
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r8_2_nonempty_pre_journal_and_pre_drop_hard_kill_retain_durable_journal() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        if let Some(mode) = env::var_os("CODEX_TEST_R8_2_CHILD_MODE") {
            let mode = mode.to_string_lossy().into_owned();
            if mode == "recover" {
                let cmd =
                    parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "recover_reconcile" {
                let cmd = parse_args(["--recover-acl-journal", "--reconcile-pending"])
                    .expect("parse --recover-acl-journal --reconcile-pending");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "pre_identity_nonempty_kill" {
                let ws = PathBuf::from(env::var("CODEX_TEST_R8_2_WS").expect("ws"));
                let target = PathBuf::from(env::var("CODEX_TEST_R8_2_TARGET").expect("target"));
                let journal_dir =
                    PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));
                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("R8-2 A profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("R8-2 A guard");
                let target_for_hook = target.clone();
                guard.set_on_after_create_placeholder(Some(Box::new(move |cur| {
                    if cur == target_for_hook {
                        std::fs::write(cur.join("pre_journal.txt"), "NONEMPTY_PRE_IDENTITY")
                            .expect("R8-2 A: inject external file before post-create identity persist");
                        println!("R8_2_READY");
                        let _ = std::io::stdout().flush();
                        // Block right BEFORE `query_dir_identity_from_handle` and BEFORE
                        // post-create identity `persist_journal()` until parent calls `child.kill()`.
                        loop {
                            std::thread::sleep(Duration::from_secs(60));
                        }
                    }
                })));
                let _ = guard.ensure_placeholder_dir(&target, std::slice::from_ref(&ws));
                std::process::exit(2);
            } else if mode == "failed_persist_pre_drop_kill" {
                let ws = PathBuf::from(env::var("CODEX_TEST_R8_2_WS").expect("ws"));
                let target = PathBuf::from(env::var("CODEX_TEST_R8_2_TARGET").expect("target"));
                let journal_dir =
                    PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));
                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("R8-2 B profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("R8-2 B guard");
                let injected = std::rc::Rc::new(std::cell::RefCell::new(false));
                let injected_hook = std::rc::Rc::clone(&injected);
                guard.set_on_persist_journal(Some(Box::new(move |entry| {
                    let Some(ph) = entry.created_placeholders.last() else {
                        return Ok(());
                    };
                    if ph.pending_create {
                        return Ok(());
                    }
                    if !*injected_hook.borrow() {
                        *injected_hook.borrow_mut() = true;
                        std::fs::write(ph.path.join("post_create.txt"), "NONEMPTY_FAILED_PERSIST")
                            .expect("R8-2 B: add file before failed post-create persist");
                    }
                    Err("review8 forced post-create persist failure".to_string())
                })));
                let res = guard.ensure_placeholder_dir(&target, std::slice::from_ref(&ws));
                assert!(res.is_err(), "R8-2 B child expected ensure_placeholder_dir Err");
                println!("R8_2_READY");
                let _ = std::io::stdout().flush();
                // Hold `guard` alive without running `AclGuard::Drop` until hard-killed!
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }

        let dir = make_test_dir("r8-2-nonempty-hard-kill-journal");
        let workspace = dir.join("ws");
        let journal_dir_a = dir.join("journals_a");
        let journal_dir_b = dir.join("journals_b");
        let journal_dir_c = dir.join("journals_c");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir_a).expect("create journals_a");
        std::fs::create_dir_all(&journal_dir_b).expect("create journals_b");
        std::fs::create_dir_all(&journal_dir_c).expect("create journals_c");
        let exe = env::current_exe().expect("current_exe");

        let wait_ready_and_kill = |mut child: std::process::Child, label: &str| {
            {
                let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).expect("read child ready");
                    assert!(n > 0, "{label}: child exited before R8_2_READY");
                    if line.trim() == "R8_2_READY" {
                        break;
                    }
                }
            }
            child.kill().expect("TerminateProcess child");
            let _ = child.wait();
        };

        let find_single_journal = |jdir: &std::path::Path| -> PathBuf {
            let mut files: Vec<PathBuf> = std::fs::read_dir(jdir)
                .expect("read journal_dir")
                .filter_map(|e| e.ok().map(|it| it.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            assert_eq!(files.len(), 1, "expected exactly 1 ACL journal in '{}': {files:?}", jdir.display());
            files.remove(0)
        };

        let run_recover_r8_2 = |jdir: &std::path::Path,
                                reconcile: bool,
                                phase: &str|
         -> (Option<i32>, mini_json::Value, String, String) {
            let mode = if reconcile {
                "recover_reconcile"
            } else {
                "recover"
            };
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::win32_r8_2_nonempty_pre_journal_and_pre_drop_hard_kill_retain_durable_journal",
                    "--nocapture",
                ])
                .env("CODEX_TEST_R8_2_CHILD_MODE", mode)
                .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", jdir)
                .output()
                .unwrap_or_else(|e| panic!("{phase}: failed to spawn recovery CLI: {e}"));
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let json_line = stdout
                .lines()
                .find(|l| l.trim_start().starts_with('{'))
                .unwrap_or_else(|| {
                    panic!(
                        "{phase}: expected JSON recovery report, status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                        out.status.code()
                    )
                });
            let parsed = mini_json::parse(json_line).unwrap_or_else(|e| {
                panic!("{phase}: failed to parse recovery JSON ({e}):\nstdout:\n{stdout}\nstderr:\n{stderr}")
            });
            (out.status.code(), parsed, stdout, stderr)
        };

        // -------------------------------------------------------------------------
        // Subcase A: Real child creates placeholder via NtCreateFile, file added
        // inside BEFORE post-create identity persist, hard-killed with TerminateProcess!
        // -------------------------------------------------------------------------
        let target_a = workspace.join(".codex_r8_2_a");
        let child_a = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r8_2_nonempty_pre_journal_and_pre_drop_hard_kill_retain_durable_journal",
                "--nocapture",
            ])
            .env("CODEX_TEST_R8_2_CHILD_MODE", "pre_identity_nonempty_kill")
            .env("CODEX_TEST_R8_2_WS", &workspace)
            .env("CODEX_TEST_R8_2_TARGET", &target_a)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir_a)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn R8-2 Subcase A child");
        wait_ready_and_kill(child_a, "R8-2 Subcase A");

        assert!(
            target_a.exists() && target_a.join("pre_journal.txt").exists(),
            "R8-2 Subcase A: non-empty placeholder must survive kernel FILE_DELETE_ON_CLOSE"
        );
        let jf_a = find_single_journal(&journal_dir_a);
        let entry_a = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf_a).expect("read jf_a"),
        )
        .expect("parse jf_a");
        assert!(
            entry_a.pid_creation_time.is_some(),
            "R8-2 Subcase A: journal must record pid_creation_time"
        );
        assert_eq!(
            entry_a.created_placeholders.len(),
            1,
            "R8-2 Subcase A: on-disk journal MUST already contain 1 pending placeholder"
        );
        assert_eq!(entry_a.created_placeholders[0].path, target_a);
        assert!(entry_a.created_placeholders[0].pending_create);
        assert!(entry_a.created_placeholders[0].identity.is_none());

        // `--recover-acl-journal` MUST preserve `target_a` untouched (even if emptied and given
        // custom protected ACLs!) while retaining the journal (`errors` non-empty, `jf_a` exists).
        let (code_a1, parsed_a1, stdout_a1, stderr_a1) =
            run_recover_r8_2(&journal_dir_a, false, "R8-2 A1");
        assert_eq!(
            code_a1,
            Some(1),
            "R8-2 A1 recovery must exit 1\nstdout:\n{stdout_a1}\nstderr:\n{stderr_a1}"
        );
        assert_eq!(
            parsed_a1.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A1 recovered\nstdout:\n{stdout_a1}\nstderr:\n{stderr_a1}"
        );
        assert_eq!(
            parsed_a1.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A1 skipped_alive\nstdout:\n{stdout_a1}\nstderr:\n{stderr_a1}"
        );
        assert!(
            !parsed_a1
                .get("errors")
                .and_then(mini_json::Value::as_array)
                .expect("errors A1")
                .is_empty(),
            "R8-2 A1: errors must be non-empty\nstdout:\n{stdout_a1}\nstderr:\n{stderr_a1}"
        );
        assert!(target_a.join("pre_journal.txt").exists(), "target_a content must be untouched");
        assert!(
            jf_a.exists(),
            "R8-2 A1: journal MUST be retained on disk\nstdout:\n{stdout_a1}\nstderr:\n{stderr_a1}"
        );

        // Even if `target_a` is emptied (or replaced by an empty user directory with custom ACLs),
        // recovery MUST still NOT delete identity-less `pending_create` directory and MUST retain journal!
        std::fs::remove_file(target_a.join("pre_journal.txt")).expect("remove pre_journal.txt");
        let icacls_a = Command::new("icacls")
            .args([target_a.to_string_lossy().as_ref(), "/inheritance:d"])
            .output()
            .expect("set custom ACL on target_a");
        assert!(icacls_a.status.success());
        let before_acl_a = capture_icacls(&target_a);
        let (code_a2, parsed_a2, stdout_a2, stderr_a2) =
            run_recover_r8_2(&journal_dir_a, false, "R8-2 A2");
        assert_eq!(
            code_a2,
            Some(1),
            "R8-2 A2 recovery must exit 1\nstdout:\n{stdout_a2}\nstderr:\n{stderr_a2}"
        );
        assert_eq!(
            parsed_a2.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A2 recovered\nstdout:\n{stdout_a2}\nstderr:\n{stderr_a2}"
        );
        assert_eq!(
            parsed_a2.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A2 skipped_alive\nstdout:\n{stdout_a2}\nstderr:\n{stderr_a2}"
        );
        assert!(target_a.exists(), "V1/R8-2: empty pre-identity dir MUST NOT be blindly deleted");
        assert_eq!(capture_icacls(&target_a), before_acl_a, "custom ACLs MUST remain untouched");
        assert!(
            jf_a.exists(),
            "R8-2 A2: journal must remain retained while target_a exists\nstdout:\n{stdout_a2}\nstderr:\n{stderr_a2}"
        );

        // R9-1 Part B: Once operator removes `target_a`, plain `--recover-acl-journal` MUST still
        // retain the ambiguous identity-less `pending_create` journal (`exit 1`, `jf_a.exists()`),
        // and explicit `--recover-acl-journal --reconcile-pending` exits 0 and finalizes `jf_a`!
        std::fs::remove_dir(&target_a).expect("operator removes target_a");
        let (code_a3_plain, parsed_a3_plain, stdout_a3_plain, stderr_a3_plain) =
            run_recover_r8_2(&journal_dir_a, false, "R8-2 A3 plain");
        assert_eq!(
            code_a3_plain,
            Some(1),
            "R9-1: plain --recover-acl-journal MUST retain ambiguous pending_create journal\nstdout:\n{stdout_a3_plain}\nstderr:\n{stderr_a3_plain}"
        );
        assert_eq!(
            parsed_a3_plain.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A3 plain recovered\nstdout:\n{stdout_a3_plain}\nstderr:\n{stderr_a3_plain}"
        );
        assert_eq!(
            parsed_a3_plain.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A3 plain skipped_alive\nstdout:\n{stdout_a3_plain}\nstderr:\n{stderr_a3_plain}"
        );
        assert!(
            jf_a.exists(),
            "R9-1: jf_a must remain retained until --reconcile-pending is passed\nstdout:\n{stdout_a3_plain}\nstderr:\n{stderr_a3_plain}"
        );
        let (code_a3, parsed_a3, stdout_a3, stderr_a3) =
            run_recover_r8_2(&journal_dir_a, true, "R8-2 A3 reconcile");
        assert_eq!(
            code_a3,
            Some(0),
            "R8-2 A3 reconcile must exit 0\nstdout:\n{stdout_a3}\nstderr:\n{stderr_a3}"
        );
        assert_eq!(
            parsed_a3.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R8-2 A3 reconcile recovered\nstdout:\n{stdout_a3}\nstderr:\n{stderr_a3}"
        );
        assert_eq!(
            parsed_a3.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 A3 reconcile skipped_alive\nstdout:\n{stdout_a3}\nstderr:\n{stderr_a3}"
        );
        assert!(
            !jf_a.exists(),
            "R8-2/R9-1 A3: journal must be finalized after --reconcile-pending\nstdout:\n{stdout_a3}\nstderr:\n{stderr_a3}"
        );

        // -------------------------------------------------------------------------
        // Subcase B: Real child runs `ensure_placeholder_dir`, pre-create persist
        // succeeds, file added inside `target_b`, post-create identity persist fails,
        // and child is hard-killed BEFORE `AclGuard::Drop`!
        // -------------------------------------------------------------------------
        let target_b = workspace.join(".codex_r8_2_b");
        let child_b = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r8_2_nonempty_pre_journal_and_pre_drop_hard_kill_retain_durable_journal",
                "--nocapture",
            ])
            .env("CODEX_TEST_R8_2_CHILD_MODE", "failed_persist_pre_drop_kill")
            .env("CODEX_TEST_R8_2_WS", &workspace)
            .env("CODEX_TEST_R8_2_TARGET", &target_b)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir_b)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn R8-2 Subcase B child");
        wait_ready_and_kill(child_b, "R8-2 Subcase B");

        assert!(
            target_b.exists() && target_b.join("post_create.txt").exists(),
            "R8-2 Subcase B: non-empty target_b must survive hard kill"
        );
        let jf_b = find_single_journal(&journal_dir_b);
        let entry_b = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf_b).expect("read jf_b"),
        )
        .expect("parse jf_b");
        assert!(
            entry_b.pid_creation_time.is_some(),
            "R8-2 Subcase B: journal must record pid_creation_time"
        );
        assert_eq!(
            entry_b.created_placeholders.len(),
            1,
            "R8-2 Subcase B: disk_placeholders MUST be 1 (NEVER 0!) after failed identity persist + hard kill before Drop"
        );
        assert_eq!(entry_b.created_placeholders[0].path, target_b);
        assert!(entry_b.created_placeholders[0].pending_create);

        let (code_b1, parsed_b1, stdout_b1, stderr_b1) =
            run_recover_r8_2(&journal_dir_b, false, "R8-2 B1");
        assert_eq!(
            code_b1,
            Some(1),
            "R8-2 B1 must exit 1\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert_eq!(
            parsed_b1.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 B1 recovered\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert_eq!(
            parsed_b1.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 B1 skipped_alive\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert!(
            jf_b.exists(),
            "R8-2 Subcase B: journal must stay retained while target_b exists\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        std::fs::remove_dir_all(&target_b).expect("operator removes target_b");
        let (code_b2_plain, parsed_b2_plain, stdout_b2_plain, stderr_b2_plain) =
            run_recover_r8_2(&journal_dir_b, false, "R8-2 B2 plain");
        assert_eq!(
            code_b2_plain,
            Some(1),
            "R8-2 B2 plain must exit 1\nstdout:\n{stdout_b2_plain}\nstderr:\n{stderr_b2_plain}"
        );
        assert_eq!(
            parsed_b2_plain.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 B2 plain recovered\nstdout:\n{stdout_b2_plain}\nstderr:\n{stderr_b2_plain}"
        );
        assert_eq!(
            parsed_b2_plain.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 B2 plain skipped_alive\nstdout:\n{stdout_b2_plain}\nstderr:\n{stderr_b2_plain}"
        );
        assert!(
            jf_b.exists(),
            "R8-2 B2 plain: jf_b must remain retained\nstdout:\n{stdout_b2_plain}\nstderr:\n{stderr_b2_plain}"
        );
        let (code_b2, parsed_b2, stdout_b2, stderr_b2) =
            run_recover_r8_2(&journal_dir_b, true, "R8-2 B2 reconcile");
        assert_eq!(
            code_b2,
            Some(0),
            "R8-2 B2 reconcile must exit 0\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );
        assert_eq!(
            parsed_b2.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R8-2 B2 reconcile recovered\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );
        assert_eq!(
            parsed_b2.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 B2 reconcile skipped_alive\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );
        assert!(
            !jf_b.exists(),
            "R8-2 B2 reconcile: jf_b must be finalized\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );

        // -------------------------------------------------------------------------
        // Subcase C: Multi-level chain `multi_parent/.codex_leaf` where `multi_parent`
        // persisted verified identity and non-empty `.codex_leaf` is hard-killed
        // before leaf identity persist!
        // -------------------------------------------------------------------------
        let parent_c = workspace.join("multi_parent_r8_2");
        let leaf_c = parent_c.join(".codex_leaf");
        let child_c = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r8_2_nonempty_pre_journal_and_pre_drop_hard_kill_retain_durable_journal",
                "--nocapture",
            ])
            .env("CODEX_TEST_R8_2_CHILD_MODE", "pre_identity_nonempty_kill")
            .env("CODEX_TEST_R8_2_WS", &workspace)
            .env("CODEX_TEST_R8_2_TARGET", &leaf_c)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir_c)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn R8-2 Subcase C child");
        wait_ready_and_kill(child_c, "R8-2 Subcase C");

        let jf_c = find_single_journal(&journal_dir_c);
        let entry_c = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf_c).expect("read jf_c"),
        )
        .expect("parse jf_c");
        assert!(
            entry_c.pid_creation_time.is_some(),
            "R8-2 Subcase C: journal must record pid_creation_time"
        );
        assert_eq!(entry_c.created_placeholders.len(), 2);
        assert_eq!(entry_c.created_placeholders[0].path, parent_c);
        assert!(entry_c.created_placeholders[0].identity.is_some());
        assert!(!entry_c.created_placeholders[0].pending_create);
        assert_eq!(entry_c.created_placeholders[1].path, leaf_c);
        assert!(entry_c.created_placeholders[1].identity.is_none());
        assert!(entry_c.created_placeholders[1].pending_create);

        let (code_c1, parsed_c1, stdout_c1, stderr_c1) =
            run_recover_r8_2(&journal_dir_c, false, "R8-2 C1");
        assert_eq!(
            code_c1,
            Some(1),
            "R8-2 C1 must exit 1\nstdout:\n{stdout_c1}\nstderr:\n{stderr_c1}"
        );
        assert_eq!(
            parsed_c1.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 C1 recovered\nstdout:\n{stdout_c1}\nstderr:\n{stderr_c1}"
        );
        assert_eq!(
            parsed_c1.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 C1 skipped_alive\nstdout:\n{stdout_c1}\nstderr:\n{stderr_c1}"
        );
        assert!(
            jf_c.exists(),
            "R8-2 C1: jf_c must remain retained\nstdout:\n{stdout_c1}\nstderr:\n{stderr_c1}"
        );
        assert!(leaf_c.exists());
        std::fs::remove_dir_all(&leaf_c).expect("operator removes leaf_c");
        let (code_c2_plain, parsed_c2_plain, stdout_c2_plain, stderr_c2_plain) =
            run_recover_r8_2(&journal_dir_c, false, "R8-2 C2 plain");
        assert_eq!(
            code_c2_plain,
            Some(1),
            "R8-2 C2 plain must exit 1\nstdout:\n{stdout_c2_plain}\nstderr:\n{stderr_c2_plain}"
        );
        assert_eq!(
            parsed_c2_plain.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 C2 plain recovered\nstdout:\n{stdout_c2_plain}\nstderr:\n{stderr_c2_plain}"
        );
        assert_eq!(
            parsed_c2_plain.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 C2 plain skipped_alive\nstdout:\n{stdout_c2_plain}\nstderr:\n{stderr_c2_plain}"
        );
        assert!(
            !parent_c.exists(),
            "R8-2/R9-1 Subcase C: recovery must automatically delete verified multi_parent once leaf is cleared\nstdout:\n{stdout_c2_plain}\nstderr:\n{stderr_c2_plain}"
        );
        assert!(
            jf_c.exists(),
            "R9-1 Subcase C: pending leaf record must remain retained until --reconcile-pending\nstdout:\n{stdout_c2_plain}\nstderr:\n{stderr_c2_plain}"
        );
        let (code_c2, parsed_c2, stdout_c2, stderr_c2) =
            run_recover_r8_2(&journal_dir_c, true, "R8-2 C2 reconcile");
        assert_eq!(
            code_c2,
            Some(0),
            "R8-2 C2 reconcile must exit 0\nstdout:\n{stdout_c2}\nstderr:\n{stderr_c2}"
        );
        assert_eq!(
            parsed_c2.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R8-2 C2 reconcile recovered\nstdout:\n{stdout_c2}\nstderr:\n{stderr_c2}"
        );
        assert_eq!(
            parsed_c2.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R8-2 C2 reconcile skipped_alive\nstdout:\n{stdout_c2}\nstderr:\n{stderr_c2}"
        );
        assert!(
            !jf_c.exists(),
            "R8-2 C2 reconcile: jf_c must be finalized\nstdout:\n{stdout_c2}\nstderr:\n{stderr_c2}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r9_1_moved_nonempty_crash_survivors_retain_journal_via_file_id_and_pending_reconcile()
    {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        if let Some(mode) = env::var_os("CODEX_TEST_R9_1_CHILD_MODE") {
            let mode = mode.to_string_lossy().into_owned();
            if mode == "recover" {
                let cmd =
                    parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "recover_reconcile" {
                let cmd = parse_args(["--recover-acl-journal", "--reconcile-pending"])
                    .expect("parse --recover-acl-journal --reconcile-pending");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "verified_nonempty_hard_kill" {
                let ws = PathBuf::from(env::var("CODEX_TEST_R9_1_WS").expect("ws"));
                let target = PathBuf::from(env::var("CODEX_TEST_R9_1_TARGET").expect("target"));
                let journal_dir =
                    PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));
                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("R9-1 S1 profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("R9-1 S1 guard");
                guard
                    .ensure_placeholder_dir(&target, std::slice::from_ref(&ws))
                    .expect("R9-1 S1 ensure_placeholder_dir");
                std::fs::write(target.join("marker.txt"), "VERIFIED_SURVIVOR_PAYLOAD")
                    .expect("R9-1 S1 write marker inside verified placeholder");
                println!("R9_1_READY");
                let _ = std::io::stdout().flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            } else if mode == "pending_nonempty_hard_kill" {
                let ws = PathBuf::from(env::var("CODEX_TEST_R9_1_WS").expect("ws"));
                let target = PathBuf::from(env::var("CODEX_TEST_R9_1_TARGET").expect("target"));
                let journal_dir =
                    PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));
                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("R9-1 S2 profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("R9-1 S2 guard");
                let target_hook = target.clone();
                guard.set_on_after_create_placeholder(Some(Box::new(move |cur| {
                    if cur == target_hook {
                        std::fs::write(cur.join("pending_marker.txt"), "PENDING_SURVIVOR_PAYLOAD")
                            .expect("R9-1 S2 write marker inside pre-identity placeholder");
                        println!("R9_1_READY");
                        let _ = std::io::stdout().flush();
                        loop {
                            std::thread::sleep(Duration::from_secs(60));
                        }
                    }
                })));
                let _ = guard.ensure_placeholder_dir(&target, std::slice::from_ref(&ws));
                std::process::exit(2);
            } else if mode == "persistent_fail_post_drop_rename_hard_kill" {
                let ws = PathBuf::from(env::var("CODEX_TEST_R9_1_WS").expect("ws"));
                let target = PathBuf::from(env::var("CODEX_TEST_R9_1_TARGET").expect("target"));
                let moved = PathBuf::from(env::var("CODEX_TEST_R9_1_MOVED").expect("moved"));
                let journal_dir =
                    PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));
                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("R9-1 S3 profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("R9-1 S3 guard");
                let fail_all = std::rc::Rc::new(std::cell::RefCell::new(false));
                let fail_all_hook = std::rc::Rc::clone(&fail_all);
                guard.set_on_persist_journal(Some(Box::new(move |entry| {
                    if *fail_all_hook.borrow() {
                        return Err("R9-1 persistent journal failure".to_string());
                    }
                    let Some(ph) = entry.created_placeholders.last() else {
                        return Ok(());
                    };
                    if ph.pending_create {
                        return Ok(());
                    }
                    *fail_all_hook.borrow_mut() = true;
                    std::fs::write(
                        ph.path.join("persistent_marker.txt"),
                        "PERSISTENT_FAIL_SURVIVOR",
                    )
                    .expect("R9-1 S3 write marker before persistent fail");
                    Err("R9-1 persistent journal failure".to_string())
                })));
                guard.set_on_after_rollback_handle_drop(Some(Box::new(move |cur, disp_ok| {
                    assert!(!disp_ok, "R9-1 S3: disp_ok must be false");
                    std::fs::rename(cur, &moved).expect("R9-1 S3: post-drop rename");
                })));
                let res = guard.ensure_placeholder_dir(&target, std::slice::from_ref(&ws));
                assert!(res.is_err(), "R9-1 S3: expected ensure_placeholder_dir Err");
                println!("R9_1_READY");
                let _ = std::io::stdout().flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }

        let dir = make_test_dir("r9-1-moved-survivors-fileid");
        let workspace = dir.join("ws");
        let jdir_1 = dir.join("j1");
        let jdir_2 = dir.join("j2");
        let jdir_3 = dir.join("j3");
        let jdir_4 = dir.join("j4");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&jdir_1).expect("create j1");
        std::fs::create_dir_all(&jdir_2).expect("create j2");
        std::fs::create_dir_all(&jdir_3).expect("create j3");
        std::fs::create_dir_all(&jdir_4).expect("create j4");
        let exe = env::current_exe().expect("current_exe");

        let wait_ready_and_kill = |mut child: std::process::Child, label: &str| {
            {
                let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).expect("read child ready");
                    assert!(n > 0, "{label}: child exited before R9_1_READY");
                    if line.trim() == "R9_1_READY" {
                        break;
                    }
                }
            }
            child.kill().expect("TerminateProcess child");
            let _ = child.wait();
        };

        let find_single_journal = |jdir: &std::path::Path| -> PathBuf {
            let mut files: Vec<PathBuf> = std::fs::read_dir(jdir)
                .expect("read journal_dir")
                .filter_map(|e| e.ok().map(|it| it.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            assert_eq!(
                files.len(),
                1,
                "expected exactly 1 ACL journal in '{}': {files:?}",
                jdir.display()
            );
            files.remove(0)
        };

        let run_recover = |jdir: &std::path::Path,
                           reconcile: bool|
         -> (Option<i32>, mini_json::Value, String, String) {
            let mode = if reconcile {
                "recover_reconcile"
            } else {
                "recover"
            };
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::win32_r9_1_moved_nonempty_crash_survivors_retain_journal_via_file_id_and_pending_reconcile",
                    "--nocapture",
                ])
                .env("CODEX_TEST_R9_1_CHILD_MODE", mode)
                .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", jdir)
                .output()
                .expect("spawn R9-1 recovery CLI");
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let json_line = stdout
                .lines()
                .find(|l| l.trim_start().starts_with('{'))
                .unwrap_or_else(|| {
                    panic!(
                        "expected JSON output, status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                        out.status.code()
                    )
                });
            let parsed = mini_json::parse(json_line).unwrap_or_else(|e| {
                panic!("parse recovery JSON ({e}):\nstdout:\n{stdout}\nstderr:\n{stderr}")
            });
            (out.status.code(), parsed, stdout, stderr)
        };

        // -------------------------------------------------------------------------
        // Subcase 1: Verified DirIdentity non-empty crash survivor renamed away ->
        // tested for BOTH NotFound and Replaced at original path via OpenFileById!
        // -------------------------------------------------------------------------
        let target_1 = workspace.join(".codex_r9_1_verified");
        let moved_1 = workspace.join(".codex_r9_1_verified_moved");
        let child_1 = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r9_1_moved_nonempty_crash_survivors_retain_journal_via_file_id_and_pending_reconcile",
                "--nocapture",
            ])
            .env("CODEX_TEST_R9_1_CHILD_MODE", "verified_nonempty_hard_kill")
            .env("CODEX_TEST_R9_1_WS", &workspace)
            .env("CODEX_TEST_R9_1_TARGET", &target_1)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &jdir_1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn R9-1 Subcase 1 child");
        wait_ready_and_kill(child_1, "R9-1 Subcase 1");

        let jf_1 = find_single_journal(&jdir_1);
        let entry_1 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf_1).expect("read jf_1"),
        )
        .expect("parse jf_1");
        let orig_id_1 = entry_1.created_placeholders[0]
            .identity
            .expect("Subcase 1 must have verified DirIdentity");
        assert!(!entry_1.created_placeholders[0].pending_create);

        // Rename surviving non-empty placeholder away (`NotFound` at original path).
        std::fs::rename(&target_1, &moved_1).expect("rename target_1 -> moved_1");
        assert!(!target_1.exists() && moved_1.join("marker.txt").exists());
        assert_eq!(
            win32::query_dir_identity(&moved_1).expect("query moved_1"),
            orig_id_1
        );

        let (code_1_nf, json_1_nf, out_1_nf, err_1_nf) = run_recover(&jdir_1, false);
        assert_eq!(
            code_1_nf,
            Some(1),
            "R9-1 S1 (NotFound): --recover-acl-journal MUST detect moved survivor via OpenFileById and exit 1\nstdout:\n{out_1_nf}\nstderr:\n{err_1_nf}"
        );
        assert_eq!(
            json_1_nf.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S1 (NotFound) recovered\nstdout:\n{out_1_nf}\nstderr:\n{err_1_nf}"
        );
        assert_eq!(
            json_1_nf.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S1 (NotFound) skipped_alive\nstdout:\n{out_1_nf}\nstderr:\n{err_1_nf}"
        );
        let errs_1_nf = json_1_nf
            .get("errors")
            .and_then(mini_json::Value::as_array)
            .expect("errors 1_nf");
        assert!(
            errs_1_nf
                .iter()
                .any(|v| v.as_str().unwrap_or("").contains("verified by NTFS FileId")),
            "R9-1 S1 (NotFound): error must report NTFS FileId detection\nstdout:\n{out_1_nf}\nstderr:\n{err_1_nf}"
        );
        assert!(jf_1.exists(), "R9-1 S1 (NotFound): journal MUST remain on disk");
        assert!(moved_1.join("marker.txt").exists(), "moved_1 must remain untouched");

        // Create a replacement directory at `target_1` (`Replaced` at original path).
        std::fs::create_dir(&target_1).expect("create replacement at target_1");
        std::fs::write(target_1.join("user_repl.txt"), "USER_REPLACEMENT_DATA")
            .expect("write replacement file");
        let repl_id_1 = win32::query_dir_identity(&target_1).expect("query repl_id_1");
        assert_ne!(repl_id_1, orig_id_1);

        let (code_1_rep, json_1_rep, out_1_rep, err_1_rep) = run_recover(&jdir_1, false);
        assert_eq!(
            code_1_rep,
            Some(1),
            "R9-1 S1 (Replaced): --recover-acl-journal MUST detect moved survivor via OpenFileById and exit 1\nstdout:\n{out_1_rep}\nstderr:\n{err_1_rep}"
        );
        assert_eq!(
            json_1_rep.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S1 (Replaced) recovered\nstdout:\n{out_1_rep}\nstderr:\n{err_1_rep}"
        );
        assert_eq!(
            json_1_rep.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S1 (Replaced) skipped_alive\nstdout:\n{out_1_rep}\nstderr:\n{err_1_rep}"
        );
        assert!(jf_1.exists(), "R9-1 S1 (Replaced): journal MUST remain on disk");
        assert!(
            target_1.join("user_repl.txt").exists(),
            "replacement at target_1 must remain untouched"
        );

        // Once `moved_1` is emptied and deleted, `--recover-acl-journal` proves via OpenFileById
        // that `orig_id_1` is destroyed on the volume, preserves replacement at `target_1`, and
        // finalizes `jf_1` cleanly!
        std::fs::remove_file(moved_1.join("marker.txt")).expect("empty moved_1");
        std::fs::remove_dir(&moved_1).expect("delete moved_1");
        let (code_1_done, json_1_done, out_1_done, err_1_done) = run_recover(&jdir_1, false);
        assert_eq!(
            code_1_done,
            Some(0),
            "R9-1 S1 (after deleting moved_1): recovery must exit 0\nstdout:\n{out_1_done}\nstderr:\n{err_1_done}"
        );
        assert_eq!(
            json_1_done.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R9-1 S1 done recovered\nstdout:\n{out_1_done}\nstderr:\n{err_1_done}"
        );
        assert_eq!(
            json_1_done.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S1 done skipped_alive\nstdout:\n{out_1_done}\nstderr:\n{err_1_done}"
        );
        assert_eq!(
            json_1_done
                .get("errors")
                .and_then(mini_json::Value::as_array)
                .map(<[mini_json::Value]>::len),
            Some(0),
            "R9-1 S1 done errors\nstdout:\n{out_1_done}\nstderr:\n{err_1_done}"
        );
        assert!(
            !jf_1.exists(),
            "R9-1 S1: journal must be finalized once FileId is destroyed\nstdout:\n{out_1_done}\nstderr:\n{err_1_done}"
        );
        assert_eq!(
            std::fs::read_to_string(target_1.join("user_repl.txt")).expect("read repl"),
            "USER_REPLACEMENT_DATA",
            "R9-1 S1: replacement directory at original path MUST be preserved untouched"
        );
        std::fs::remove_dir_all(&target_1).expect("clean up replacement target_1");

        // -------------------------------------------------------------------------
        // Subcase 2: Pre-identity `pending_create: true` non-empty survivor renamed
        // to `moved_pending` before recovery!
        // -------------------------------------------------------------------------
        let target_2 = workspace.join(".codex_r9_1_pending");
        let moved_pending = workspace.join(".codex_r9_1_pending_moved");
        let child_2 = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r9_1_moved_nonempty_crash_survivors_retain_journal_via_file_id_and_pending_reconcile",
                "--nocapture",
            ])
            .env("CODEX_TEST_R9_1_CHILD_MODE", "pending_nonempty_hard_kill")
            .env("CODEX_TEST_R9_1_WS", &workspace)
            .env("CODEX_TEST_R9_1_TARGET", &target_2)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &jdir_2)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn R9-1 Subcase 2 child");
        wait_ready_and_kill(child_2, "R9-1 Subcase 2");

        let jf_2 = find_single_journal(&jdir_2);
        std::fs::rename(&target_2, &moved_pending).expect("rename target_2 -> moved_pending");
        assert!(!target_2.exists() && moved_pending.join("pending_marker.txt").exists());

        let (code_2_moved, json_2_moved, out_2_moved, err_2_moved) = run_recover(&jdir_2, false);
        assert_eq!(
            code_2_moved,
            Some(1),
            "R9-1 S2: --recover-acl-journal MUST retain journal when pending_create original was renamed away\nstdout:\n{out_2_moved}\nstderr:\n{err_2_moved}"
        );
        assert_eq!(
            json_2_moved.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S2 moved recovered\nstdout:\n{out_2_moved}\nstderr:\n{err_2_moved}"
        );
        assert_eq!(
            json_2_moved.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S2 moved skipped_alive\nstdout:\n{out_2_moved}\nstderr:\n{err_2_moved}"
        );
        assert!(jf_2.exists(), "R9-1 S2: pending journal MUST survive on disk");
        assert!(moved_pending.join("pending_marker.txt").exists());

        // Even WITH `--reconcile-pending`, if a directory still exists at `target_2`, it MUST NOT
        // be deleted and recovery MUST still fail closed (`exit 1`)!
        std::fs::create_dir(&target_2).expect("create existing dir at target_2");
        let (code_2_existing, json_2_existing, out_2_existing, err_2_existing) =
            run_recover(&jdir_2, true);
        assert_eq!(
            code_2_existing,
            Some(1),
            "R9-1 S2: --reconcile-pending MUST refuse to finalize while target_2 exists\nstdout:\n{out_2_existing}\nstderr:\n{err_2_existing}"
        );
        assert_eq!(
            json_2_existing.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S2 existing recovered\nstdout:\n{out_2_existing}\nstderr:\n{err_2_existing}"
        );
        assert_eq!(
            json_2_existing.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S2 existing skipped_alive\nstdout:\n{out_2_existing}\nstderr:\n{err_2_existing}"
        );
        assert!(target_2.exists() && jf_2.exists());
        std::fs::remove_dir(&target_2).expect("remove temporary target_2");

        // Operator deletes `moved_pending` and runs `--recover-acl-journal --reconcile-pending` -> exits 0!
        std::fs::remove_dir_all(&moved_pending).expect("operator removes moved_pending");
        let (code_2_reconcile, json_2_reconcile, out_2_rec, err_2_rec) = run_recover(&jdir_2, true);
        assert_eq!(
            code_2_reconcile,
            Some(0),
            "R9-1 S2 reconcile must exit 0\nstdout:\n{out_2_rec}\nstderr:\n{err_2_rec}"
        );
        assert_eq!(
            json_2_reconcile
                .get("recovered")
                .and_then(mini_json::Value::as_u64),
            Some(1),
            "R9-1 S2 reconcile recovered\nstdout:\n{out_2_rec}\nstderr:\n{err_2_rec}"
        );
        assert_eq!(
            json_2_reconcile
                .get("skipped_alive")
                .and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S2 reconcile skipped_alive\nstdout:\n{out_2_rec}\nstderr:\n{err_2_rec}"
        );
        assert!(
            !jf_2.exists(),
            "R9-1 S2: journal finalized after --reconcile-pending\nstdout:\n{out_2_rec}\nstderr:\n{err_2_rec}"
        );

        // -------------------------------------------------------------------------
        // Subcase 3: Persistent journal failure + disp_ok == false + post-drop
        // rename + hard-kill -> on-disk `pending_create: true` journal is retained!
        // -------------------------------------------------------------------------
        let target_3 = workspace.join(".codex_r9_1_persist_fail");
        let moved_3 = workspace.join(".codex_r9_1_persist_fail_moved");
        let child_3 = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_r9_1_moved_nonempty_crash_survivors_retain_journal_via_file_id_and_pending_reconcile",
                "--nocapture",
            ])
            .env(
                "CODEX_TEST_R9_1_CHILD_MODE",
                "persistent_fail_post_drop_rename_hard_kill",
            )
            .env("CODEX_TEST_R9_1_WS", &workspace)
            .env("CODEX_TEST_R9_1_TARGET", &target_3)
            .env("CODEX_TEST_R9_1_MOVED", &moved_3)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &jdir_3)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn R9-1 Subcase 3 child");
        wait_ready_and_kill(child_3, "R9-1 Subcase 3");

        let jf_3 = find_single_journal(&jdir_3);
        let entry_3 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf_3).expect("read jf_3"),
        )
        .expect("parse jf_3");
        assert_eq!(entry_3.created_placeholders.len(), 1);
        assert!(entry_3.created_placeholders[0].pending_create);
        assert!(entry_3.created_placeholders[0].identity.is_none());
        assert!(!target_3.exists() && moved_3.join("persistent_marker.txt").exists());

        let (code_3_auto, json_3_auto, out_3_auto, err_3_auto) = run_recover(&jdir_3, false);
        assert_eq!(
            code_3_auto,
            Some(1),
            "R9-1 S3: --recover-acl-journal MUST retain pending_create journal after persistent fail + post-drop rename + hard-kill\nstdout:\n{out_3_auto}\nstderr:\n{err_3_auto}"
        );
        assert_eq!(
            json_3_auto.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S3 auto recovered\nstdout:\n{out_3_auto}\nstderr:\n{err_3_auto}"
        );
        assert_eq!(
            json_3_auto.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S3 auto skipped_alive\nstdout:\n{out_3_auto}\nstderr:\n{err_3_auto}"
        );
        assert!(jf_3.exists(), "R9-1 S3: jf_3 MUST remain on disk");
        std::fs::remove_dir_all(&moved_3).expect("operator removes moved_3");
        let (code_3_reconcile, json_3_reconcile, out_3_rec, err_3_rec) = run_recover(&jdir_3, true);
        assert_eq!(
            code_3_reconcile,
            Some(0),
            "R9-1 S3 reconcile must exit 0\nstdout:\n{out_3_rec}\nstderr:\n{err_3_rec}"
        );
        assert_eq!(
            json_3_reconcile.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R9-1 S3 reconcile recovered\nstdout:\n{out_3_rec}\nstderr:\n{err_3_rec}"
        );
        assert_eq!(
            json_3_reconcile.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S3 reconcile skipped_alive\nstdout:\n{out_3_rec}\nstderr:\n{err_3_rec}"
        );
        assert!(
            !jf_3.exists(),
            "R9-1 S3 reconcile must finalize jf_3\nstdout:\n{out_3_rec}\nstderr:\n{err_3_rec}"
        );

        // -------------------------------------------------------------------------
        // Subcase 4 (Part C retry progress): unconfirmed_post_drop placeholder IS
        // deleted while DACL restore fails on a separate broken protected path ->
        // retained journal durably removes the deleted placeholder so subsequent
        // retry exits 0 instead of looping infinitely on unconfirmed NotFound!
        // -------------------------------------------------------------------------
        let mut dead_child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dead pid");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        let target_4 = workspace.join(".codex_r9_1_part_c");
        std::fs::create_dir(&target_4).expect("create target_4");
        let id_4 = win32::query_dir_identity(&target_4).expect("query id_4");
        let bad_prot = workspace.join("bad_protected_hex_dir");
        std::fs::create_dir(&bad_prot).expect("create bad_prot");

        let journal_4 = win32::AclJournalEntry {
            pid: dead_pid,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-91".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![win32::JournalProtectedPath {
                path: bad_prot.clone(),
                was_protected: true,
                restore_acl_hex: Some("not_valid_hex".to_string()),
            }],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: target_4.clone(),
                staging_path: None,
                identity: Some(id_4),
                pending_create: false,
                unconfirmed_post_drop: true,
            }],
        };
        let jf_4 = jdir_4.join(format!("run-{dead_pid}-partc.json"));
        std::fs::write(&jf_4, journal_4.to_json()).expect("write jf_4");

        let (code_4_first, json_4_first, out_4_first, err_4_first) = run_recover(&jdir_4, false);
        assert_eq!(
            code_4_first,
            Some(1),
            "DACL decode failure must exit 1\nstdout:\n{out_4_first}\nstderr:\n{err_4_first}"
        );
        assert_eq!(
            json_4_first.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S4 first recovered\nstdout:\n{out_4_first}\nstderr:\n{err_4_first}"
        );
        assert_eq!(
            json_4_first.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S4 first skipped_alive\nstdout:\n{out_4_first}\nstderr:\n{err_4_first}"
        );
        assert!(!target_4.exists(), "unconfirmed placeholder target_4 must be deleted");
        assert!(jf_4.exists(), "jf_4 must be retained because dacl_ok == false");
        let updated_4 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf_4).expect("read updated jf_4"),
        )
        .expect("parse updated jf_4");
        assert!(
            updated_4.created_placeholders.is_empty(),
            "R9-1 Part C: confirmed-deleted placeholder MUST be removed from retained journal even when !dacl_ok"
        );
        assert_eq!(updated_4.protected_paths.len(), 1);
        std::fs::remove_dir(&bad_prot).expect("remove bad_prot so retry skips missing non-placeholder path");
        let (code_4_retry, json_4_retry, out_4_retry, err_4_retry) = run_recover(&jdir_4, false);
        assert_eq!(
            code_4_retry,
            Some(0),
            "R9-1 Part C: retry must exit 0 without looping forever\nstdout:\n{out_4_retry}\nstderr:\n{err_4_retry}"
        );
        assert_eq!(
            json_4_retry.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R9-1 S4 retry recovered\nstdout:\n{out_4_retry}\nstderr:\n{err_4_retry}"
        );
        assert_eq!(
            json_4_retry.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-1 S4 retry skipped_alive\nstdout:\n{out_4_retry}\nstderr:\n{err_4_retry}"
        );
        assert!(
            !jf_4.exists(),
            "R9-1 S4 retry must finalize jf_4\nstdout:\n{out_4_retry}\nstderr:\n{err_4_retry}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r9_2_disp_false_matched_sets_unconfirmed_and_blocks_post_probe_rename() {
        use std::cell::RefCell;
        use std::process::Command;
        use std::rc::Rc;

        if env::var_os("CODEX_TEST_R9_2_RECOVER_CLI").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
        }

        let dir = make_test_dir("r9-2-disp-false-matched");
        let workspace = dir.join("ws");
        let jdir_a = dir.join("ja");
        let jdir_b = dir.join("jb");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&jdir_a).expect("create ja");
        std::fs::create_dir_all(&jdir_b).expect("create jb");
        let exe = env::current_exe().expect("current_exe");

        let spawn_dead_pid = || {
            let mut child = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 0"])
                .spawn()
                .expect("spawn dead pid");
            let pid = child.id();
            let _ = child.wait();
            pid
        };

        // -------------------------------------------------------------------------
        // Part A: Exact reviewer R9-2 scenario 1:
        // 1. One-shot post-create persist failure; placeholder becomes non-empty.
        // 2. disp_ok == false; post-drop probe returns Matched (NOT renamed yet!).
        // 3. Rollback's next persist succeeds -> MUST record unconfirmed_post_drop=true!
        // 4. Original renamed AFTER `ensure_placeholder_dir()` returns!
        // 5. `AclGuard::finish()` MUST return Err and retain journal on disk!
        // -------------------------------------------------------------------------
        let target_a = workspace.join(".codex_r9_2_a");
        let moved_a = workspace.join(".codex_r9_2_a_moved");
        let profile_a = win32::AppContainerProfile::create_or_open(None).expect("profile A");
        let mut guard_a =
            win32::AclGuard::new_in_journal_dir(profile_a, &jdir_a).expect("guard A");
        let jp_a = guard_a.journal_path().expect("jp_a").to_path_buf();

        let one_shot_failed = Rc::new(RefCell::new(false));
        let one_shot_failed_hook = Rc::clone(&one_shot_failed);
        guard_a.set_on_persist_journal(Some(Box::new(move |entry| {
            let Some(ph) = entry.created_placeholders.last() else {
                return Ok(());
            };
            if ph.pending_create || *one_shot_failed_hook.borrow() {
                return Ok(());
            }
            *one_shot_failed_hook.borrow_mut() = true;
            std::fs::write(ph.path.join("marker.txt"), "R9_2_SURVIVING_ORIGINAL")
                .expect("R9-2 A: make placeholder non-empty before one-shot persist fail");
            Err("R9-2 one-shot post-create persist failure".to_string())
        })));

        let err_a = guard_a
            .ensure_placeholder_dir(&target_a, std::slice::from_ref(&workspace))
            .expect_err("R9-2 A: ensure_placeholder_dir must return Err on one-shot persist failure");
        guard_a.set_on_persist_journal(None);
        assert!(err_a.contains("R9-2 one-shot post-create persist failure"));
        assert!(
            target_a.exists(),
            "R9-2 A: target_a still exists at original path when probe returned Matched"
        );

        let disk_after_ensure_a = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_a).expect("read jp_a after ensure"),
        )
        .expect("parse jp_a after ensure");
        assert_eq!(disk_after_ensure_a.created_placeholders.len(), 1);
        assert!(
            disk_after_ensure_a.created_placeholders[0].unconfirmed_post_drop,
            "R9-2 A: rollback persist after Matched with disp_ok=false MUST persist unconfirmed_post_drop=true"
        );

        // Now rename `target_a` -> `moved_a` AFTER `ensure_placeholder_dir()` returned!
        std::fs::rename(&target_a, &moved_a).expect("R9-2 A: rename after ensure_placeholder_dir");
        assert!(!target_a.exists() && moved_a.join("marker.txt").exists());

        let finish_err_a = guard_a.finish().expect_err(
            "R9-2 A: AclGuard::finish() MUST return Err when post-probe renamed original survived!",
        );
        assert!(
            finish_err_a.contains("unconfirmed delete-on-close handle drop")
                && finish_err_a.contains("retaining journal ownership"),
            "R9-2 A: unexpected finish_err_a: {finish_err_a}"
        );
        assert!(
            jp_a.exists(),
            "R9-2 A: ACL journal MUST remain on disk (NOT finalized by finish)"
        );
        assert!(moved_a.join("marker.txt").exists());
        let _ = std::fs::remove_file(&jp_a);
        let _ = std::fs::remove_dir_all(&moved_a);

        // -------------------------------------------------------------------------
        // Part B: Exact reviewer R9-2 scenario 2:
        // Normal `ensure_placeholder_dir()` succeeds, placeholder becomes non-empty,
        // `finish()` fails with ERROR_DIR_NOT_EMPTY (while still at `target_b`),
        // original renamed AFTER `finish()`, dead-PID `--recover-acl-journal` MUST
        // exit 1 and retain journal until `moved_b` is emptied & deleted!
        // -------------------------------------------------------------------------
        let target_b = workspace.join(".codex_r9_2_b");
        let moved_b = workspace.join(".codex_r9_2_b_moved");
        let profile_b = win32::AppContainerProfile::create_or_open(None).expect("profile B");
        let mut guard_b =
            win32::AclGuard::new_in_journal_dir(profile_b, &jdir_b).expect("guard B");
        let jp_b = guard_b.journal_path().expect("jp_b").to_path_buf();
        guard_b
            .ensure_placeholder_dir(&target_b, std::slice::from_ref(&workspace))
            .expect("ensure target_b");
        std::fs::write(target_b.join("keep.txt"), "R9_2_FINISH_NONEMPTY")
            .expect("make target_b non-empty before finish");

        let _ = guard_b
            .finish()
            .expect_err("R9-2 B: finish must fail with ERROR_DIR_NOT_EMPTY");
        assert!(jp_b.exists(), "R9-2 B: jp_b must be retained after failed finish");
        let mut retained_b = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jp_b).expect("read jp_b"),
        )
        .expect("parse jp_b");
        assert_eq!(retained_b.created_placeholders.len(), 1);
        assert!(
            retained_b.created_placeholders[0].unconfirmed_post_drop,
            "R9-2 B: failed finish with disp_ok=false MUST persist unconfirmed_post_drop=true even on Matched"
        );

        // Rename `target_b` -> `moved_b` AFTER `finish()` returned!
        std::fs::rename(&target_b, &moved_b).expect("R9-2 B: rename after finish");
        let dead_pid_b = spawn_dead_pid();
        retained_b.pid = dead_pid_b;
        retained_b.pid_creation_time = Some(1);
        let dead_jf_b = jdir_b.join(format!("run-{dead_pid_b}-r9-2b.json"));
        std::fs::remove_file(&jp_b).expect("remove live jp_b");
        std::fs::write(&dead_jf_b, retained_b.to_json()).expect("write dead_jf_b");

        let run_recover_r9_2 = |phase: &str| -> (Option<i32>, mini_json::Value, String, String) {
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::win32_r9_2_disp_false_matched_sets_unconfirmed_and_blocks_post_probe_rename",
                    "--nocapture",
                ])
                .env("CODEX_TEST_R9_2_RECOVER_CLI", "1")
                .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &jdir_b)
                .output()
                .unwrap_or_else(|e| panic!("{phase}: spawn --recover-acl-journal failed: {e}"));
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let json_line = stdout
                .lines()
                .find(|l| l.trim_start().starts_with('{'))
                .unwrap_or_else(|| {
                    panic!(
                        "{phase}: expected JSON recovery report, status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                        out.status.code()
                    )
                });
            let parsed = mini_json::parse(json_line).unwrap_or_else(|e| {
                panic!("{phase}: parse recovery JSON ({e}):\nstdout:\n{stdout}\nstderr:\n{stderr}")
            });
            (out.status.code(), parsed, stdout, stderr)
        };

        let (code_b1, parsed_b1, stdout_b1, stderr_b1) = run_recover_r9_2("R9-2 B1");
        assert_eq!(
            code_b1,
            Some(1),
            "R9-2 B1: --recover-acl-journal MUST exit 1 when post-finish renamed original survived\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert_eq!(
            parsed_b1.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-2 B1 recovered\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert_eq!(
            parsed_b1.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-2 B1 skipped_alive\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert!(
            dead_jf_b.exists(),
            "R9-2 B1: dead_jf_b MUST remain on disk\nstdout:\n{stdout_b1}\nstderr:\n{stderr_b1}"
        );
        assert!(moved_b.join("keep.txt").exists());

        // Once operator empties and deletes `moved_b`, `--recover-acl-journal` proves via
        // OpenFileById that the MFT record is destroyed and finalizes `dead_jf_b`!
        std::fs::remove_file(moved_b.join("keep.txt")).expect("empty moved_b");
        std::fs::remove_dir(&moved_b).expect("delete moved_b");
        let (code_b2, parsed_b2, stdout_b2, stderr_b2) = run_recover_r9_2("R9-2 B2");
        assert_eq!(
            code_b2,
            Some(0),
            "R9-2 B2 must exit 0\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );
        assert_eq!(
            parsed_b2.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "R9-2 B2 recovered\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );
        assert_eq!(
            parsed_b2.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "R9-2 B2 skipped_alive\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );
        assert!(
            !dead_jf_b.exists(),
            "R9-2 B2: journal must be finalized after moved_b deleted\nstdout:\n{stdout_b2}\nstderr:\n{stderr_b2}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r9_3_malformed_json_safety_flags_and_contradictory_states_rejected() {
        use std::process::Command;

        if env::var_os("CODEX_TEST_R9_3_RECOVER_CLI").is_some() {
            let cmd = parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
            let code = execute_cli_command(cmd);
            std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
        }

        let dir = make_test_dir("r9-3-malformed-json-flags");
        let workspace = dir.join("ws");
        let journal_dir = dir.join("journals");
        std::fs::create_dir_all(&workspace).expect("create ws");
        std::fs::create_dir_all(&journal_dir).expect("create journals");
        let exe = env::current_exe().expect("current_exe");

        let mut dead_child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .expect("spawn dead pid");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();

        let target = workspace.join(".codex_r9_3");
        let target_esc = json_escape(&target.to_string_lossy());
        let stage_esc = json_escape(&workspace.join(".stage_r9_3").to_string_lossy());

        let malformed_payloads: Vec<(&str, String)> = vec![
            (
                "unconfirmed_post_drop string 'true'",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholders\": [\"{target_esc}\"], \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"volume_serial\": 1, \"file_index_high\": 0, \"file_index_low\": 2, \"creation_time_low\": 3, \"creation_time_high\": 4, \"unconfirmed_post_drop\": \"true\"}}]}}"
                ),
            ),
            (
                "pending_create integer 1",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholders\": [\"{target_esc}\"], \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"pending_create\": 1}}]}}"
                ),
            ),
            (
                "pending_create null",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholders\": [\"{target_esc}\"], \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"pending_create\": null}}]}}"
                ),
            ),
            (
                "created_by_us string 'false'",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"profile_name\": \"p\", \"created_by_us\": \"false\"}}"
                ),
            ),
            (
                "profile_name number",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"profile_name\": 123}}"
                ),
            ),
            (
                "was_protected string 'true'",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"protected_paths\": [{{\"path\": \"{target_esc}\", \"was_protected\": \"true\"}}]}}"
                ),
            ),
            (
                "restore_acl_hex number",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"protected_paths\": [{{\"path\": \"{target_esc}\", \"was_protected\": false, \"restore_acl_hex\": 99}}]}}"
                ),
            ),
            (
                "staging_path empty string",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"staging_path\": \"\"}}]}}"
                ),
            ),
            (
                "staging_path boolean",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"staging_path\": true}}]}}"
                ),
            ),
            (
                "created_placeholder_identities non-array",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholders\": [\"{target_esc}\"], \"created_placeholder_identities\": {{}}}}"
                ),
            ),
            (
                "partial DirIdentity fields (3 of 5)",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"volume_serial\": 1, \"file_index_high\": 0, \"file_index_low\": 2}}]}}"
                ),
            ),
            (
                "contradictory pending_create=true + DirIdentity",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"pending_create\": true, \"volume_serial\": 1, \"file_index_high\": 0, \"file_index_low\": 2, \"creation_time_low\": 3, \"creation_time_high\": 4}}]}}"
                ),
            ),
            (
                "contradictory pending_create=true + staging_path",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"pending_create\": true, \"staging_path\": \"{stage_esc}\"}}]}}"
                ),
            ),
            (
                "contradictory staging_path + unconfirmed_post_drop=true",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"staging_path\": \"{stage_esc}\", \"unconfirmed_post_drop\": true}}]}}"
                ),
            ),
            (
                "identity object missing DirIdentity, staging_path, and pending_create",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\"}}]}}"
                ),
            ),
            (
                "pid_creation_time zero",
                format!(
                    "{{\"pid\": {dead_pid}, \"pid_creation_time\": 0, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\"}}"
                ),
            ),
            (
                "pid_creation_time string",
                format!(
                    "{{\"pid\": {dead_pid}, \"pid_creation_time\": \"12345\", \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\"}}"
                ),
            ),
            (
                "pid_creation_time negative",
                format!(
                    "{{\"pid\": {dead_pid}, \"pid_creation_time\": -5, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\"}}"
                ),
            ),
            (
                "extended_file_id wrong length",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"volume_serial\": 1, \"file_index_high\": 0, \"file_index_low\": 2, \"creation_time_low\": 3, \"creation_time_high\": 4, \"extended_file_id\": \"abcd\"}}]}}"
                ),
            ),
            (
                "extended_file_id non-hex 32 chars",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"volume_serial\": 1, \"file_index_high\": 0, \"file_index_low\": 2, \"creation_time_low\": 3, \"creation_time_high\": 4, \"extended_file_id\": \"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"}}]}}"
                ),
            ),
            (
                "extended_file_id wrong type",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"volume_serial\": 1, \"file_index_high\": 0, \"file_index_low\": 2, \"creation_time_low\": 3, \"creation_time_high\": 4, \"extended_file_id\": 12345}}]}}"
                ),
            ),
            (
                "extended_file_id without 5 DirIdentity fields",
                format!(
                    "{{\"pid\": {dead_pid}, \"sid\": \"S-1-15-2-1-2-3-4-5-6-93\", \"created_placeholder_identities\": [{{\"path\": \"{target_esc}\", \"extended_file_id\": \"0123456789abcdef0123456789abcdef\"}}]}}"
                ),
            ),
        ];

        for (idx, (label, payload)) in malformed_payloads.iter().enumerate() {
            let err = win32::AclJournalEntry::from_json(payload).expect_err(&format!(
                "R9-3: AclJournalEntry::from_json MUST reject malformed case '{label}'"
            ));
            assert!(!err.is_empty(), "R9-3: error message must not be empty for '{label}'");

            let jf = journal_dir.join(format!("run-{dead_pid}-bad-{idx}.json"));
            std::fs::write(&jf, payload).expect("write malformed journal");
            let out = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::win32_r9_3_malformed_json_safety_flags_and_contradictory_states_rejected",
                    "--nocapture",
                ])
                .env("CODEX_TEST_R9_3_RECOVER_CLI", "1")
                .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &journal_dir)
                .output()
                .expect("run --recover-acl-journal on malformed journal");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                out.status.code(),
                Some(1),
                "R9-3: --recover-acl-journal MUST exit 1 on malformed case '{label}': {stdout}"
            );
            let json_line = stdout
                .lines()
                .find(|l| l.trim_start().starts_with('{'))
                .expect("JSON line");
            let parsed = mini_json::parse(json_line).expect("parse R9-3 recovery JSON");
            assert_eq!(parsed.get("recovered").and_then(mini_json::Value::as_u64), Some(0));
            assert!(
                !parsed
                    .get("errors")
                    .and_then(mini_json::Value::as_array)
                    .expect("errors")
                    .is_empty()
            );
            assert!(
                jf.exists(),
                "R9-3: malformed journal '{label}' MUST remain retained on disk"
            );
            std::fs::remove_file(&jf).expect("clean up malformed journal");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_isolated_localappdata_and_temp_read_only_redirection_works() {
        use std::process::Command;

        if env::var_os("CODEX_TEST_ISOLATED_ENV_CHILD").is_some() {
            let workspace = make_test_dir("iso-lad-ro-ws");
            let existing = workspace.join("readme.txt");
            let attempted = workspace.join("blocked.txt");
            std::fs::write(&existing, "hello-isolated-localappdata")
                .expect("write readme.txt in isolated child");

            let read_cfg = RunConfig::minimal(
                workspace.clone(),
                SandboxMode::ReadOnly,
                "cmd.exe",
                vec![
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    format!(
                        "type \"{}\" > \"%TEMP%\\ro_read_check.txt\" && type \"%TEMP%\\ro_read_check.txt\" > \"%TEMP%\\ro_read_check_verify.txt\"",
                        existing.display()
                    ),
                ],
            );
            let read_exit = win32::run_sandboxed(&read_cfg)
                .expect("read-only sandbox with redirected LOCALAPPDATA/TEMP must execute");
            assert_eq!(
                read_exit, 0,
                "type readme.txt > \"%TEMP%\\ro_read_check.txt\" MUST exit 0 even when parent LOCALAPPDATA/TEMP/TMP/HOME are redirected"
            );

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
            let write_exit = win32::run_sandboxed(&write_cfg).expect("blocked write must run");
            assert_ne!(write_exit, 0, "write in read-only workspace must still fail");
            assert!(!attempted.exists());

            let _ = std::fs::remove_dir_all(&workspace);
            return;
        }

        let iso_root = make_test_dir("isolated-env-root");
        let iso_temp = iso_root.join("temp");
        let iso_home = iso_root.join("home");
        let iso_localappdata = iso_root.join("localappdata");
        let iso_journals = iso_root.join("journals");
        std::fs::create_dir_all(&iso_temp).expect("create iso_temp");
        std::fs::create_dir_all(&iso_home).expect("create iso_home");
        std::fs::create_dir_all(&iso_localappdata).expect("create iso_localappdata");
        std::fs::create_dir_all(&iso_journals).expect("create iso_journals");

        let exe = env::current_exe().expect("current_exe");
        let out = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_isolated_localappdata_and_temp_read_only_redirection_works",
                "--nocapture",
            ])
            .env("CODEX_TEST_ISOLATED_ENV_CHILD", "1")
            .env("TEMP", &iso_temp)
            .env("TMP", &iso_temp)
            .env("HOME", &iso_home)
            .env("USERPROFILE", &iso_home)
            .env("LOCALAPPDATA", &iso_localappdata)
            .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", &iso_journals)
            .output()
            .expect("spawn isolated LOCALAPPDATA/TEMP child test");
        assert!(
            out.status.success(),
            "isolated LOCALAPPDATA/TEMP child test failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let _ = std::fs::remove_dir_all(&iso_root);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r10_1_file_id_verification_rejects_ambiguous_errors_and_non_ntfs_volumes() {
        use std::path::Path;

        // 1. Verify exact ABI layout of 128-bit `FileIdDescriptor` (24 bytes, 8-byte aligned)
        //    and live NTFS `extended_file_id` query + journal JSON round-trip.
        assert_eq!(std::mem::size_of::<win32::FileIdDescriptor>(), 24);
        assert_eq!(std::mem::align_of::<win32::FileIdDescriptor>(), 8);

        let dir = make_test_dir("r10-1-fileid-verification");
        let live_dir = dir.join("live_ntfs_dir");
        let moved_dir = dir.join("moved_ntfs_dir");
        std::fs::create_dir(&live_dir).expect("create live_ntfs_dir");

        let live_id = win32::query_dir_identity(&live_dir).expect("query_dir_identity on NTFS");
        let live_ext = live_id
            .extended_file_id
            .expect("NTFS GetFileInformationByHandleEx(FileIdInfo) must populate extended_file_id");
        assert!(
            live_ext.iter().any(|&b| b != 0),
            "NTFS extended_file_id must be non-zero"
        );

        let rt_entry = win32::AclJournalEntry {
            pid: 4242,
            pid_creation_time: Some(133_500_000_000_123_456),
            sid: "S-1-15-2-1-2-3-4-5-6-101".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: live_dir.clone(),
                staging_path: None,
                identity: Some(live_id),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        let rt_parsed =
            win32::AclJournalEntry::from_json(&rt_entry.to_json()).expect("round-trip R10-1 JSON");
        assert_eq!(rt_parsed.pid_creation_time, Some(133_500_000_000_123_456));
        assert_eq!(
            rt_parsed.created_placeholders[0].identity,
            Some(live_id),
            "DirIdentity including 128-bit extended_file_id must round-trip losslessly"
        );

        // Live NTFS OpenFileById check: Alive across rename, Destroyed once deleted.
        std::fs::rename(&live_dir, &moved_dir).expect("rename live_dir -> moved_dir");
        match win32::lookup_object_by_file_id(&live_dir, &live_id, win32::FILE_READ_ATTRIBUTES)
            .expect("live NTFS lookup on moved dir must succeed")
        {
            win32::FileIdLookup::Alive(_h) => {}
            win32::FileIdLookup::Destroyed => {
                panic!("live NTFS lookup must find moved directory as Alive")
            }
        }
        std::fs::remove_dir(&moved_dir).expect("delete moved_dir");
        match win32::lookup_object_by_file_id(&live_dir, &live_id, win32::FILE_READ_ATTRIBUTES)
            .expect("live NTFS lookup on deleted dir must succeed")
        {
            win32::FileIdLookup::Destroyed => {}
            win32::FileIdLookup::Alive(_) => {
                panic!("live NTFS lookup must classify deleted directory as Destroyed")
            }
        }

        // 2. Deterministic fault-injected verification via `FileIdLookupOps` mock.
        struct MockOps {
            hint_id: win32::DirIdentity,
            vol_info: win32::VolumeFsInfo,
            self_probe_result: Result<u8, u32>,
            self_probe_identity: Result<Option<win32::DirIdentity>, String>,
            target_result: Result<u8, u32>,
            target_identity: Result<Option<win32::DirIdentity>, String>,
            observed_queries: Vec<win32::FileIdQuery>,
        }

        impl win32::FileIdLookupOps for MockOps {
            type Handle = u8;

            fn open_volume_hint(
                &mut self,
                _target_path: &Path,
                _expected: &win32::DirIdentity,
            ) -> Result<(u8, PathBuf, win32::DirIdentity), String> {
                Ok((0, PathBuf::from(r"C:\mock_ws"), self.hint_id))
            }

            fn query_volume_fs_info(
                &mut self,
                _hint: &u8,
            ) -> std::io::Result<win32::VolumeFsInfo> {
                Ok(self.vol_info.clone())
            }

            fn open_by_id(
                &mut self,
                _hint: &u8,
                query: win32::FileIdQuery,
                _desired_access: u32,
            ) -> Result<u8, u32> {
                self.observed_queries.push(query);
                if self.observed_queries.len() == 1 {
                    self.self_probe_result
                } else {
                    self.target_result
                }
            }

            fn inspect_handle(
                &mut self,
                handle: &u8,
                _path_for_diag: &Path,
                _allow_reparse_dir_fallback: bool,
            ) -> Result<Option<win32::DirIdentity>, String> {
                if *handle == 1 {
                    self.self_probe_identity.clone()
                } else {
                    self.target_identity.clone()
                }
            }
        }

        let hint_ext = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08,
        ];
        let target_ext = [
            0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
            0xfe, 0xed,
        ];
        let hint_id = win32::DirIdentity {
            volume_serial: 0x1234_5678,
            file_index_high: 0x0001,
            file_index_low: 0x0002,
            creation_time_low: 100,
            creation_time_high: 200,
            extended_file_id: Some(hint_ext),
        };
        let target_id = win32::DirIdentity {
            volume_serial: 0x1234_5678,
            file_index_high: 0x0003,
            file_index_low: 0x0004,
            creation_time_low: 300,
            creation_time_high: 400,
            extended_file_id: Some(target_ext),
        };
        let target_id_legacy64 = win32::DirIdentity {
            extended_file_id: None,
            ..target_id
        };
        let mock_path = Path::new(r"C:\mock_ws\.codex");

        let make_ops = |fs_name: &str,
                        fs_flags: u32,
                        self_probe_result: Result<u8, u32>,
                        target_result: Result<u8, u32>|
         -> MockOps {
            MockOps {
                hint_id,
                vol_info: win32::VolumeFsInfo {
                    fs_name: fs_name.to_string(),
                    fs_flags,
                },
                self_probe_result,
                self_probe_identity: Ok(Some(hint_id)),
                target_result,
                target_identity: Ok(Some(target_id)),
                observed_queries: Vec::new(),
            }
        };

        // Case A: Forced ERROR_INVALID_PARAMETER (87) when self-probe ALSO fails with 87 -> MUST Err!
        let mut ops = make_ops(
            "NTFS",
            win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
            Err(win32::ERROR_INVALID_PARAMETER),
            Err(win32::ERROR_INVALID_PARAMETER),
        );
        let err = win32::lookup_object_by_file_id_with_ops(
            mock_path,
            &target_id,
            win32::FILE_READ_ATTRIBUTES,
            &mut ops,
        )
        .expect_err("R10-1: failed self-probe with ERROR_INVALID_PARAMETER MUST fail closed");
        assert!(
            err.contains("self-probe"),
            "expected self-probe diagnostic, got: {err}"
        );
        assert_eq!(
            ops.observed_queries.len(),
            1,
            "must stop immediately after self-probe failure without probing target"
        );

        // Case B: Forced ERROR_INVALID_PARAMETER (87) on simulated ReFS / FAT32 / exFAT -> MUST Err!
        for fs_name in ["ReFS", "FAT32", "exFAT"] {
            let mut ops = make_ops(
                fs_name,
                win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
                Ok(1),
                Err(win32::ERROR_INVALID_PARAMETER),
            );
            let err = win32::lookup_object_by_file_id_with_ops(
                mock_path,
                &target_id,
                win32::FILE_READ_ATTRIBUTES,
                &mut ops,
            )
            .err()
            .unwrap_or_else(|| {
                panic!("R10-1: ERROR_INVALID_PARAMETER on '{fs_name}' MUST NOT be treated as Destroyed")
            });
            assert!(!err.is_empty());
        }

        // Case C: Missing FILE_SUPPORTS_OPEN_BY_FILE_ID capability flag -> MUST Err!
        let mut ops = make_ops(
            "NTFS",
            0,
            Ok(1),
            Err(win32::ERROR_FILE_NOT_FOUND),
        );
        let err = win32::lookup_object_by_file_id_with_ops(
            mock_path,
            &target_id,
            win32::FILE_READ_ATTRIBUTES,
            &mut ops,
        )
        .expect_err("R10-1: missing FILE_SUPPORTS_OPEN_BY_FILE_ID MUST fail closed");
        assert!(
            err.contains("FILE_SUPPORTS_OPEN_BY_FILE_ID"),
            "expected capability flag diagnostic, got: {err}"
        );

        // Case D: Non-definitive errors on verified NTFS (ACCESS_DENIED, NOT_SUPPORTED,
        //         INVALID_FUNCTION, GEN_FAILURE) -> ALL MUST Err!
        for code in [
            win32::ERROR_ACCESS_DENIED,
            win32::ERROR_NOT_SUPPORTED,
            win32::ERROR_INVALID_FUNCTION,
            win32::ERROR_GEN_FAILURE,
        ] {
            let mut ops = make_ops("NTFS", win32::FILE_SUPPORTS_OPEN_BY_FILE_ID, Ok(1), Err(code));
            assert!(
                win32::lookup_object_by_file_id_with_ops(
                    mock_path,
                    &target_id,
                    win32::FILE_READ_ATTRIBUTES,
                    &mut ops,
                )
                .is_err(),
                "R10-1: non-definitive Win32 error {code} on NTFS MUST fail closed"
            );
        }

        // Case E: All-zero 64-bit and all-zero 128-bit FileId -> MUST Err!
        let zero_64 = win32::DirIdentity {
            file_index_high: 0,
            file_index_low: 0,
            extended_file_id: None,
            ..target_id
        };
        let mut ops = make_ops(
            "NTFS",
            win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
            Ok(1),
            Err(win32::ERROR_INVALID_PARAMETER),
        );
        let err_z64 = win32::lookup_object_by_file_id_with_ops(
            mock_path,
            &zero_64,
            win32::FILE_READ_ATTRIBUTES,
            &mut ops,
        )
        .expect_err("R10-1: all-zero 64-bit FileId MUST fail closed");
        assert!(err_z64.contains("all-zero"), "got: {err_z64}");

        let zero_128 = win32::DirIdentity {
            extended_file_id: Some([0u8; 16]),
            ..target_id
        };
        let mut ops = make_ops(
            "NTFS",
            win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
            Ok(1),
            Err(win32::ERROR_INVALID_PARAMETER),
        );
        let err_z128 = win32::lookup_object_by_file_id_with_ops(
            mock_path,
            &zero_128,
            win32::FILE_READ_ATTRIBUTES,
            &mut ops,
        )
        .expect_err("R10-1: all-zero 128-bit ExtendedFileId MUST fail closed");
        assert!(err_z128.contains("all-zero"), "got: {err_z128}");

        // Case F: ReFS rejects legacy 64-bit-only identity, accepts 128-bit + ERROR_FILE_NOT_FOUND
        //         when live self-probe passes, and still rejects 128-bit + ERROR_INVALID_PARAMETER!
        let mut ops_refs_64 = make_ops(
            "ReFS",
            win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
            Ok(1),
            Err(win32::ERROR_FILE_NOT_FOUND),
        );
        assert!(
            win32::lookup_object_by_file_id_with_ops(
                mock_path,
                &target_id_legacy64,
                win32::FILE_READ_ATTRIBUTES,
                &mut ops_refs_64,
            )
            .is_err(),
            "R10-1: ReFS with 64-bit-only DirIdentity MUST fail closed"
        );
        let mut ops_refs_128 = make_ops(
            "ReFS",
            win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
            Ok(1),
            Err(win32::ERROR_FILE_NOT_FOUND),
        );
        assert!(
            matches!(
                win32::lookup_object_by_file_id_with_ops(
                    mock_path,
                    &target_id,
                    win32::FILE_READ_ATTRIBUTES,
                    &mut ops_refs_128,
                ),
                Ok(win32::FileIdLookup::Destroyed)
            ),
            "R10-1: ReFS with 128-bit ExtendedFileId + passing self-probe + ERROR_FILE_NOT_FOUND must return Destroyed"
        );

        // Case G: Verified NTFS with passing live self-probe + ERROR_INVALID_PARAMETER (87) ->
        //         Ok(Destroyed) for BOTH 128-bit ExtendedFileId and legacy 64-bit FileId!
        for (label, id_case, expected_query) in [
            (
                "128-bit ExtendedFileId",
                &target_id,
                win32::FileIdQuery::Extended(target_ext),
            ),
            (
                "legacy 64-bit FileId",
                &target_id_legacy64,
                win32::FileIdQuery::FileId64(target_id_legacy64.file_id_u64()),
            ),
        ] {
            let mut ops = make_ops(
                "NTFS",
                win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
                Ok(1),
                Err(win32::ERROR_INVALID_PARAMETER),
            );
            let res = win32::lookup_object_by_file_id_with_ops(
                mock_path,
                id_case,
                win32::FILE_READ_ATTRIBUTES,
                &mut ops,
            );
            assert!(
                matches!(res, Ok(win32::FileIdLookup::Destroyed)),
                "R10-1 ({label}): verified NTFS with passing self-probe + 87 must return Destroyed, got: {res:?}"
            );
            assert_eq!(ops.observed_queries.len(), 2);
            assert_eq!(ops.observed_queries[1], expected_query);
        }

        // Case H: Wire failed self-probe (ERROR_INVALID_PARAMETER) into recovery on a REAL moved
        //         non-empty directory -> MUST fail closed and retain journal on disk!
        let ws = dir.join("ws");
        let jdir = dir.join("journals");
        std::fs::create_dir_all(&ws).expect("create ws");
        std::fs::create_dir_all(&jdir).expect("create jdir");
        let orig = ws.join(".codex_r10_1");
        let moved_survivor = ws.join(".codex_r10_1_moved");
        std::fs::create_dir(&orig).expect("create orig");
        std::fs::write(orig.join("keep.txt"), "SURVIVE").expect("write keep.txt");
        let orig_id = win32::query_dir_identity(&orig).expect("query orig_id");
        std::fs::rename(&orig, &moved_survivor).expect("rename orig -> moved_survivor");

        let jf = jdir.join("run-999999-r10-1.json");
        let entry = win32::AclJournalEntry {
            pid: std::process::id(),
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-101".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: orig.clone(),
                staging_path: None,
                identity: Some(orig_id),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        std::fs::write(&jf, entry.to_json()).expect("write R10-1 journal");

        let report = win32::recover_acl_journals_in_dir_with_lookup(
            &jdir,
            5_000,
            false,
            |_| Ok(()),
            |p, id, access| {
                let mut failing_ops = make_ops(
                    "NTFS",
                    win32::FILE_SUPPORTS_OPEN_BY_FILE_ID,
                    Err(win32::ERROR_INVALID_PARAMETER),
                    Err(win32::ERROR_INVALID_PARAMETER),
                );
                failing_ops.hint_id.volume_serial = id.volume_serial;
                win32::lookup_object_by_file_id_with_ops(p, id, access, &mut failing_ops)
                    .map(|_| win32::FileIdLookup::Destroyed)
            },
        );
        assert_eq!(report.recovered, 0, "R10-1: must NOT finalize journal on failed self-probe");
        assert_eq!(report.skipped_alive, 0);
        assert!(
            !report.errors.is_empty(),
            "R10-1: must report self-probe error"
        );
        assert!(
            jf.exists(),
            "R10-1: journal MUST remain retained on disk when OpenFileById self-probe fails"
        );
        assert!(
            moved_survivor.join("keep.txt").exists(),
            "R10-1: moved survivor must remain intact"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_r10_2_moved_survivor_restores_dacl_by_file_id_and_preserves_replacement_acl() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        if let Some(mode) = env::var_os("CODEX_TEST_R10_2_CHILD_MODE") {
            let mode = mode.to_string_lossy().into_owned();
            if mode == "recover" {
                let cmd =
                    parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "setup_and_hard_kill" {
                let ws = PathBuf::from(env::var("CODEX_TEST_R10_2_WS").expect("ws"));
                let prot_target =
                    PathBuf::from(env::var("CODEX_TEST_R10_2_PROT").expect("prot"));
                let grant_target =
                    PathBuf::from(env::var("CODEX_TEST_R10_2_GRANT").expect("grant"));
                let journal_dir =
                    PathBuf::from(env::var("CODEX_WIN_SANDBOX_JOURNAL_DIR").expect("jdir"));

                let profile =
                    win32::AppContainerProfile::create_or_open(None).expect("R10-2 profile");
                let mut guard = win32::AclGuard::new_in_journal_dir(profile, &journal_dir)
                    .expect("R10-2 guard");
                guard.grant_rw(&ws).expect("R10-2 grant_rw(ws)");
                guard
                    .ensure_placeholder_dir(&prot_target, std::slice::from_ref(&ws))
                    .expect("R10-2 ensure prot_target");
                guard
                    .deny_write_delete(&prot_target)
                    .expect("R10-2 deny_write_delete(prot_target)");
                guard
                    .ensure_placeholder_dir(&grant_target, std::slice::from_ref(&ws))
                    .expect("R10-2 ensure grant_target");
                guard
                    .grant_rw(&grant_target)
                    .expect("R10-2 grant_rw(grant_target)");

                std::fs::write(prot_target.join("prot_marker.txt"), "MOVED_PROT_PAYLOAD")
                    .expect("write prot marker");
                std::fs::write(grant_target.join("grant_marker.txt"), "MOVED_GRANT_PAYLOAD")
                    .expect("write grant marker");

                println!("R10_2_READY");
                let _ = std::io::stdout().flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }

        let normalize_icacls = |raw: &str, path: &std::path::Path| -> String {
            let prefix = path.to_string_lossy().to_ascii_lowercase();
            raw.lines()
                .map(|line| {
                    let trimmed = line.trim();
                    let lower = trimmed.to_ascii_lowercase();
                    if lower.starts_with(&prefix) {
                        format!("<DIR>{}", &trimmed[prefix.len()..])
                    } else {
                        trimmed.to_string()
                    }
                })
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        };

        let dir = make_test_dir("r10-2-moved-dacl-fileid");
        let exe = env::current_exe().expect("current_exe");

        let spawn_and_hard_kill = |ws: &std::path::Path,
                                   prot: &std::path::Path,
                                   grant: &std::path::Path,
                                   jdir: &std::path::Path,
                                   label: &str| {
            let mut child = Command::new(&exe)
                .args([
                    "--exact",
                    "tests::win32_r10_2_moved_survivor_restores_dacl_by_file_id_and_preserves_replacement_acl",
                    "--nocapture",
                ])
                .env("CODEX_TEST_R10_2_CHILD_MODE", "setup_and_hard_kill")
                .env("CODEX_TEST_R10_2_WS", ws)
                .env("CODEX_TEST_R10_2_PROT", prot)
                .env("CODEX_TEST_R10_2_GRANT", grant)
                .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", jdir)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn R10-2 setup child");
            {
                let mut reader = BufReader::new(child.stdout.take().expect("child stdout"));
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).expect("read R10_2_READY");
                    assert!(n > 0, "{label}: child exited before R10_2_READY");
                    if line.trim() == "R10_2_READY" {
                        break;
                    }
                }
            }
            child.kill().expect("TerminateProcess R10-2 setup child");
            let _ = child.wait();
        };

        let find_single_journal = |jdir: &std::path::Path| -> PathBuf {
            let mut files: Vec<PathBuf> = std::fs::read_dir(jdir)
                .expect("read jdir")
                .filter_map(|e| e.ok().map(|it| it.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            assert_eq!(files.len(), 1, "expected 1 journal in '{}': {files:?}", jdir.display());
            files.remove(0)
        };

        let disable_inheritance = |p: &std::path::Path| {
            let out = Command::new("icacls")
                .args([p.to_string_lossy().as_ref(), "/inheritance:d"])
                .output()
                .expect("icacls /inheritance:d");
            assert!(
                out.status.success(),
                "icacls /inheritance:d failed for '{}': {}",
                p.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        };

        // -------------------------------------------------------------------------
        // Part 1: Production `--recover-acl-journal` CLI restores DACLs directly on
        // moved protected AND granted placeholders via OpenFileById while leaving
        // replacement directories' custom ACLs byte-identical!
        // -------------------------------------------------------------------------
        let ws1 = dir.join("ws1");
        let jdir1 = dir.join("j1");
        let ref_clean1 = ws1.join("ref_clean");
        std::fs::create_dir_all(&ref_clean1).expect("create ws1/ref_clean");
        std::fs::create_dir_all(&jdir1).expect("create jdir1");

        let before_ws1 = capture_icacls(&ws1);
        let before_ref1 = normalize_icacls(&capture_icacls(&ref_clean1), &ref_clean1);

        let prot1 = ws1.join(".codex_prot");
        let grant1 = ws1.join(".codex_grant");
        let moved_prot1 = ws1.join(".codex_prot_moved");
        let moved_grant1 = ws1.join(".codex_grant_moved");

        spawn_and_hard_kill(&ws1, &prot1, &grant1, &jdir1, "R10-2 Part 1");

        let jf1 = find_single_journal(&jdir1);
        let entry1 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf1).expect("read jf1"),
        )
        .expect("parse jf1");
        let sid1 = entry1.sid.clone();
        assert!(
            capture_icacls(&ws1).contains(&sid1),
            "precondition: ws1 must have AppContainer SID before recovery"
        );
        assert!(
            capture_icacls(&prot1).contains(&sid1),
            "precondition: prot1 must have AppContainer SID before rename"
        );
        assert!(
            capture_icacls(&grant1).contains(&sid1),
            "precondition: grant1 must have AppContainer SID before rename"
        );

        std::fs::rename(&prot1, &moved_prot1).expect("rename prot1 -> moved_prot1");
        std::fs::rename(&grant1, &moved_grant1).expect("rename grant1 -> moved_grant1");
        std::fs::create_dir(&prot1).expect("create replacement prot1");
        std::fs::create_dir(&grant1).expect("create replacement grant1");
        disable_inheritance(&prot1);
        disable_inheritance(&grant1);
        let repl_prot1_before = capture_icacls(&prot1);
        let repl_grant1_before = capture_icacls(&grant1);

        let run_recover_cli =
            |jdir: &std::path::Path, phase: &str| -> (Option<i32>, mini_json::Value, String, String) {
                let out = Command::new(&exe)
                    .args([
                        "--exact",
                        "tests::win32_r10_2_moved_survivor_restores_dacl_by_file_id_and_preserves_replacement_acl",
                        "--nocapture",
                    ])
                    .env("CODEX_TEST_R10_2_CHILD_MODE", "recover")
                    .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", jdir)
                    .output()
                    .expect("spawn R10-2 recovery CLI");
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                let json_line = stdout
                    .lines()
                    .find(|l| l.trim_start().starts_with('{'))
                    .unwrap_or_else(|| {
                        panic!(
                            "{phase}: expected JSON recovery report, status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                            out.status.code()
                        )
                    });
                let parsed = mini_json::parse(json_line).unwrap_or_else(|e| {
                    panic!("{phase}: parse JSON ({e})\nstdout:\n{stdout}\nstderr:\n{stderr}")
                });
                (out.status.code(), parsed, stdout, stderr)
            };

        let (code1, json1, out1, err1) = run_recover_cli(&jdir1, "R10-2 Part 1 first");
        assert_eq!(
            code1,
            Some(1),
            "R10-2 Part 1: recovery must exit 1 while moved placeholders survive\nstdout:\n{out1}\nstderr:\n{err1}"
        );
        assert_eq!(
            json1.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "stdout:\n{out1}\nstderr:\n{err1}"
        );
        assert_eq!(
            json1.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "stdout:\n{out1}\nstderr:\n{err1}"
        );
        assert!(
            out1.contains("verified by NTFS FileId"),
            "R10-2 Part 1: expected FileId survivor diagnostic\nstdout:\n{out1}\nstderr:\n{err1}"
        );

        // Verify DACLs on ws1, moved_prot1, AND moved_grant1 were cleanly restored!
        assert_eq!(
            capture_icacls(&ws1),
            before_ws1,
            "R10-2 Part 1: ws1 DACL must match pre-sandbox state"
        );
        let after_moved_prot1 = capture_icacls(&moved_prot1);
        assert!(
            !after_moved_prot1.contains(&sid1),
            "R10-2 Part 1: moved protected survivor MUST NOT retain AppContainer SID:\n{after_moved_prot1}"
        );
        assert_eq!(
            normalize_icacls(&after_moved_prot1, &moved_prot1),
            before_ref1,
            "R10-2 Part 1: moved protected survivor must have exact original inherited DACL restored"
        );
        let after_moved_grant1 = capture_icacls(&moved_grant1);
        assert!(
            !after_moved_grant1.contains(&sid1),
            "R10-2 Part 1: moved granted survivor MUST NOT retain AppContainer SID:\n{after_moved_grant1}"
        );
        assert_eq!(
            normalize_icacls(&after_moved_grant1, &moved_grant1),
            before_ref1,
            "R10-2 Part 1: moved granted survivor must have clean inherited DACL restored"
        );

        // Verify replacement directories kept their custom protected ACLs byte-identical!
        assert_eq!(
            capture_icacls(&prot1),
            repl_prot1_before,
            "R10-2 Part 1: replacement directory at prot1 MUST NOT have its ACL modified"
        );
        assert_eq!(
            capture_icacls(&grant1),
            repl_grant1_before,
            "R10-2 Part 1: replacement directory at grant1 MUST NOT have its ACL modified"
        );

        // Journal retained for moved placeholders, while completed DACL entries were cleared.
        assert!(jf1.exists(), "R10-2 Part 1: journal must remain while moved survivors exist");
        let retained1 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf1).expect("read retained jf1"),
        )
        .expect("parse retained jf1");
        assert!(retained1.protected_paths.is_empty());
        assert!(retained1.granted_roots.is_empty());
        assert_eq!(retained1.created_placeholders.len(), 2);

        // Clean up moved survivors -> second recovery exits 0 and finalizes journal while
        // replacement directories STILL keep their custom ACLs untouched!
        std::fs::remove_dir_all(&moved_prot1).expect("remove moved_prot1");
        std::fs::remove_dir_all(&moved_grant1).expect("remove moved_grant1");
        let (code1_fin, json1_fin, out1_fin, err1_fin) =
            run_recover_cli(&jdir1, "R10-2 Part 1 finalize");
        assert_eq!(
            code1_fin,
            Some(0),
            "R10-2 Part 1 finalize must exit 0\nstdout:\n{out1_fin}\nstderr:\n{err1_fin}"
        );
        assert_eq!(
            json1_fin.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "stdout:\n{out1_fin}\nstderr:\n{err1_fin}"
        );
        assert_eq!(
            json1_fin.get("skipped_alive").and_then(mini_json::Value::as_u64),
            Some(0),
            "stdout:\n{out1_fin}\nstderr:\n{err1_fin}"
        );
        assert!(!jf1.exists(), "R10-2 Part 1: journal must be finalized");
        assert_eq!(capture_icacls(&prot1), repl_prot1_before);
        assert_eq!(capture_icacls(&grant1), repl_grant1_before);

        // -------------------------------------------------------------------------
        // Part 2: Fault-injected DACL restore failure on moved survivor MUST retain
        // `protected_paths` (with exact `restore_acl_hex`) and `granted_roots`
        // snapshots in the rewritten journal so subsequent recovery succeeds!
        // -------------------------------------------------------------------------
        let ws2 = dir.join("ws2");
        let jdir2 = dir.join("j2");
        let ref_clean2 = ws2.join("ref_clean");
        std::fs::create_dir_all(&ref_clean2).expect("create ws2/ref_clean");
        std::fs::create_dir_all(&jdir2).expect("create jdir2");
        let before_ref2 = normalize_icacls(&capture_icacls(&ref_clean2), &ref_clean2);

        let prot2 = ws2.join(".codex_prot2");
        let grant2 = ws2.join(".codex_grant2");
        let moved_prot2 = ws2.join(".codex_prot2_moved");
        let moved_grant2 = ws2.join(".codex_grant2_moved");

        spawn_and_hard_kill(&ws2, &prot2, &grant2, &jdir2, "R10-2 Part 2");
        let jf2 = find_single_journal(&jdir2);
        let initial2 = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf2).expect("read jf2"),
        )
        .expect("parse jf2");
        let sid2 = initial2.sid.clone();
        let expected_prot_snapshot = initial2
            .protected_paths
            .iter()
            .find(|p| p.path.file_name() == prot2.file_name())
            .expect("prot2 snapshot must exist in jf2")
            .clone();
        assert!(
            expected_prot_snapshot.restore_acl_hex.is_some(),
            "prot2 snapshot must have restore_acl_hex"
        );

        std::fs::rename(&prot2, &moved_prot2).expect("rename prot2 -> moved_prot2");
        std::fs::rename(&grant2, &moved_grant2).expect("rename grant2 -> moved_grant2");
        std::fs::create_dir(&prot2).expect("create replacement prot2");
        std::fs::create_dir(&grant2).expect("create replacement grant2");
        disable_inheritance(&prot2);
        disable_inheritance(&grant2);
        let repl_prot2_before = capture_icacls(&prot2);
        let repl_grant2_before = capture_icacls(&grant2);

        // Subcase 2a: Return a handle opened ONLY with FILE_READ_ATTRIBUTES (no WRITE_DAC)
        // during DACL restore so real Win32 `SetSecurityInfo` fails with ERROR_ACCESS_DENIED (5)!
        let rep_2a = win32::recover_acl_journals_in_dir_with_lookup(
            &jdir2,
            5_000,
            false,
            |_| Ok(()),
            |p, id, desired_access| {
                let injected_access = if desired_access == win32::VERIFIED_DACL_RESTORE_ACCESS {
                    win32::FILE_READ_ATTRIBUTES
                } else {
                    desired_access
                };
                win32::lookup_object_by_file_id(p, id, injected_access)
            },
        );
        assert_eq!(rep_2a.recovered, 0);
        assert_eq!(rep_2a.skipped_alive, 0);
        assert!(
            !rep_2a.errors.is_empty(),
            "R10-2 2a: SetSecurityInfo without WRITE_DAC must fail"
        );
        assert!(jf2.exists(), "R10-2 2a: journal must remain on disk");
        let retained_2a = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf2).expect("read jf2 after 2a"),
        )
        .expect("parse jf2 after 2a");
        assert_eq!(
            retained_2a.protected_paths,
            vec![expected_prot_snapshot.clone()],
            "R10-2 2a: failed DACL restore on moved protected placeholder MUST retain exact protected_paths snapshot"
        );
        assert_eq!(
            retained_2a.granted_roots.len(),
            1,
            "R10-2 2a: failed SID revoke on moved granted placeholder MUST retain its granted_roots entry (while restored ws2 is cleared): {:?}",
            retained_2a.granted_roots
        );
        assert_eq!(
            retained_2a.granted_roots[0].file_name(),
            grant2.file_name()
        );
        assert_eq!(retained_2a.created_placeholders.len(), 2);
        assert!(
            capture_icacls(&moved_prot2).contains(&sid2),
            "R10-2 2a: moved_prot2 still has SID after injected SetSecurityInfo failure"
        );
        assert!(
            capture_icacls(&moved_grant2).contains(&sid2),
            "R10-2 2a: moved_grant2 still has SID after injected SetSecurityInfo failure"
        );

        // Subcase 2b: OpenFileById itself errors during DACL restore -> snapshots STILL retained!
        let rep_2b = win32::recover_acl_journals_in_dir_with_lookup(
            &jdir2,
            5_000,
            false,
            |_| Ok(()),
            |_p, _id, _access| Err("simulated OpenFileById ERROR_ACCESS_DENIED".to_string()),
        );
        assert_eq!(rep_2b.recovered, 0);
        assert!(!rep_2b.errors.is_empty());
        assert!(jf2.exists());
        let retained_2b = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf2).expect("read jf2 after 2b"),
        )
        .expect("parse jf2 after 2b");
        assert_eq!(retained_2b.protected_paths, vec![expected_prot_snapshot]);
        assert_eq!(retained_2b.granted_roots.len(), 1);
        assert_eq!(retained_2b.created_placeholders.len(), 2);

        // Subcase 2c: Real recovery now restores both moved survivors using the retained snapshots!
        let rep_2c = win32::recover_acl_journals_in_dir(&jdir2);
        assert_eq!(rep_2c.recovered, 0, "moved placeholders still exist on disk");
        assert_eq!(rep_2c.skipped_alive, 0);
        assert!(
            !capture_icacls(&moved_prot2).contains(&sid2),
            "R10-2 2c: moved_prot2 DACL must now be restored from retained snapshot"
        );
        assert_eq!(
            normalize_icacls(&capture_icacls(&moved_prot2), &moved_prot2),
            before_ref2
        );
        assert!(
            !capture_icacls(&moved_grant2).contains(&sid2),
            "R10-2 2c: moved_grant2 SID must now be revoked from retained entry"
        );
        assert_eq!(
            normalize_icacls(&capture_icacls(&moved_grant2), &moved_grant2),
            before_ref2
        );
        assert_eq!(capture_icacls(&prot2), repl_prot2_before);
        assert_eq!(capture_icacls(&grant2), repl_grant2_before);

        let retained_2c = win32::AclJournalEntry::from_json(
            &std::fs::read_to_string(&jf2).expect("read jf2 after 2c"),
        )
        .expect("parse jf2 after 2c");
        assert!(retained_2c.protected_paths.is_empty());
        assert!(retained_2c.granted_roots.is_empty());
        assert_eq!(retained_2c.created_placeholders.len(), 2);

        std::fs::remove_dir_all(&moved_prot2).expect("remove moved_prot2");
        std::fs::remove_dir_all(&moved_grant2).expect("remove moved_grant2");
        let rep_2d = win32::recover_acl_journals_in_dir(&jdir2);
        assert_eq!(rep_2d.recovered, 1);
        assert_eq!(rep_2d.skipped_alive, 0);
        assert!(rep_2d.errors.is_empty(), "errors: {:?}", rep_2d.errors);
        assert!(!jf2.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn win32_pid_creation_time_distinguishes_recycled_pid_from_live_owner() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;

        if let Some(mode) = env::var_os("CODEX_TEST_PID_CT_MODE") {
            let mode = mode.to_string_lossy().into_owned();
            if mode == "recover" {
                let cmd =
                    parse_args(["--recover-acl-journal"]).expect("parse --recover-acl-journal");
                let code = execute_cli_command(cmd);
                std::process::exit(if code == ExitCode::SUCCESS { 0 } else { 1 });
            } else if mode == "live_owner" {
                let ct = win32::current_process_creation_time()
                    .expect("live_owner must query current_process_creation_time");
                println!("PID_CT_READY:{}:{ct}", std::process::id());
                let _ = std::io::stdout().flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }

        let my_pid = std::process::id();
        let my_ct = win32::current_process_creation_time()
            .expect("current_process_creation_time must succeed on Windows");
        assert!(my_ct > 1, "Win32 FILETIME creation time must be > 1");

        // 1. Direct `is_journal_owner_alive` checks on self PID.
        assert!(
            win32::is_journal_owner_alive(my_pid, Some(my_ct)),
            "matching (pid, creation_time) must be treated as alive"
        );
        assert!(
            !win32::is_journal_owner_alive(my_pid, Some(1)),
            "mismatched creation_time on live PID MUST be treated as recycled/dead"
        );
        assert!(
            !win32::is_journal_owner_alive(my_pid, Some(my_ct.saturating_sub(1))),
            "off-by-one creation_time on live PID MUST be treated as recycled/dead"
        );
        assert!(
            win32::is_journal_owner_alive(my_pid, None),
            "legacy journal without pid_creation_time must conservatively treat live PID as alive"
        );

        let dir = make_test_dir("pid-creation-time-recycled");
        let exe = env::current_exe().expect("current_exe");

        // 2. Spawn a live peer child process to test cross-process OpenProcess + GetProcessTimes!
        let mut peer = Command::new(&exe)
            .args([
                "--exact",
                "tests::win32_pid_creation_time_distinguishes_recycled_pid_from_live_owner",
                "--nocapture",
            ])
            .env("CODEX_TEST_PID_CT_MODE", "live_owner")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn live_owner peer");

        let (peer_pid, peer_ct) = {
            let mut reader = BufReader::new(peer.stdout.take().expect("peer stdout"));
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read peer ready");
                assert!(n > 0, "live_owner exited before PID_CT_READY");
                if let Some(rest) = line.trim().strip_prefix("PID_CT_READY:") {
                    let mut parts = rest.split(':');
                    let pid: u32 = parts.next().expect("pid").parse().expect("parse pid");
                    let ct: u64 = parts.next().expect("ct").parse().expect("parse ct");
                    break (pid, ct);
                }
            }
        };

        assert!(
            win32::is_journal_owner_alive(peer_pid, Some(peer_ct)),
            "cross-process matching (peer_pid, peer_ct) must be alive"
        );
        assert!(
            !win32::is_journal_owner_alive(peer_pid, Some(1)),
            "cross-process mismatched creation_time on live peer PID MUST be treated as recycled/dead"
        );
        assert!(
            win32::is_journal_owner_alive(peer_pid, None),
            "cross-process legacy journal (None) on live peer PID must be alive"
        );

        let run_recover_cli =
            |jdir: &std::path::Path, phase: &str| -> (Option<i32>, mini_json::Value, String, String) {
                let out = Command::new(&exe)
                    .args([
                        "--exact",
                        "tests::win32_pid_creation_time_distinguishes_recycled_pid_from_live_owner",
                        "--nocapture",
                    ])
                    .env("CODEX_TEST_PID_CT_MODE", "recover")
                    .env("CODEX_WIN_SANDBOX_JOURNAL_DIR", jdir)
                    .output()
                    .expect("spawn recover CLI");
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                let json_line = stdout
                    .lines()
                    .find(|l| l.trim_start().starts_with('{'))
                    .unwrap_or_else(|| {
                        panic!(
                            "{phase}: expected JSON recovery report, status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                            out.status.code()
                        )
                    });
                let parsed = mini_json::parse(json_line).unwrap_or_else(|e| {
                    panic!("{phase}: parse JSON ({e})\nstdout:\n{stdout}\nstderr:\n{stderr}")
                });
                (out.status.code(), parsed, stdout, stderr)
            };

        // 3. Recovery with peer's LIVE PID + mismatched creation time -> MUST RECOVER (not skip)!
        //    (Note: filename intentionally carries `run-{peer_pid}-...` to also prove no unsafe
        //    pre-lock filename-PID skip fast path remains!)
        let jdir_recycled = dir.join("j_recycled");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&jdir_recycled).expect("create j_recycled");
        std::fs::create_dir_all(&ws).expect("create ws");
        let ph = ws.join(".codex_recycled_pid");
        std::fs::create_dir(&ph).expect("create ph");
        let ph_id = win32::query_dir_identity(&ph).expect("query ph_id");

        let jf_recycled = jdir_recycled.join(format!("run-{peer_pid}-0.json"));
        let entry_recycled = win32::AclJournalEntry {
            pid: peer_pid,
            pid_creation_time: Some(1),
            sid: "S-1-15-2-1-2-3-4-5-6-201".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![win32::JournalPlaceholder {
                path: ph.clone(),
                staging_path: None,
                identity: Some(ph_id),
                pending_create: false,
                unconfirmed_post_drop: false,
            }],
        };
        std::fs::write(&jf_recycled, entry_recycled.to_json()).expect("write jf_recycled");

        let (code_rec, json_rec, out_rec, err_rec) =
            run_recover_cli(&jdir_recycled, "recycled PID CLI");
        assert_eq!(
            code_rec,
            Some(0),
            "recycled PID recovery must exit 0\nstdout:\n{out_rec}\nstderr:\n{err_rec}"
        );
        assert_eq!(
            json_rec.get("recovered").and_then(mini_json::Value::as_u64),
            Some(1),
            "recycled PID must be recovered\nstdout:\n{out_rec}\nstderr:\n{err_rec}"
        );
        assert_eq!(
            json_rec
                .get("skipped_alive")
                .and_then(mini_json::Value::as_u64),
            Some(0),
            "recycled PID must NOT be skipped as alive\nstdout:\n{out_rec}\nstderr:\n{err_rec}"
        );
        assert!(!jf_recycled.exists(), "recycled PID journal must be removed");
        assert!(!ph.exists(), "placeholder owned by recycled PID must be deleted");

        // 4. Recovery with peer's LIVE PID + MATCHING creation time -> MUST skip as alive!
        let jdir_live = dir.join("j_live");
        std::fs::create_dir_all(&jdir_live).expect("create j_live");
        let jf_live = jdir_live.join(format!("run-{peer_pid}-1.json"));
        let entry_live = win32::AclJournalEntry {
            pid: peer_pid,
            pid_creation_time: Some(peer_ct),
            sid: "S-1-15-2-1-2-3-4-5-6-202".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![],
        };
        std::fs::write(&jf_live, entry_live.to_json()).expect("write jf_live");

        let (code_live, json_live, out_live, err_live) =
            run_recover_cli(&jdir_live, "live owner CLI");
        assert_eq!(
            code_live,
            Some(0),
            "stdout:\n{out_live}\nstderr:\n{err_live}"
        );
        assert_eq!(
            json_live.get("recovered").and_then(mini_json::Value::as_u64),
            Some(0),
            "stdout:\n{out_live}\nstderr:\n{err_live}"
        );
        assert_eq!(
            json_live
                .get("skipped_alive")
                .and_then(mini_json::Value::as_u64),
            Some(1),
            "live owner with matching creation_time MUST be skipped\nstdout:\n{out_live}\nstderr:\n{err_live}"
        );
        assert!(jf_live.exists(), "live owner journal must remain untouched");

        // 5. Legacy journal with peer's LIVE PID + pid_creation_time: None -> skipped as alive.
        let jdir_legacy = dir.join("j_legacy");
        std::fs::create_dir_all(&jdir_legacy).expect("create j_legacy");
        let jf_legacy = jdir_legacy.join(format!("run-{peer_pid}-2.json"));
        let entry_legacy = win32::AclJournalEntry {
            pid: peer_pid,
            pid_creation_time: None,
            sid: "S-1-15-2-1-2-3-4-5-6-203".to_string(),
            profile_name: String::new(),
            created_by_us: false,
            granted_roots: vec![],
            protected_paths: vec![],
            created_placeholders: vec![],
        };
        std::fs::write(&jf_legacy, entry_legacy.to_json()).expect("write jf_legacy");
        let rep_legacy = win32::recover_acl_journals_in_dir(&jdir_legacy);
        assert_eq!(rep_legacy.recovered, 0);
        assert_eq!(rep_legacy.skipped_alive, 1);
        assert!(jf_legacy.exists());

        // 6. Kill peer -> now matching (peer_pid, peer_ct) IS dead and recovers cleanly!
        peer.kill().expect("kill live_owner peer");
        let _ = peer.wait();
        assert!(
            !win32::is_journal_owner_alive(peer_pid, Some(peer_ct)),
            "killed peer must report not alive"
        );
        let (code_after_kill, json_after_kill, out_ak, err_ak) =
            run_recover_cli(&jdir_live, "after kill CLI");
        assert_eq!(
            code_after_kill,
            Some(0),
            "stdout:\n{out_ak}\nstderr:\n{err_ak}"
        );
        assert_eq!(
            json_after_kill
                .get("recovered")
                .and_then(mini_json::Value::as_u64),
            Some(1),
            "stdout:\n{out_ak}\nstderr:\n{err_ak}"
        );
        assert_eq!(
            json_after_kill
                .get("skipped_alive")
                .and_then(mini_json::Value::as_u64),
            Some(0),
            "stdout:\n{out_ak}\nstderr:\n{err_ak}"
        );
        assert!(!jf_live.exists(), "journal must finalize once peer exits");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
