#![cfg_attr(not(windows), allow(dead_code))]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunConfig {
    cwd: PathBuf,
    mode: SandboxMode,
    timeout_ms: Option<u32>,
    allow_fallback: bool,
    program: String,
    args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Probe,
    Run(RunConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeReport {
    os: String,
    job_objects: bool,
    restricted_token: bool,
    appcontainer_available: bool,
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
            "{{\"os\": \"{}\", \"job_objects\": {}, \"restricted_token\": {}, \"appcontainer_available\": {}, \"notes\": [{}]}}",
            json_escape(&self.os),
            self.job_objects,
            self.restricted_token,
            self.appcontainer_available,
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

fn usage_text() -> &'static str {
    "codex-win-sandbox (Stage 1/2 Windows OS sandbox helper prototype)\n\
     \n\
     USAGE:\n\
       codex-win-sandbox --probe\n\
       codex-win-sandbox --cwd <dir> --mode <read-only|workspace-write> [--timeout-ms <ms>] [--allow-fallback] -- <program> [args...]\n\
     \n\
     OPTIONS:\n\
       --probe                 Run live Win32 capability probe and print JSON report to stdout\n\
       --cwd <dir>             Working directory for the child process\n\
       --mode <mode>           Sandbox mode: read-only | workspace-write\n\
       --timeout-ms <ms>       Optional wall-clock timeout in milliseconds\n\
       --allow-fallback        Permit fallback to CreateProcessW (still inside Job Object) if CreateProcessAsUserW fails (default: fail-closed)\n\
       -h, --help              Print this help text\n"
}

fn parse_args<I, S>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    if items.is_empty() {
        return Err("missing arguments; pass --probe, --help, or --cwd ... -- <program>".into());
    }

    let mut probe = false;
    let mut cwd: Option<PathBuf> = None;
    let mut mode: Option<SandboxMode> = None;
    let mut timeout_ms: Option<u32> = None;
    let mut allow_fallback = false;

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
            "--" => {
                command_start = Some(idx + 1);
                break;
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
    }

    if probe {
        if cwd.is_some()
            || mode.is_some()
            || timeout_ms.is_some()
            || allow_fallback
            || command_start.is_some()
        {
            return Err("--probe cannot be combined with execution flags".into());
        }
        return Ok(CliCommand::Probe);
    }

    let cwd = cwd.ok_or_else(|| "missing required --cwd <dir>".to_string())?;
    let mode = mode.ok_or_else(|| "missing required --mode <read-only|workspace-write>".to_string())?;
    let start = command_start
        .ok_or_else(|| "missing '-- <program> [args...]' command separator".to_string())?;
    if start >= items.len() {
        return Err("missing <program> after '--'".into());
    }

    let program = items[start].clone();
    let cmd_args = items[start + 1..].to_vec();

    Ok(CliCommand::Run(RunConfig {
        cwd,
        mode,
        timeout_ms,
        allow_fallback,
        program,
        args: cmd_args,
    }))
}

/// Quote a single Windows command-line argument according to Microsoft C runtime
/// (`CommandLineToArgvW`) rules.
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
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
#[allow(clippy::upper_case_acronyms)]
mod win32 {
    use super::{build_windows_command_line, format_json_error, ProbeReport, RunConfig};
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    type HANDLE = *mut c_void;
    type HMODULE = *mut c_void;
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

    const FALSE: BOOL = 0;
    const TRUE: BOOL = 1;

    // Job Object information classes & flags
    const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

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
    const INFINITE: DWORD = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: DWORD = 0x0000_0000;
    const WAIT_TIMEOUT: DWORD = 0x0000_0102;

    const EXIT_CODE_TIMEOUT: i32 = 124;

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
    struct ProcessInformation {
        h_process: HANDLE,
        h_thread: HANDLE,
        dw_process_id: DWORD,
        dw_thread_id: DWORD,
    }

    type DeriveAppContainerSidFn =
        unsafe extern "system" fn(psz_app_container_name: LPCWSTR, ppsid_app_container_sid: *mut PSID) -> HRESULT;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> DWORD;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn GetCurrentProcess() -> HANDLE;

        fn CreateJobObjectW(lp_job_attributes: LPVOID, lp_name: LPCWSTR) -> HANDLE;
        fn SetInformationJobObject(
            h_job: HANDLE,
            job_object_information_class: i32,
            lp_job_object_information: LPCVOID,
            cb_job_object_information_length: DWORD,
        ) -> BOOL;
        fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
        fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> BOOL;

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

    fn to_wide_null<S: AsRef<OsStr>>(value: S) -> Vec<u16> {
        value.as_ref().encode_wide().chain(Some(0)).collect()
    }

    fn last_error_msg(context: &str) -> String {
        let err = unsafe { GetLastError() };
        format!("{context} failed with Win32 error {err}")
    }

    pub(crate) fn create_configured_job_object() -> Result<SafeHandle, String> {
        let raw_job = unsafe { CreateJobObjectW(null_mut(), null()) };
        let job = SafeHandle::from_raw(raw_job)
            .ok_or_else(|| last_error_msg("CreateJobObjectW"))?;

        let mut ext: JobObjectExtendedLimitInformation = unsafe { zeroed() };
        ext.basic_limit_information.limit_flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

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
        let ok_open = unsafe { OpenProcessToken(GetCurrentProcess(), desired_access, &mut raw_current) };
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

    fn probe_appcontainer() -> (bool, String) {
        let Some(userenv) = SafeLibrary::load("userenv.dll") else {
            return (
                false,
                "userenv.dll could not be loaded; AppContainer APIs unavailable".into(),
            );
        };

        let create_proc = userenv.proc_address(b"CreateAppContainerProfile\0");
        let delete_proc = userenv.proc_address(b"DeleteAppContainerProfile\0");
        let derive_proc = userenv.proc_address(b"DeriveAppContainerSidFromAppContainerName\0");

        if create_proc.is_null() || delete_proc.is_null() || derive_proc.is_null() {
            return (
                false,
                "userenv.dll loaded, but AppContainer exports are missing on this OS".into(),
            );
        }

        let derive_fn: DeriveAppContainerSidFn = unsafe { std::mem::transmute(derive_proc) };
        let moniker = to_wide_null("codex.py.sandbox.probe");
        let mut sid: PSID = null_mut();
        let hr = unsafe { derive_fn(moniker.as_ptr(), &mut sid) };
        if hr == 0 && !sid.is_null() {
            unsafe {
                let _ = FreeSid(sid);
            }
            (
                true,
                "userenv.dll AppContainer exports present and DeriveAppContainerSidFromAppContainerName succeeded (S_OK)".into(),
            )
        } else {
            (
                false,
                format!(
                    "DeriveAppContainerSidFromAppContainerName returned HRESULT 0x{:08x}",
                    hr as u32
                ),
            )
        }
    }

    pub(crate) fn probe_capabilities() -> ProbeReport {
        let mut notes = Vec::new();

        let job_objects = match create_configured_job_object() {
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
                notes.push(format!("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) failed: {err}"));
                false
            }
        };

        match create_restricted_token(DISABLE_MAX_PRIVILEGE | LUA_TOKEN) {
            Ok(_token) => {
                notes.push("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN) succeeded".into());
            }
            Err(err) => {
                notes.push(format!(
                    "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN) failed: {err}"
                ));
            }
        }

        let (appcontainer_available, appcontainer_note) = probe_appcontainer();
        notes.push(appcontainer_note);
        notes.push(
            "Prototype enforces token privilege drop + Job Object process-tree/UI isolation; full FS ACL & network isolation requires AppContainer in Stage 4".into(),
        );

        ProbeReport {
            os: "windows".into(),
            job_objects,
            restricted_token,
            appcontainer_available,
            notes,
        }
    }

    pub(crate) fn run_sandboxed(config: &RunConfig) -> Result<i32, String> {
        if !config.cwd.exists() || !config.cwd.is_dir() {
            return Err(format!(
                "--cwd '{}' does not exist or is not a directory",
                config.cwd.display()
            ));
        }

        let job = create_configured_job_object()?;
        let restricted_token = create_restricted_token(DISABLE_MAX_PRIVILEGE | LUA_TOKEN)?;

        let cmdline_str = build_windows_command_line(&config.program, &config.args);
        let mut cmdline_wide = to_wide_null(&cmdline_str);
        let cwd_wide = to_wide_null(&config.cwd);

        let mut startup_info: StartupInfoW = unsafe { zeroed() };
        startup_info.cb = size_of::<StartupInfoW>() as DWORD;

        let mut proc_info: ProcessInformation = unsafe { zeroed() };

        let created = unsafe {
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

        if created == FALSE {
            let primary_err = last_error_msg("CreateProcessAsUserW");
            if !config.allow_fallback {
                return Err(format!(
                    "{primary_err} (fail-closed; pass --allow-fallback only for explicit diagnostic fallback)"
                ));
            }

            eprintln!(
                "{}",
                format_json_error(
                    "sandbox_fallback_warning",
                    &format!(
                        "{primary_err}; falling back to CreateProcessW inside Job Object because --allow-fallback was set (mode={})",
                        config.mode.as_str()
                    )
                )
            );

            // Rebuild mutable wide command line because CreateProcessAsUserW may mutate the buffer.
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

        let wait_ms = config.timeout_ms.unwrap_or(INFINITE);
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

    #[test]
    fn parse_probe_command() {
        let cmd = parse_args(["--probe"]).expect("probe should parse");
        assert_eq!(cmd, CliCommand::Probe);
    }

    #[test]
    fn parse_run_command_with_all_options() {
        let cmd = parse_args([
            "--cwd",
            "C:\\work",
            "--mode",
            "workspace-write",
            "--timeout-ms",
            "2500",
            "--allow-fallback",
            "--",
            "cmd.exe",
            "/C",
            "echo hello",
        ])
        .expect("run command should parse");

        assert_eq!(
            cmd,
            CliCommand::Run(RunConfig {
                cwd: PathBuf::from("C:\\work"),
                mode: SandboxMode::WorkspaceWrite,
                timeout_ms: Some(2500),
                allow_fallback: true,
                program: "cmd.exe".into(),
                args: vec!["/C".into(), "echo hello".into()],
            })
        );
    }

    #[test]
    fn parse_rejects_invalid_combinations_and_values() {
        assert!(parse_args::<[&str; 0], &str>([]).is_err());
        assert!(parse_args(["--probe", "--cwd", "."]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "full-access", "--", "cmd"]).is_err());
        assert!(parse_args(["--cwd", ".", "--mode", "read-only", "--timeout-ms", "0", "--", "cmd"]).is_err());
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
            notes: vec!["quote \" and slash \\ test".into()],
        };
        let json = report.to_json();
        assert_eq!(
            json,
            "{\"os\": \"windows\", \"job_objects\": true, \"restricted_token\": true, \"appcontainer_available\": false, \"notes\": [\"quote \\\" and slash \\\\ test\"]}"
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
        let copy_cfg = RunConfig {
            cwd: base_dir.clone(),
            mode: SandboxMode::WorkspaceWrite,
            timeout_ms: Some(10_000),
            allow_fallback: false,
            program: "cmd.exe".into(),
            args: vec!["/d".into(), "/s".into(), "/c".into(), copy_cmd],
        };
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
        let nested_cfg = RunConfig {
            cwd: base_dir.clone(),
            mode: SandboxMode::WorkspaceWrite,
            timeout_ms: Some(10_000),
            allow_fallback: false,
            program: "cmd.exe".into(),
            args: vec!["/d".into(), "/s".into(), "/c".into(), nested_cmd],
        };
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
        let redir_cfg = RunConfig {
            cwd: base_dir.clone(),
            mode: SandboxMode::WorkspaceWrite,
            timeout_ms: Some(10_000),
            allow_fallback: false,
            program: "cmd.exe".into(),
            args: vec!["/d".into(), "/s".into(), "/c".into(), "echo hello > out.txt".into()],
        };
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
        let _job = win32::create_configured_job_object()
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
        let cwd = env::temp_dir();

        let ok_cfg = RunConfig {
            cwd: cwd.clone(),
            mode: SandboxMode::ReadOnly,
            timeout_ms: Some(10_000),
            allow_fallback: false,
            program: "cmd.exe".into(),
            args: vec!["/C".into(), "exit 0".into()],
        };
        assert_eq!(
            win32::run_sandboxed(&ok_cfg).expect("sandboxed child should succeed fail-closed"),
            0
        );

        let nonzero_cfg = RunConfig {
            cwd,
            mode: SandboxMode::WorkspaceWrite,
            timeout_ms: Some(10_000),
            allow_fallback: false,
            program: "cmd.exe".into(),
            args: vec!["/C".into(), "exit 7".into()],
        };
        assert_eq!(
            win32::run_sandboxed(&nonzero_cfg)
                .expect("sandboxed child should propagate non-zero exit code"),
            7
        );
    }

    #[cfg(windows)]
    #[test]
    fn win32_run_sandboxed_enforces_timeout_and_kills_job() {
        let cfg = RunConfig {
            cwd: env::temp_dir(),
            mode: SandboxMode::ReadOnly,
            timeout_ms: Some(300),
            allow_fallback: false,
            program: "cmd.exe".into(),
            args: vec!["/C".into(), "ping -n 10 127.0.0.1 > nul".into()],
        };
        let exit = win32::run_sandboxed(&cfg).expect("timeout should return clean exit code 124");
        assert_eq!(exit, 124);
    }
}
