//! Pure-Rust WireSock SDK management, native Win32 detection, runtime log tailing,
//! and elevated `--supervisor` / `--restore-network` modes (zero PowerShell supervisor!).
//! Supports zero-UAC route reload via `wiresock-cmd.flag` so automatic failover never pops UAC.

use crate::logger::{redact_secrets, AppLogger};
use crate::wg_sanitize::config_contains_dangerous_hooks;
use crate::win32::{self, ServiceQueryResult};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const MIN_WIRESOCK_VERSION: (u32, u32, u32, u32) = (3, 8, 2, 1);
pub const FALLBACK_WIRESOCK_VERSION: (u32, u32, u32, u32) = (3, 4, 8, 1);

pub const WIRESOCK_DOWNLOAD_URL_X64: &str = "https://wiresock.net/_api/download-release.php?product=wiresock-secure-connect-sdk&platform=x64&version=3.8.2.1&channel=winget";
pub const WIRESOCK_SHA256_X64: &str =
    "3fa1ca6e595ff64ee638ccda8c14c8c5c6b65099130c4345f94464bcc3a0469c";

const WIRESOCK_DRIVER_NAMES: &[&str] = &["ndiswgc", "ndiswg", "NDISRD"];
const WIRESOCK_SERVICE_NAMES: &[&str] = &[
    "wiresock-client-service",
    "wiresock-pro-client-service",
];
const MAX_RUNTIME_LOG_LINES: usize = 60;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WireSockSdkInfo {
    pub executable: PathBuf,
    pub booster: PathBuf,
    pub exe_version: (u32, u32, u32, u32),
    pub booster_version: (u32, u32, u32, u32),
    pub driver_running: bool,
    pub driver_name: Option<String>,
}

impl WireSockSdkInfo {
    pub fn version_string(&self) -> String {
        format_version(self.exe_version)
    }

    pub fn is_recommended(&self) -> bool {
        self.exe_version == self.booster_version && self.exe_version >= MIN_WIRESOCK_VERSION
    }

    pub fn is_usable(&self) -> bool {
        self.exe_version == self.booster_version && self.exe_version >= FALLBACK_WIRESOCK_VERSION
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExternalWireSockState {
    pub active: bool,
    pub owned: bool,
    pub description: Option<String>,
}

pub fn format_version(v: (u32, u32, u32, u32)) -> String {
    format!("{}.{}.{}.{}", v.0, v.1, v.2, v.3)
}

#[allow(dead_code)]
pub fn parse_version(raw: &str) -> Option<(u32, u32, u32, u32)> {
    let mut parts = raw.trim().split('.');
    let a = parts.next()?.parse().ok()?;
    let b = parts.next()?.parse().ok()?;
    let c = parts.next()?.parse().ok()?;
    let d = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b, c, d))
}

/// Zero-subprocess WireSock SDK discovery strictly inside Program Files.
pub fn detect_wiresock_sdk() -> Option<WireSockSdkInfo> {
    let mut candidates = Vec::new();
    for env_var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        let Ok(base) = std::env::var(env_var) else {
            continue;
        };
        for folder in ["WireSock Secure Connect", "WireSock VPN Client"] {
            let root = PathBuf::from(&base).join(folder);
            for dir in [root.join("sdk"), root] {
                let exe = dir.join("wiresock-client.exe");
                let dll = dir.join("wgbooster.dll");
                if exe.is_file() && dll.is_file() {
                    candidates.push((exe, dll));
                }
            }
        }
    }

    let (driver_running, driver_name) = query_packet_filter_driver();
    let mut best: Option<WireSockSdkInfo> = None;

    for (exe, dll) in candidates {
        let Some(ev) = win32::read_pe_file_version(&exe) else {
            continue;
        };
        let Some(bv) = win32::read_pe_file_version(&dll) else {
            continue;
        };
        if ev != bv {
            continue;
        }
        let info = WireSockSdkInfo {
            executable: exe,
            booster: dll,
            exe_version: ev,
            booster_version: bv,
            driver_running,
            driver_name: driver_name.clone(),
        };
        if best
            .as_ref()
            .map(|b| info.exe_version > b.exe_version)
            .unwrap_or(true)
        {
            best = Some(info);
        }
    }
    best
}

/// Returns a diagnostic message when wiresock-client.exe and wgbooster.dll exist
/// in Program Files but have mismatched versions (or unreadable PE version info).
pub fn diagnose_wiresock_mismatch() -> Option<String> {
    for env_var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        let Ok(base) = std::env::var(env_var) else {
            continue;
        };
        for folder in ["WireSock Secure Connect", "WireSock VPN Client"] {
            let root = PathBuf::from(&base).join(folder);
            for dir in [root.join("sdk"), root] {
                let exe = dir.join("wiresock-client.exe");
                let dll = dir.join("wgbooster.dll");
                if exe.is_file() && dll.is_file() {
                    let ev = win32::read_pe_file_version(&exe);
                    let bv = win32::read_pe_file_version(&dll);
                    if ev != bv || ev.is_none() {
                        return Some(format!(
                            "mismatch em {} (exe={}, dll={})",
                            dir.display(),
                            ev.map(format_version).unwrap_or_else(|| "?".into()),
                            bv.map(format_version).unwrap_or_else(|| "?".into()),
                        ));
                    }
                }
            }
        }
    }
    None
}

/// Locale-independent native Win32 SCM query (works on pt-BR, en-US, etc.).
pub fn query_packet_filter_driver() -> (bool, Option<String>) {
    for name in WIRESOCK_DRIVER_NAMES {
        match win32::query_service_state(name) {
            ServiceQueryResult::Running { .. } => return (true, Some((*name).to_string())),
            ServiceQueryResult::Stopped { .. } | ServiceQueryResult::Other { .. } => {
                return (false, Some((*name).to_string()));
            }
            ServiceQueryResult::Missing => {}
        }
    }
    (false, None)
}

pub fn parse_wiresock_config_arg(command: &str) -> Option<String> {
    if command.contains(r#"\""#) {
        return None;
    }
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut started = false;
    for ch in command.chars() {
        if ch == '"' {
            quoted = !quoted;
            started = true;
        } else if ch.is_whitespace() && !quoted {
            if started {
                tokens.push(std::mem::take(&mut token));
                started = false;
            }
        } else {
            token.push(ch);
            started = true;
        }
    }
    if quoted {
        return None;
    }
    if started {
        tokens.push(token);
    }
    if tokens.iter().any(|t| {
        let l = t.to_ascii_lowercase();
        l.starts_with("-config=") || l.starts_with("--config=")
    }) {
        return None;
    }
    let flag_positions: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter_map(|(i, t)| {
            let l = t.to_ascii_lowercase();
            if l == "-config" || l == "--config" {
                Some(i)
            } else {
                None
            }
        })
        .collect();
    if flag_positions.len() == 1 && flag_positions[0] + 1 < tokens.len() {
        Some(
            tokens[flag_positions[0] + 1]
                .replace('/', "\\")
                .to_ascii_lowercase(),
        )
    } else {
        None
    }
}

/// Fast zero-subprocess ownership check using native SCM + Toolhelp32.
/// Only invokes a one-shot command-line lookup if an unknown `wiresock-client.exe` PID exists.
pub fn inspect_wiresock_ownership(
    own_config_path: &Path,
    known_own_pid: Option<u32>,
) -> ExternalWireSockState {
    let own_norm = own_config_path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();

    let mut external_notes = Vec::new();
    let mut own_found = false;
    let mut any_service_active = false;

    for svc_name in WIRESOCK_SERVICE_NAMES {
        let (is_active, bp) = match win32::query_service_state(svc_name) {
            ServiceQueryResult::Running { binary_path } => (true, binary_path),
            ServiceQueryResult::Other { state, binary_path } if state != 1 => (true, binary_path),
            _ => (false, None),
        };
        if !is_active {
            continue;
        }
        any_service_active = true;
        let cmd = bp.unwrap_or_default();
        if parse_wiresock_config_arg(&cmd).as_deref() == Some(own_norm.as_str()) {
            own_found = true;
        } else {
            let label = if cmd.to_ascii_lowercase().contains("plugin-vpn") {
                "plugin Equicord/Vencord"
            } else {
                "serviço externo"
            };
            external_notes.push(format!("{svc_name} ({label})"));
        }
    }

    let procs = win32::enumerate_processes_by_name("wiresock-client.exe");
    let unknown_pids: Vec<u32> = procs
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| {
            if known_own_pid == Some(*pid) {
                own_found = true;
                false
            } else {
                true
            }
        })
        .collect();

    // Only touch PowerShell WMI if there is actually an unknown wiresock-client.exe running
    if !unknown_pids.is_empty() && !any_service_active {
        if let Some(cmdlines) = query_wiresock_command_lines_once() {
            for (pid, cmd) in cmdlines {
                if !unknown_pids.contains(&pid) {
                    continue;
                }
                if parse_wiresock_config_arg(&cmd).as_deref() == Some(own_norm.as_str()) {
                    own_found = true;
                } else {
                    let lower = cmd.to_ascii_lowercase();
                    let label = if lower.contains("plugin-vpn") {
                        "plugin Equicord/Vencord"
                    } else if lower.contains(r"golivebypass\wiresock-discord.conf") {
                        "GoLiveBypass GUI oficial"
                    } else {
                        "instância externa"
                    };
                    external_notes.push(format!("wiresock-client.exe PID {pid} ({label})"));
                }
            }
        } else if !own_found {
            external_notes.push(format!(
                "wiresock-client.exe PID {} (instância externa)",
                unknown_pids[0]
            ));
        }
    }

    if !external_notes.is_empty() {
        return ExternalWireSockState {
            active: true,
            owned: false,
            description: Some(external_notes.join(", ")),
        };
    }
    if own_found || any_service_active {
        return ExternalWireSockState {
            active: true,
            owned: own_found,
            description: None,
        };
    }
    ExternalWireSockState {
        active: false,
        owned: false,
        description: None,
    }
}

fn query_wiresock_command_lines_once() -> Option<Vec<(u32, String)>> {
    #[cfg(windows)]
    {
        let script = r#"@(Get-CimInstance Win32_Process -Filter "Name='wiresock-client.exe'" -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ pid=[int]$_.ProcessId; cmd=[string]$_.CommandLine } }) | ConvertTo-Json -Compress"#;
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Some(Vec::new());
        }
        let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        let arr = match val {
            serde_json::Value::Array(a) => a,
            obj => vec![obj],
        };
        let mut res = Vec::new();
        for item in arr {
            let pid = item.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let cmd = item
                .get("cmd")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if pid > 0 {
                res.push((pid, cmd));
            }
        }
        Some(res)
    }
    #[cfg(not(windows))]
    None
}

/// Tails `wiresock-runtime.log` incrementally for diagnostics and handshake failure detection.
pub struct WireSockLogTailer {
    path: PathBuf,
    offset: u64,
    partial: String,
    pub recent_lines: VecDeque<String>,
    pub handshake_confirmed: bool,
    pub handshake_failed: bool,
    pub last_error: Option<String>,
    consecutive_hs_failures: u32,
}

impl WireSockLogTailer {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            partial: String::new(),
            recent_lines: VecDeque::with_capacity(MAX_RUNTIME_LOG_LINES),
            handshake_confirmed: false,
            handshake_failed: false,
            last_error: None,
            consecutive_hs_failures: 0,
        }
    }

    pub fn reset_for_new_session(&mut self) {
        self.offset = 0;
        self.partial.clear();
        self.handshake_confirmed = false;
        self.handshake_failed = false;
        self.last_error = None;
        self.consecutive_hs_failures = 0;
        if let Ok(meta) = fs::metadata(&self.path) {
            self.offset = meta.len();
        }
    }

    pub fn poll(&mut self) -> bool {
        let Ok(meta) = fs::metadata(&self.path) else {
            return false;
        };
        let len = meta.len();
        if len < self.offset {
            self.offset = 0;
            self.partial.clear();
        }
        if len == self.offset {
            return false;
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        opts.share_mode(0x7);
        let Ok(mut file) = opts.open(&self.path) else {
            return false;
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return false;
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return false;
        }
        drop(file);
        self.offset += buf.len() as u64;
        self.partial.push_str(&String::from_utf8_lossy(&buf));

        let mut changed = false;
        while let Some(pos) = self.partial.find('\n') {
            let line = self.partial[..pos].trim_end_matches('\r').to_string();
            self.partial.drain(..=pos);
            if line.trim().is_empty() {
                continue;
            }
            changed = true;
            let clean = redact_secrets(&line);
            if self.recent_lines.len() >= MAX_RUNTIME_LOG_LINES {
                self.recent_lines.pop_front();
            }
            self.recent_lines.push_back(clean.clone());
            self.classify_line(&clean);
        }
        changed
    }

    fn classify_line(&mut self, line: &str) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("handshake")
            && (lower.contains("completed")
                || lower.contains("receiving handshake response")
                || lower.contains("received handshake response")
                || lower.contains("established"))
        {
            self.handshake_confirmed = true;
            self.handshake_failed = false;
            self.consecutive_hs_failures = 0;
        } else if (lower.contains("handshake")
            && (lower.contains("did not complete")
                || lower.contains("failed")
                || lower.contains("timeout")
                || lower.contains("timed out")))
            || lower.contains("peer unreachable")
        {
            self.consecutive_hs_failures += 1;
            self.last_error = Some(truncate_msg(line, 120));
            if self.consecutive_hs_failures >= 2 {
                self.handshake_failed = true;
            }
        } else if lower.contains("failed to initialize")
            || lower.contains("driver not found")
            || lower.contains("access denied")
        {
            self.handshake_failed = true;
            self.last_error = Some(truncate_msg(line, 120));
        }
    }
}

fn truncate_msg(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_len).collect();
        out.push('…');
        out
    }
}

/// Active WireSock session controlled by our pure-Rust elevated `--supervisor` process.
pub struct ActiveTunnelHandle {
    pub wiresock_pid: u32,
    pub supervisor_pid: Option<u32>,
    pub stop_flag_path: PathBuf,
    pub cmd_flag_path: PathBuf,
    pub _runtime_log_path: PathBuf,
    pub started_at: Instant,
    temp_dir: PathBuf,
}

impl ActiveTunnelHandle {
    /// Stops the tunnel cleanly with ZERO extra UAC prompts.
    pub fn stop(&self, logger: &AppLogger) -> Result<(), String> {
        let stop_result = self.stop_flag_path.with_file_name("wiresock-stop.flag.result");
        let _ = fs::remove_file(&stop_result);
        fs::write(&self.stop_flag_path, b"stop")
            .map_err(|e| format!("Falha ao gravar sinal de parada do supervisor: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&stop_result) {
                if raw.contains("\"stopped\":true") {
                    logger.info("wiresock", "Túnel parado pelo supervisor Rust (sem novo UAC).");
                    self.cleanup_files();
                    return Ok(());
                } else if !raw.trim().is_empty() {
                    logger.warn("wiresock", format!("Supervisor reportou parada parcial: {raw}"));
                    self.cleanup_files();
                    return Err(format!("Parada incompleta do WireSock: {raw}"));
                }
            }
            if !win32::is_pid_running(self.wiresock_pid) {
                logger.info("wiresock", "Processo wiresock-client.exe encerrado.");
                self.cleanup_files();
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Err("Tempo esgotado aguardando o supervisor encerrar o WireSock.".to_string())
    }

    /// Hot-reloads the WireSock config through the already-elevated supervisor — ZERO UAC!
    pub fn reload_config(&mut self, logger: &AppLogger) -> Result<u32, String> {
        if !self
            .supervisor_pid
            .map(win32::is_pid_running)
            .unwrap_or(false)
        {
            return Err("Supervisor elevado não está mais ativo.".into());
        }
        let cmd_result = self.cmd_flag_path.with_file_name("wiresock-cmd.flag.result");
        let _ = fs::remove_file(&cmd_result);
        fs::write(&self.cmd_flag_path, b"reload")
            .map_err(|e| format!("Falha ao enviar reload ao supervisor: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&cmd_result) {
                let _ = fs::remove_file(&cmd_result);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if v.get("reloaded").and_then(|x| x.as_bool()) == Some(true) {
                        let new_pid = v.get("pid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                        if new_pid > 0 {
                            self.wiresock_pid = new_pid;
                            self.started_at = Instant::now();
                            logger.info(
                                "wiresock",
                                format!("Rota recarregada pelo supervisor Rust SEM novo UAC (PID={new_pid})."),
                            );
                            return Ok(new_pid);
                        }
                    }
                    let err = v
                        .get("error")
                        .and_then(|x| x.as_str())
                        .unwrap_or("falha desconhecida no reload");
                    return Err(err.to_string());
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("Tempo esgotado aguardando reload sem UAC.".to_string())
    }

    pub fn is_alive(&self) -> bool {
        win32::is_pid_running(self.wiresock_pid)
    }

    fn cleanup_files(&self) {
        let _ = fs::remove_file(&self.stop_flag_path);
        let _ = fs::remove_file(self.stop_flag_path.with_file_name("wiresock-stop.flag.result"));
        let _ = fs::remove_file(&self.cmd_flag_path);
        let _ = fs::remove_file(self.cmd_flag_path.with_file_name("wiresock-cmd.flag.result"));
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

/// Launches `GoLiveRustCord.exe --supervisor ...` elevated (1 UAC prompt total!).
pub fn start_wiresock_supervised(
    ws_exe: &Path,
    config_path: &Path,
    stop_flag: &Path,
    cmd_flag: &Path,
    runtime_log: &Path,
    logger: &AppLogger,
) -> Result<ActiveTunnelHandle, String> {
    let ownership = inspect_wiresock_ownership(config_path, None);
    if ownership.active && !ownership.owned {
        let who = ownership
            .description
            .unwrap_or_else(|| "instância externa".into());
        return Err(format!(
            "Já existe outro WireSock ativo ({who}). Desative-o antes de ativar para o RustCord."
        ));
    }

    let _ = fs::remove_file(stop_flag);
    let _ = fs::remove_file(stop_flag.with_file_name("wiresock-stop.flag.result"));
    let _ = fs::remove_file(cmd_flag);
    let _ = fs::remove_file(cmd_flag.with_file_name("wiresock-cmd.flag.result"));

    let temp_dir = std::env::temp_dir().join(format!(
        "golive-rustcord-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&temp_dir)
        .map_err(|e| format!("Não consegui criar pasta temporária: {e}"))?;
    let result_path = temp_dir.join("activate-result.txt");

    let self_exe = std::env::current_exe()
        .map_err(|e| format!("Não consegui localizar o executável atual: {e}"))?;
    let gui_pid = std::process::id();
    let args = format!(
        "--supervisor --ws-exe \"{}\" --config \"{}\" --result \"{}\" --stop-flag \"{}\" --cmd-flag \"{}\" --runtime-log \"{}\" --gui-pid {gui_pid}",
        ws_exe.display(),
        config_path.display(),
        result_path.display(),
        stop_flag.display(),
        cmd_flag.display(),
        runtime_log.display(),
    );

    logger.info(
        "wiresock",
        "Iniciando supervisor Rust elevado (1 único UAC; trocas de rota e failover não pedem UAC).",
    );

    let sup_proc_handle = if win32::is_process_elevated() {
        let mut cmd = Command::new(&self_exe);
        cmd.args([
            "--supervisor",
            "--ws-exe",
            &ws_exe.to_string_lossy(),
            "--config",
            &config_path.to_string_lossy(),
            "--result",
            &result_path.to_string_lossy(),
            "--stop-flag",
            &stop_flag.to_string_lossy(),
            "--cmd-flag",
            &cmd_flag.to_string_lossy(),
            "--runtime-log",
            &runtime_log.to_string_lossy(),
            "--gui-pid",
            &gui_pid.to_string(),
        ]);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .map_err(|e| format!("Falha ao iniciar supervisor Rust: {e}"))?;
        None
    } else {
        match win32::shell_execute_runas(&self_exe, &args) {
            Ok(h) => h,
            Err(1223) => {
                let _ = fs::remove_dir_all(&temp_dir);
                return Err(
                    "Permissão de administrador (UAC) cancelada. Aceite a solicitação para iniciar o túnel."
                        .to_string(),
                );
            }
            Err(code) => {
                let _ = fs::remove_dir_all(&temp_dir);
                return Err(format!("Falha ao solicitar elevação do Windows (erro {code})."));
            }
        }
    };

    // Wait up to 30s for supervisor result
    let deadline = Instant::now() + Duration::from_secs(30);
    let payload = loop {
        if let Ok(txt) = fs::read_to_string(&result_path) {
            if txt.contains('\n') && !txt.trim().is_empty() {
                break txt;
            }
        }
        if let Some(h) = sup_proc_handle {
            if win32::is_handle_signaled(h) {
                win32::close_handle(h);
                let _ = fs::remove_dir_all(&temp_dir);
                return Err("Supervisor encerrou antes de gravar o resultado.".into());
            }
        }
        if Instant::now() >= deadline {
            if let Some(h) = sup_proc_handle {
                win32::close_handle(h);
            }
            let _ = fs::remove_dir_all(&temp_dir);
            return Err("Tempo esgotado aguardando o supervisor WireSock.".into());
        }
        std::thread::sleep(Duration::from_millis(80));
    };

    if let Some(h) = sup_proc_handle {
        win32::close_handle(h);
    }

    let (code_str, detail) = payload.split_once('\n').unwrap_or((payload.trim(), ""));
    if code_str.trim() != "0" {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(classify_activation_error(detail.trim()));
    }

    let (ws_pid, sup_pid) = parse_direct_running(detail.trim())
        .ok_or_else(|| format!("Resposta inesperada do supervisor: {}", detail.trim()))?;

    logger.info(
        "wiresock",
        format!(
            "Túnel WireSock ativo via supervisor Rust (wiresock PID={ws_pid}, supervisor PID={}).",
            sup_pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
        ),
    );

    Ok(ActiveTunnelHandle {
        wiresock_pid: ws_pid,
        supervisor_pid: sup_pid,
        stop_flag_path: stop_flag.to_path_buf(),
        cmd_flag_path: cmd_flag.to_path_buf(),
        _runtime_log_path: runtime_log.to_path_buf(),
        started_at: Instant::now(),
        temp_dir,
    })
}

fn get_arg_value(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos + 1).cloned()
}

fn write_atomic(path: &Path, content: &str) {
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, content.as_bytes()).is_ok() {
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::write(path, content.as_bytes());
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::write(path, content.as_bytes());
    }
}

fn validate_supervisor_config(cfg_path: &Path) -> Result<(), String> {
    if win32::is_reparse_point(cfg_path) {
        return Err("Config WireSock é um symlink/reparse point — recusado por segurança.".into());
    }
    let raw = fs::read_to_string(cfg_path)
        .map_err(|e| format!("Falha ao ler config WireSock: {e}"))?;
    if config_contains_dangerous_hooks(&raw) {
        return Err("Config WireSock contém hooks proibidos (PreUp/PostUp/SaveConfig).".into());
    }
    Ok(())
}

fn spawn_wiresock_child(ws_exe: &Path, cfg_path: &Path, runtime_log: &Path) -> Result<Child, String> {
    if let Some(parent) = runtime_log.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // Truncate runtime log if > 2MB
    if let Ok(meta) = fs::metadata(runtime_log) {
        if meta.len() > 2_000_000 {
            let _ = fs::write(runtime_log, b"");
        }
    }
    let mut log_opts = OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(windows)]
    log_opts.share_mode(0x7);
    let log_file = log_opts.open(runtime_log).ok();
    let stderr_file = log_file.as_ref().and_then(|f| f.try_clone().ok());

    let mut cmd = Command::new(ws_exe);
    cmd.args([
        "run",
        "-config",
        &cfg_path.to_string_lossy(),
        "-log-level",
        "info",
        "-network-lock",
        "disabled",
    ]);
    cmd.stdin(Stdio::null());
    if let Some(f) = log_file {
        cmd.stdout(Stdio::from(f));
    } else {
        cmd.stdout(Stdio::null());
    }
    if let Some(f) = stderr_file {
        cmd.stderr(Stdio::from(f));
    } else {
        cmd.stderr(Stdio::null());
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn()
        .map_err(|e| format!("Falha ao iniciar wiresock-client.exe: {e}"))
}

fn stop_own_wiresock_orphans(own_cfg: &Path) {
    if win32::enumerate_processes_by_name("wiresock-client.exe").is_empty() {
        return;
    }
    let own_norm = own_cfg
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if let Some(cmdlines) = query_wiresock_command_lines_once() {
        for (pid, cmd) in cmdlines {
            if parse_wiresock_config_arg(&cmd).as_deref() == Some(own_norm.as_str()) {
                let _ = win32::terminate_pid_and_wait(pid, 3000);
            }
        }
    }
}

/// Entry point for elevated `--supervisor` mode (runs in pure Rust, zero PowerShell!).
pub fn run_supervisor_mode(args: &[String]) {
    win32::set_low_priority(true);

    let Some(ws_exe_s) = get_arg_value(args, "--ws-exe") else {
        return;
    };
    let Some(cfg_s) = get_arg_value(args, "--config") else {
        return;
    };
    let Some(res_s) = get_arg_value(args, "--result") else {
        return;
    };
    let Some(stop_s) = get_arg_value(args, "--stop-flag") else {
        return;
    };
    let Some(cmd_s) = get_arg_value(args, "--cmd-flag") else {
        return;
    };
    let Some(log_s) = get_arg_value(args, "--runtime-log") else {
        return;
    };
    let gui_pid: u32 = get_arg_value(args, "--gui-pid")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let ws_exe = PathBuf::from(ws_exe_s);
    let cfg_path = PathBuf::from(cfg_s);
    let result_path = PathBuf::from(res_s);
    let stop_flag = PathBuf::from(stop_s);
    let cmd_flag = PathBuf::from(cmd_s);
    let runtime_log = PathBuf::from(log_s);
    let stop_result = stop_flag.with_file_name("wiresock-stop.flag.result");
    let cmd_result = cmd_flag.with_file_name("wiresock-cmd.flag.result");

    if let Err(e) = validate_supervisor_config(&cfg_path) {
        write_atomic(&result_path, &format!("1\nGOLIVE_WIRESOCK_DIRECT_ERROR: {e}"));
        return;
    }

    stop_own_wiresock_orphans(&cfg_path);
    let _ = fs::remove_file(&stop_flag);
    let _ = fs::remove_file(&stop_result);
    let _ = fs::remove_file(&cmd_flag);
    let _ = fs::remove_file(&cmd_result);

    let mut child = match spawn_wiresock_child(&ws_exe, &cfg_path, &runtime_log) {
        Ok(c) => c,
        Err(e) => {
            write_atomic(&result_path, &format!("1\nGOLIVE_WIRESOCK_DIRECT_ERROR: {e}"));
            return;
        }
    };

    // Wait 2000ms verifying process stays up
    let start_check = Instant::now();
    while start_check.elapsed() < Duration::from_millis(2000) {
        if let Ok(Some(status)) = child.try_wait() {
            let tail = read_log_tail(&runtime_log, 600);
            write_atomic(
                &result_path,
                &format!(
                    "1\nDIRECT_EXITED: codigo={} log={tail}",
                    status.code().unwrap_or(-1)
                ),
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let ws_pid = child.id();
    let sup_pid = std::process::id();
    write_atomic(
        &result_path,
        &format!("0\nDIRECT_RUNNING: pid={ws_pid} supervisor={sup_pid}"),
    );

    let gui_handle = win32::open_process_wait_handle(gui_pid);
    let mut tunnel_gone = false;

    loop {
        if let Some(h) = gui_handle {
            let _ = win32::wait_any_handle(&[h], 250);
            if win32::is_handle_signaled(h) {
                break;
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
            if gui_pid != 0 && !win32::is_pid_running(gui_pid) {
                break;
            }
        }

        if stop_flag.exists() {
            break;
        }

        if cmd_flag.exists() {
            let cmd_text = fs::read_to_string(&cmd_flag).unwrap_or_default();
            let _ = fs::remove_file(&cmd_flag);
            if cmd_text.trim().eq_ignore_ascii_case("reload") {
                if let Err(e) = validate_supervisor_config(&cfg_path) {
                    write_atomic(
                        &cmd_result,
                        &format!("{{\"reloaded\":false,\"error\":{}}}", serde_json::json!(e)),
                    );
                    continue;
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = win32::flush_dns_cache();
                std::thread::sleep(Duration::from_millis(200));
                match spawn_wiresock_child(&ws_exe, &cfg_path, &runtime_log) {
                    Ok(mut new_child) => {
                        let check = Instant::now();
                        let mut died = None;
                        while check.elapsed() < Duration::from_millis(1500) {
                            if let Ok(Some(st)) = new_child.try_wait() {
                                died = Some(st);
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        if let Some(st) = died {
                            let tail = read_log_tail(&runtime_log, 400);
                            write_atomic(
                                &cmd_result,
                                &format!(
                                    "{{\"reloaded\":false,\"error\":{}}}",
                                    serde_json::json!(format!(
                                        "WireSock encerrou no reload (código {}): {tail}",
                                        st.code().unwrap_or(-1)
                                    ))
                                ),
                            );
                            child = new_child;
                            tunnel_gone = true;
                            break;
                        } else {
                            let npid = new_child.id();
                            child = new_child;
                            write_atomic(
                                &cmd_result,
                                &format!("{{\"reloaded\":true,\"pid\":{npid}}}"),
                            );
                        }
                    }
                    Err(e) => {
                        write_atomic(
                            &cmd_result,
                            &format!("{{\"reloaded\":false,\"error\":{}}}", serde_json::json!(e)),
                        );
                        tunnel_gone = true;
                        break;
                    }
                }
            }
        }

        if let Ok(Some(_)) = child.try_wait() {
            tunnel_gone = true;
            break;
        }
    }

    if let Some(h) = gui_handle {
        win32::close_handle(h);
    }

    if tunnel_gone {
        let _ = win32::flush_dns_cache();
        return;
    }

    let _ = child.kill();
    let _ = child.wait();
    stop_own_wiresock_orphans(&cfg_path);
    let _ = win32::flush_dns_cache();
    let stopped_ok = !win32::is_pid_running(child.id());
    write_atomic(
        &stop_result,
        if stopped_ok {
            "{\"stopped\":true}"
        } else {
            "{\"stopped\":false}"
        },
    );
    let _ = fs::remove_file(&stop_flag);
}

fn read_log_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes as u64);
    let _ = f.seek(SeekFrom::Start(start));
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

pub fn parse_direct_running(detail: &str) -> Option<(u32, Option<u32>)> {
    let idx = detail.find("DIRECT_RUNNING:")?;
    let rest = &detail[idx + "DIRECT_RUNNING:".len()..];
    let mut ws_pid = None;
    let mut sup_pid = None;
    for part in rest.split_whitespace() {
        if let Some(v) = part.strip_prefix("pid=") {
            ws_pid = v.parse().ok();
        } else if let Some(v) = part.strip_prefix("supervisor=") {
            sup_pid = v.parse().ok();
        }
    }
    Some((ws_pid?, sup_pid))
}

fn classify_activation_error(detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("uac")
        || lower.contains("1223")
        || lower.contains("access denied")
        || lower.contains("acesso negado")
    {
        return "O Windows não autorizou a ativação do WireSock. Aceite o UAC e tente novamente."
            .to_string();
    }
    if lower.contains("driver") || lower.contains("ndiswg") || lower.contains("ndisrd") {
        return format!(
            "Componente de rede do WireSock indisponível (tente reiniciar o PC ou reparar o WireSock): {detail}"
        );
    }
    if lower.contains("direct_exited") {
        return format!("O WireSock encerrou durante a ativação: {detail}");
    }
    format!("Falha ao iniciar o WireSock: {detail}")
}

/// Entry point for elevated `--restore-network` mode (zero PowerShell wrapper!).
pub fn run_restore_network_mode(args: &[String]) {
    let Some(res_s) = get_arg_value(args, "--result") else {
        return;
    };
    let result_path = PathBuf::from(res_s);

    let running = win32::enumerate_processes_by_name("wiresock-client.exe");
    if !running.is_empty() {
        write_atomic(
            &result_path,
            "{\"ok\":false,\"msg\":\"Há um wiresock-client.exe ativo; lock preservado.\"}",
        );
        return;
    }

    let mut lock_reset = false;
    if let Some(ws) = detect_wiresock_sdk() {
        let mut cmd = Command::new(&ws.executable);
        cmd.arg("reset-network-lock");
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        if let Ok(st) = cmd.status() {
            lock_reset = st.success();
        }
    }

    // Clear orphan ProTUN/WireSock/WireGuard routes safely
    let mut routes_cleared = false;
    #[cfg(windows)]
    {
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'ProTUN|WireSock|WireGuard' } | ForEach-Object { netsh.exe interface ipv4 delete route 0.0.0.0/0 $_.Name | Out-Null; netsh.exe interface ipv6 delete route ::/0 $_.Name | Out-Null }",
        ]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        if let Ok(st) = cmd.status() {
            routes_cleared = st.success();
        }
    }

    let dns_flushed = win32::flush_dns_cache();
    let payload = serde_json::json!({
        "ok": true,
        "lockReset": lock_reset,
        "routesCleared": routes_cleared,
        "dnsFlushed": dns_flushed
    });
    write_atomic(&result_path, &payload.to_string());
}

pub fn restore_network(logger: &AppLogger) -> Result<String, String> {
    let result_path = std::env::temp_dir().join(format!(
        "golive-rustcord-restore-{}.json",
        std::process::id()
    ));
    let _ = fs::remove_file(&result_path);
    let self_exe = std::env::current_exe()
        .map_err(|e| format!("Falha ao localizar executável atual: {e}"))?;

    if win32::is_process_elevated() {
        run_restore_network_mode(&[
            "--restore-network".into(),
            "--result".into(),
            result_path.to_string_lossy().to_string(),
        ]);
    } else {
        let args = format!("--restore-network --result \"{}\"", result_path.display());
        match win32::shell_execute_runas(&self_exe, &args) {
            Ok(h_opt) => {
                if let Some(h) = h_opt {
                    let _ = win32::wait_any_handle(&[h], 20_000);
                    win32::close_handle(h);
                }
            }
            Err(1223) => return Err("Restauração cancelada no UAC.".into()),
            Err(code) => return Err(format!("Falha ao elevar restauração (erro {code}).")),
        }
    }

    let summary = fs::read_to_string(&result_path).unwrap_or_default();
    let _ = fs::remove_file(&result_path);
    logger.info("restore", format!("Resultado da restauração: {summary}"));
    if summary.contains("\"ok\":true") {
        Ok("Rede restaurada (lock resetado, rotas órfãs limpas e DNS atualizado).".to_string())
    } else if !summary.is_empty() {
        Ok(format!("Restauração concluída com avisos: {summary}"))
    } else {
        Err("Restauração não retornou resultado.".into())
    }
}

pub fn download_and_install_wiresock(logger: &AppLogger) -> Result<String, String> {
    #[cfg(windows)]
    {
        let temp_dir = std::env::temp_dir().join("golive-rustcord-ws-setup");
        let _ = fs::create_dir_all(&temp_dir);
        let installer = temp_dir.join("wiresock-sdk.exe");
        let _ = fs::remove_file(&installer);

        logger.info("wiresock", "Baixando instalador oficial WireSock SDK 3.8.2.1...");
        let mut dl = Command::new("curl.exe");
        dl.args([
            "-fsSL",
            "--max-time",
            "120",
            "-o",
            &installer.to_string_lossy(),
            WIRESOCK_DOWNLOAD_URL_X64,
        ]);
        dl.creation_flags(CREATE_NO_WINDOW);
        let out = dl
            .output()
            .map_err(|e| format!("Falha ao executar curl.exe: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Falha ao baixar WireSock oficial: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        let got_hash = file_sha256_hex(&installer)?;
        if !got_hash.eq_ignore_ascii_case(WIRESOCK_SHA256_X64) {
            let _ = fs::remove_file(&installer);
            return Err(format!(
                "SHA-256 do instalador WireSock inválido (esperado {WIRESOCK_SHA256_X64}, obtido {got_hash})."
            ));
        }
        logger.info("wiresock", "SHA-256 validado. Executando instalador silencioso...");

        match win32::shell_execute_runas(&installer, "/quiet /norestart") {
            Ok(Some(h)) => {
                let _ = win32::wait_any_handle(&[h], 180_000);
                win32::close_handle(h);
            }
            Ok(None) => {}
            Err(1223) => {
                let _ = fs::remove_dir_all(&temp_dir);
                return Err("Instalação do WireSock cancelada no UAC.".into());
            }
            Err(code) => {
                let _ = fs::remove_dir_all(&temp_dir);
                return Err(format!("Falha ao iniciar instalador (erro {code})."));
            }
        }
        let _ = fs::remove_dir_all(&temp_dir);

        if detect_wiresock_sdk().is_some() {
            Ok("WireSock SDK 3.8.2.1 instalado com sucesso!".to_string())
        } else {
            Ok("Instalador executado. Se ainda não aparecer, reinicie o PC e clique em Atualizar.".to_string())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = logger;
        Err("Disponível apenas no Windows.".to_string())
    }
}

fn file_sha256_hex(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("Falha ao abrir arquivo: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Erro de leitura: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let d = hasher.finalize();
    Ok(d.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_config_arg_strictly() {
        let own = r#""C:\Program Files\WireSock Secure Connect\sdk\wiresock-client.exe" run -config "C:\Users\u\AppData\Local\GoLiveBypass-RustCord\wiresock-rustcord.conf" -log-level info -network-lock disabled"#;
        assert_eq!(
            parse_wiresock_config_arg(own),
            Some(r"c:\users\u\appdata\local\golivebypass-rustcord\wiresock-rustcord.conf".to_string())
        );
        assert!(parse_wiresock_config_arg(r#"wiresock-client.exe -config="a.conf""#).is_none());
        assert!(parse_wiresock_config_arg(r#"wiresock-client.exe -config "a\"b.conf""#).is_none());
    }

    #[test]
    fn parses_direct_running_output() {
        assert_eq!(
            parse_direct_running("DIRECT_RUNNING: pid=12345 supervisor=678"),
            Some((12345, Some(678)))
        );
    }

    #[test]
    fn compares_versions() {
        assert_eq!(parse_version("3.8.2.1"), Some((3, 8, 2, 1)));
        assert!(parse_version("3.8.2.1").unwrap() >= MIN_WIRESOCK_VERSION);
        assert!(parse_version("3.4.8.1").unwrap() < MIN_WIRESOCK_VERSION);
    }

    #[test]
    fn classifies_wiresock_runtime_lines() {
        let tmp = std::env::temp_dir().join(format!("ws-tail-test-{}.log", std::process::id()));
        let mut t = WireSockLogTailer::new(tmp.clone());
        t.classify_line("INFO Handshake for peer did not complete after 5 seconds");
        assert!(!t.handshake_failed);
        t.classify_line("WARN Handshake timeout for peer");
        assert!(t.handshake_failed);
        t.classify_line("INFO Handshake completed successfully");
        assert!(t.handshake_confirmed);
        assert!(!t.handshake_failed);
        let _ = fs::remove_file(&tmp);
    }
}
