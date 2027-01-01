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

pub const WIRESOCK_FALLBACK_VERSION: (u32, u32, u32, u32) = (3, 10, 1, 0);
pub const WIRESOCK_FALLBACK_LABEL: &str = "3.10.1";
pub const WIRESOCK_DOWNLOAD_URL_X64: &str = "https://wiresock.net/_api/download-release.php?product=wiresock-secure-connect-sdk&platform=x64&version=3.10.1.0&channel=winget";
pub const WIRESOCK_SHA256_X64: &str =
    "24544fc90e7518bdc42d80a50764f726093bc1d215df9b99a42d014d97a88432";
pub const WIRESOCK_FALLBACK_SILENT: &str = "/S /NCRC";
pub const CONNECT_CANCELLED_ERR: &str = "__CONNECT_CANCELLED__";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireSockReleaseInfo {
    pub version: (u32, u32, u32, u32),
    pub version_label: String,
    pub url: String,
    pub sha256: String,
    pub silent_switches: String,
}

impl WireSockReleaseInfo {
    pub fn fallback() -> Self {
        Self {
            version: WIRESOCK_FALLBACK_VERSION,
            version_label: WIRESOCK_FALLBACK_LABEL.to_string(),
            url: WIRESOCK_DOWNLOAD_URL_X64.to_string(),
            sha256: WIRESOCK_SHA256_X64.to_string(),
            silent_switches: WIRESOCK_FALLBACK_SILENT.to_string(),
        }
    }
}

pub fn parse_flexible_version(raw: &str) -> Option<(u32, u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches('v');
    if trimmed.is_empty() {
        return None;
    }
    let mut nums = [0u32; 4];
    let mut count = 0usize;
    for part in trimmed.split('.') {
        if count >= 4 {
            return None;
        }
        nums[count] = part.parse::<u32>().ok()?;
        count += 1;
    }
    if count < 2 {
        return None;
    }
    Some((nums[0], nums[1], nums[2], nums[3]))
}

/// Extracts the x64 WireSock installer URL, SHA-256, version, and silent switches
/// from an official Microsoft `winget-pkgs` installer YAML manifest.
pub fn parse_winget_wiresock_yaml(yaml: &str) -> Option<WireSockReleaseInfo> {
    let mut pkg_version = String::new();
    let mut silent_switches = String::new();
    let mut in_switches = false;
    let mut in_installers = false;
    let mut in_x64 = false;
    let mut url = String::new();
    let mut sha256 = String::new();

    for raw_line in yaml.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if indent == 0 && !trimmed.starts_with("- ") {
            in_switches = trimmed.starts_with("InstallerSwitches:");
            in_installers = trimmed.starts_with("Installers:");
            in_x64 = false;
            if let Some(v) = trimmed.strip_prefix("PackageVersion:") {
                pkg_version = v.trim().trim_matches('"').trim_matches('\'').to_string();
            }
            continue;
        }

        if in_switches {
            if let Some(v) = trimmed.strip_prefix("Silent:") {
                silent_switches = v.trim().trim_matches('"').trim_matches('\'').to_string();
            }
            continue;
        }

        if in_installers {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                if let Some(arch) = rest.trim().strip_prefix("Architecture:") {
                    in_x64 = arch.trim().eq_ignore_ascii_case("x64");
                } else {
                    in_x64 = false;
                }
                continue;
            }
            if let Some(arch) = trimmed.strip_prefix("Architecture:") {
                in_x64 = arch.trim().eq_ignore_ascii_case("x64");
                continue;
            }
            if in_x64 {
                if let Some(v) = trimmed.strip_prefix("InstallerUrl:") {
                    url = v.trim().trim_matches('"').trim_matches('\'').to_string();
                } else if let Some(v) = trimmed.strip_prefix("InstallerSha256:") {
                    sha256 = v
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_ascii_lowercase();
                }
            }
        }
    }

    if !url.starts_with("https://wiresock.net/") {
        return None;
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let url_ver = url.split('?').nth(1).and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("version="))
            .and_then(parse_flexible_version)
    });
    let version = url_ver.or_else(|| parse_flexible_version(&pkg_version))?;
    let version_label = if !pkg_version.is_empty() {
        pkg_version
    } else if version.3 == 0 {
        format!("{}.{}.{}", version.0, version.1, version.2)
    } else {
        format_version(version)
    };
    if silent_switches.is_empty() || !is_safe_silent_switches(&silent_switches) {
        silent_switches = WIRESOCK_FALLBACK_SILENT.to_string();
    }

    Some(WireSockReleaseInfo {
        version,
        version_label,
        url,
        sha256,
        silent_switches,
    })
}

fn is_safe_silent_switches(raw: &str) -> bool {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 4 {
        return false;
    }
    tokens.iter().all(|tok| {
        (tok.starts_with('/') || tok.starts_with('-'))
            && tok.len() >= 2
            && tok.len() <= 24
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
    })
}

/// Fetches the latest official WireSock SDK release from Microsoft's `winget-pkgs` repo via WinHTTP.
pub fn fetch_latest_wiresock_release(
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<WireSockReleaseInfo, String> {
    #[cfg(windows)]
    {
        const LIST_URL: &str = "https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/n/NTKERNEL/WireSockVPNClientCLI";
        let mut list_body = Vec::new();
        crate::updater::https_get_stream_with_hosts(
            LIST_URL,
            &["api.github.com"],
            cancel,
            10,
            |_, _| {},
            |chunk| {
                if list_body.len() + chunk.len() > 256 * 1024 {
                    return Err("Lista de versões WireSock excedeu o limite.".into());
                }
                list_body.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        let entries: Vec<serde_json::Value> = serde_json::from_slice(&list_body)
            .map_err(|e| format!("Falha ao ler lista de versões WireSock: {e}"))?;
        let best = entries
            .iter()
            .filter(|e| e.get("type").and_then(|t| t.as_str()) == Some("dir"))
            .filter_map(|e| {
                let name = e.get("name").and_then(|n| n.as_str())?;
                let ver = parse_flexible_version(name)?;
                Some((ver, name.to_string()))
            })
            .max_by_key(|(v, _)| *v)
            .ok_or_else(|| "Nenhuma versão WireSock encontrada no winget-pkgs.".to_string())?;

        let yaml_url = format!(
            "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/n/NTKERNEL/WireSockVPNClientCLI/{}/NTKERNEL.WireSockVPNClientCLI.installer.yaml",
            best.1
        );
        let mut yaml_body = Vec::new();
        crate::updater::https_get_stream_with_hosts(
            &yaml_url,
            &["raw.githubusercontent.com"],
            cancel,
            10,
            |_, _| {},
            |chunk| {
                if yaml_body.len() + chunk.len() > 64 * 1024 {
                    return Err("Manifesto WireSock excedeu o limite.".into());
                }
                yaml_body.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        let yaml_text = String::from_utf8(yaml_body)
            .map_err(|_| "Manifesto WireSock não é UTF-8 válido.".to_string())?;
        parse_winget_wiresock_yaml(&yaml_text)
            .ok_or_else(|| "Manifesto oficial WireSock inválido.".to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = cancel;
        Err("Disponível apenas no Windows.".into())
    }
}

pub fn resolve_latest_wiresock_or_fallback(
    cancel: &std::sync::atomic::AtomicBool,
    logger: Option<&AppLogger>,
) -> WireSockReleaseInfo {
    match fetch_latest_wiresock_release(cancel) {
        Ok(info) => {
            if let Some(l) = logger {
                l.info(
                    "wiresock",
                    format!("Última versão oficial do WireSock SDK: v{}", info.version_label),
                );
            }
            info
        }
        Err(e) => {
            let fb = WireSockReleaseInfo::fallback();
            if let Some(l) = logger {
                l.warn(
                    "wiresock",
                    format!(
                        "Não foi possível consultar o winget-pkgs ({e}); usando v{} oficial.",
                        fb.version_label
                    ),
                );
            }
            fb
        }
    }
}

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
    let procs = win32::enumerate_processes_by_name("wiresock-client.exe");
    inspect_wiresock_ownership_with_procs(own_config_path, known_own_pid, &procs)
}

pub fn inspect_wiresock_ownership_with_procs(
    own_config_path: &Path,
    known_own_pid: Option<u32>,
    ws_procs: &[(u32, Option<PathBuf>)],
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

    let unknown_pids: Vec<u32> = ws_procs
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

    let own_svc_active = matches!(
        win32::query_service_status_fast(win32::TUNNEL_SERVICE_NAME),
        ServiceQueryResult::Running { .. } | ServiceQueryResult::Other { .. }
    );

    // Inspect unknown wiresock-client.exe command lines via native ntdll API FIRST even in Standby.
    if !unknown_pids.is_empty() && !any_service_active {
        for pid in unknown_pids {
            if let Some(cmd) = win32::query_process_command_line(pid) {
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
            } else if own_svc_active {
                own_found = true;
            } else {
                external_notes.push(format!("wiresock-client.exe PID {pid} (instância externa)"));
            }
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
                || lower.contains("handshake response received")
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
            || lower.contains("driver is not available")
            || lower.contains("failed to run wiresock")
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
    pub paused: bool,
    pub standby_since: Option<Instant>,
    pub via_service: bool,
}

impl ActiveTunnelHandle {
    pub fn is_supervisor_alive(&self) -> bool {
        if self.via_service {
            return win32::is_service_running_fast(win32::TUNNEL_SERVICE_NAME);
        }
        self.supervisor_pid
            .map(win32::is_pid_running)
            .unwrap_or(false)
    }

    /// Stops the tunnel (and supervisor) cleanly without prompting for permission again.
    pub fn stop(&self, logger: &AppLogger) -> Result<(), String> {
        let stop_result = self.stop_flag_path.with_file_name("wiresock-stop.flag.result");
        let _ = fs::remove_file(&stop_result);
        write_atomic(&self.stop_flag_path, "stop");
        if !self.stop_flag_path.exists() {
            if self.via_service && win32::stop_tunnel_service() {
                logger.info("wiresock", "Serviço sob demanda parado diretamente.");
                self.cleanup_files();
                return Ok(());
            }
            return Err("Falha ao gravar sinal de parada do supervisor.".to_string());
        }

        let started_wait = Instant::now();
        let deadline = started_wait + Duration::from_secs(10);
        let mut svc_stop_sent = false;
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&stop_result) {
                if raw.contains("\"stopped\":true") {
                    if self.via_service {
                        let svc_wait = Instant::now();
                        while svc_wait.elapsed() < Duration::from_millis(600)
                            && win32::is_service_running_fast(win32::TUNNEL_SERVICE_NAME)
                        {
                            std::thread::sleep(Duration::from_millis(30));
                        }
                    }
                    logger.info("wiresock", "Túnel parado pelo supervisor Rust (sem pedir permissão).");
                    self.cleanup_files();
                    return Ok(());
                } else if !raw.trim().is_empty() {
                    logger.warn("wiresock", format!("Supervisor reportou parada parcial: {raw}"));
                    self.cleanup_files();
                    return Err(format!("Parada incompleta do WireSock: {raw}"));
                }
            }
            if !self.is_supervisor_alive() {
                if self.paused {
                    logger.info("wiresock", "Supervisor em standby encerrado.");
                } else {
                    logger.info("wiresock", "Processo wiresock-client.exe encerrado.");
                }
                self.cleanup_files();
                return Ok(());
            }
            if !self.via_service && !self.paused && !win32::is_pid_running(self.wiresock_pid) {
                logger.info("wiresock", "Processo wiresock-client.exe encerrado.");
                self.cleanup_files();
                return Ok(());
            }
            if self.via_service && !svc_stop_sent && started_wait.elapsed() >= Duration::from_millis(2000) {
                svc_stop_sent = true;
                if win32::stop_tunnel_service() {
                    logger.info("wiresock", "Serviço sob demanda encerrado.");
                    self.cleanup_files();
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        Err("Tempo esgotado aguardando o supervisor encerrar o WireSock.".to_string())
    }

    /// Pauses `wiresock-client.exe` while keeping the elevated supervisor alive in 0%-CPU standby.
    /// Allows instant resume without asking for permission again if the ISP freezes the stream later.
    pub fn pause(&mut self, logger: &AppLogger) -> Result<(), String> {
        if !self.is_supervisor_alive() {
            return Err("Supervisor elevado não está mais ativo.".into());
        }
        let cmd_result = self.cmd_flag_path.with_file_name("wiresock-cmd.flag.result");
        let _ = fs::remove_file(&cmd_result);
        write_atomic(&self.cmd_flag_path, "pause");

        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&cmd_result) {
                let _ = fs::remove_file(&cmd_result);
                if raw.contains("\"paused\":true") {
                    self.paused = true;
                    self.wiresock_pid = 0;
                    self.standby_since = Some(Instant::now());
                    logger.info(
                        "wiresock",
                        "Modo adaptativo: WireSock pausado em standby (ping direto restaurado; supervisor pronto sem nova permissão).",
                    );
                    return Ok(());
                }
                return Err(format!("Falha ao pausar túnel: {raw}"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("Tempo esgotado aguardando standby do supervisor.".to_string())
    }

    /// Resumes `wiresock-client.exe` from standby using the already-elevated supervisor (no prompt).
    pub fn resume(
        &mut self,
        logger: &AppLogger,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<u32, String> {
        if !self.is_supervisor_alive() {
            return Err("Supervisor elevado não está mais ativo.".into());
        }
        let cmd_result = self.cmd_flag_path.with_file_name("wiresock-cmd.flag.result");
        let _ = fs::remove_file(&cmd_result);
        write_atomic(&self.cmd_flag_path, "resume");

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
                write_atomic(&self.stop_flag_path, "stop");
                return Err(CONNECT_CANCELLED_ERR.to_string());
            }
            if let Ok(raw) = fs::read_to_string(&cmd_result) {
                let _ = fs::remove_file(&cmd_result);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if v.get("resumed").and_then(|x| x.as_bool()) == Some(true) {
                        let new_pid = v.get("pid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                        if new_pid > 0 {
                            self.paused = false;
                            self.wiresock_pid = new_pid;
                            self.started_at = Instant::now();
                            self.standby_since = None;
                            logger.info(
                                "wiresock",
                                format!("Túnel religado pelo supervisor em standby sem nova permissão (PID={new_pid})."),
                            );
                            return Ok(new_pid);
                        }
                    }
                    let err = v
                        .get("error")
                        .and_then(|x| x.as_str())
                        .unwrap_or("falha desconhecida ao religar");
                    return Err(err.to_string());
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("Tempo esgotado aguardando religamento sem nova permissão.".to_string())
    }

    /// Hot-reloads the WireSock config through the already-elevated supervisor (no prompt).
    pub fn reload_config(
        &mut self,
        logger: &AppLogger,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<u32, String> {
        if !self.is_supervisor_alive() {
            return Err("Supervisor elevado não está mais ativo.".into());
        }
        let cmd_result = self.cmd_flag_path.with_file_name("wiresock-cmd.flag.result");
        let _ = fs::remove_file(&cmd_result);
        write_atomic(&self.cmd_flag_path, "reload");

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
                write_atomic(&self.stop_flag_path, "stop");
                return Err(CONNECT_CANCELLED_ERR.to_string());
            }
            if let Ok(raw) = fs::read_to_string(&cmd_result) {
                let _ = fs::remove_file(&cmd_result);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if v.get("reloaded").and_then(|x| x.as_bool()) == Some(true) {
                        let new_pid = v.get("pid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                        if new_pid > 0 {
                            self.paused = false;
                            self.standby_since = None;
                            self.wiresock_pid = new_pid;
                            self.started_at = Instant::now();
                            logger.info(
                                "wiresock",
                                format!("Rota recarregada pelo supervisor Rust sem nova permissão (PID={new_pid})."),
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
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("Tempo esgotado aguardando recarregamento sem nova permissão.".to_string())
    }

    pub fn is_alive(&self) -> bool {
        if self.via_service {
            // Avoids ERROR_ACCESS_DENIED -> CreateToolhelp32Snapshot kernel lock every 500ms!
            win32::is_service_running_fast(win32::TUNNEL_SERVICE_NAME)
        } else if self.paused {
            self.is_supervisor_alive()
        } else {
            win32::is_pid_running(self.wiresock_pid)
        }
    }

    fn cleanup_files(&self) {
        let _ = fs::remove_file(&self.stop_flag_path);
        let _ = fs::remove_file(self.stop_flag_path.with_file_name("wiresock-stop.flag.result"));
        let _ = fs::remove_file(&self.cmd_flag_path);
        let _ = fs::remove_file(self.cmd_flag_path.with_file_name("wiresock-cmd.flag.result"));
    }
}

/// Sweeps any leaked `%TEMP%\golive-rustcord-*` activation directories from earlier runs.
pub fn cleanup_stale_temp_dirs() {
    let temp = std::env::temp_dir();
    if let Ok(entries) = fs::read_dir(temp) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("golive-rustcord-")
                && name != "golive-rustcord-ws-setup"
                && entry.path().is_dir()
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Launches `GoLiveRustCord.exe --supervisor ...` via the on-demand service (zero admin prompt)
/// or elevated fallback. Checks `cancel` frequently so clicking the Orb cancels immediately.
pub fn start_wiresock_supervised(
    ws_exe: &Path,
    config_path: &Path,
    stop_flag: &Path,
    cmd_flag: &Path,
    runtime_log: &Path,
    logger: &AppLogger,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<ActiveTunnelHandle, String> {
    let mut ownership = inspect_wiresock_ownership(config_path, None);
    if ownership.active && !ownership.owned {
        // Brief retry in case our own SYSTEM wiresock-client.exe from a just-stopped session is still exiting.
        std::thread::sleep(Duration::from_millis(300));
        ownership = inspect_wiresock_ownership(config_path, None);
    }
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
        "Iniciando supervisor Rust elevado (trocas de rota e failover não pedem permissão).",
    );

    let svc_args: Vec<String> = vec![
        "--supervisor".into(),
        "--ws-exe".into(),
        ws_exe.to_string_lossy().to_string(),
        "--config".into(),
        config_path.to_string_lossy().to_string(),
        "--result".into(),
        result_path.to_string_lossy().to_string(),
        "--stop-flag".into(),
        stop_flag.to_string_lossy().to_string(),
        "--cmd-flag".into(),
        cmd_flag.to_string_lossy().to_string(),
        "--runtime-log".into(),
        runtime_log.to_string_lossy().to_string(),
        "--gui-pid".into(),
        gui_pid.to_string(),
    ];

    let mut started_via_service = false;
    let sup_proc_handle = if win32::is_process_elevated() {
        let mut cmd = Command::new(&self_exe);
        cmd.args(&svc_args);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .map_err(|e| format!("Falha ao iniciar supervisor Rust: {e}"))?;
        None
    } else if win32::is_tunnel_service_installed() {
        match win32::start_tunnel_service(&svc_args) {
            Ok(()) => {
                logger.info(
                    "wiresock",
                    "Iniciando túnel pelo serviço sob demanda (sem pedir permissão de administrador).",
                );
                started_via_service = true;
                None
            }
            Err(e) => {
                logger.warn(
                    "wiresock",
                    format!("Serviço sob demanda indisponível ({e}); usando solicitação de permissão do Windows."),
                );
                match win32::shell_execute_runas(&self_exe, &args) {
                    Ok(h) => h,
                    Err(1223) => {
                        let _ = fs::remove_dir_all(&temp_dir);
                        return Err(
                            "Permissão de administrador cancelada. Aceite a janela do Windows para iniciar o túnel."
                                .to_string(),
                        );
                    }
                    Err(code) => {
                        let _ = fs::remove_dir_all(&temp_dir);
                        return Err(format!("Falha ao solicitar elevação do Windows (erro {code})."));
                    }
                }
            }
        }
    } else {
        match win32::shell_execute_runas(&self_exe, &args) {
            Ok(h) => h,
            Err(1223) => {
                let _ = fs::remove_dir_all(&temp_dir);
                return Err(
                    "Permissão de administrador cancelada. Aceite a janela do Windows para iniciar o túnel."
                        .to_string(),
                );
            }
            Err(code) => {
                let _ = fs::remove_dir_all(&temp_dir);
                return Err(format!("Falha ao solicitar elevação do Windows (erro {code})."));
            }
        }
    };
    let _ = started_via_service;

    // Wait up to 30s for supervisor result (checking cancel every 50 ms for instant abort!)
    let deadline = Instant::now() + Duration::from_secs(30);
    let payload = loop {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            write_atomic(stop_flag, "stop");
            if started_via_service {
                let _ = win32::stop_tunnel_service();
            }
            if let Some(h) = sup_proc_handle {
                win32::close_handle(h);
            }
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(CONNECT_CANCELLED_ERR.to_string());
        }
        if let Ok(txt) = fs::read_to_string(&result_path)
            && txt.contains('\n')
            && !txt.trim().is_empty()
        {
            break txt;
        }
        if let Some(h) = sup_proc_handle
            && win32::is_handle_signaled(h)
        {
            win32::close_handle(h);
            let _ = fs::remove_dir_all(&temp_dir);
            return Err("Supervisor encerrou antes de gravar o resultado.".into());
        }
        if Instant::now() >= deadline {
            if let Some(h) = sup_proc_handle {
                win32::close_handle(h);
            }
            let _ = fs::remove_dir_all(&temp_dir);
            return Err("Tempo esgotado aguardando o supervisor WireSock.".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    if let Some(h) = sup_proc_handle {
        win32::close_handle(h);
    }
    // `temp_dir` is only needed while reading `activate-result.txt` — clean immediately so it never leaks!
    let _ = fs::remove_dir_all(&temp_dir);

    let (code_str, detail) = payload.split_once('\n').unwrap_or((payload.trim(), ""));
    if code_str.trim() != "0" {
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
        paused: false,
        standby_since: None,
        via_service: started_via_service,
    })
}

fn get_arg_value(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos + 1).cloned()
}

fn write_atomic(path: &Path, content: &str) {
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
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
    let pids = win32::enumerate_processes_by_name("wiresock-client.exe");
    if pids.is_empty() {
        return;
    }
    let own_norm = own_cfg
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    for (pid, _) in pids {
        if let Some(cmd) = win32::query_process_command_line(pid) {
            if parse_wiresock_config_arg(&cmd).as_deref() == Some(own_norm.as_str()) {
                let _ = win32::terminate_pid_and_wait(pid, 3000);
            }
        }
    }
}

/// Entry point for elevated `--supervisor` mode (runs in pure Rust, zero PowerShell!).
pub fn run_supervisor_mode(args: &[String]) {
    run_supervisor_inner(args, None);
}

fn strip_extended_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    raw.strip_prefix(r"\\?\")
        .unwrap_or(&raw)
        .to_ascii_lowercase()
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_forbidden_system_dir(path: &Path) -> bool {
    let norm = strip_extended_prefix(path);
    let mut bad_roots: Vec<String> = vec![
        r"c:\windows\".to_string(),
        r"c:\program files\".to_string(),
        r"c:\program files (x86)\".to_string(),
        r"c:\programdata\".to_string(),
    ];
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
    ] {
        if let Ok(v) = std::env::var(var) {
            let mut b = v.replace('/', "\\").to_ascii_lowercase();
            while b.ends_with('\\') {
                b.pop();
            }
            if !b.is_empty() {
                bad_roots.push(format!("{b}\\"));
            }
        }
    }
    for bad in bad_roots {
        if norm.starts_with(&bad) || norm == bad.trim_end_matches('\\') {
            return true;
        }
    }
    false
}

fn is_allowed_wiresock_exe(ws_exe: &Path) -> bool {
    if has_parent_dir_component(ws_exe) || win32::has_reparse_point_in_ancestors(ws_exe) {
        return false;
    }
    let fname = ws_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !fname.eq_ignore_ascii_case("wiresock-client.exe") {
        return false;
    }
    let resolved = fs::canonicalize(ws_exe).unwrap_or_else(|_| ws_exe.to_path_buf());
    let norm = strip_extended_prefix(&resolved);
    let mut allowed_roots = vec![
        r"c:\program files\wiresock secure connect\".to_string(),
        r"c:\program files\wiresock vpn client\".to_string(),
        r"c:\program files (x86)\wiresock secure connect\".to_string(),
        r"c:\program files (x86)\wiresock vpn client\".to_string(),
    ];
    for var in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(base) = std::env::var(var) {
            let b = base.replace('/', "\\").to_ascii_lowercase();
            let b = b.trim_end_matches('\\');
            allowed_roots.push(format!("{b}\\wiresock secure connect\\"));
            allowed_roots.push(format!("{b}\\wiresock vpn client\\"));
        }
    }
    allowed_roots.iter().any(|r| norm.starts_with(r))
}

fn is_valid_caller_golive(gui_pid: u32) -> bool {
    if gui_pid == 0 {
        return false;
    }
    win32::query_process_image_path(gui_pid)
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("GoLiveRustCord.exe"))
}

fn is_safe_activate_result_path(result_path: &Path) -> bool {
    if has_parent_dir_component(result_path)
        || is_forbidden_system_dir(result_path)
        || win32::has_reparse_point_in_ancestors(result_path)
    {
        return false;
    }
    let fname_ok = result_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("activate-result.txt"));
    let parent_ok = result_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().starts_with("golive-rustcord-"));
    fname_ok && parent_ok
}

/// Validates arguments passed to the privileged on-demand Windows Service.
pub fn validate_service_paths(
    ws_exe: &Path,
    cfg_path: Option<&Path>,
    check_paths: &[&Path],
    gui_pid: u32,
) -> Result<(), String> {
    if !is_allowed_wiresock_exe(ws_exe) {
        return Err("Executável WireSock inválido ou fora de Program Files.".into());
    }
    for p in check_paths {
        if has_parent_dir_component(p) {
            return Err(format!("Caminho com traversal (..) recusado: {}", p.display()));
        }
        if win32::has_reparse_point_in_ancestors(p) {
            return Err(format!("Caminho symlink/reparse recusado: {}", p.display()));
        }
        if is_forbidden_system_dir(p) {
            return Err(format!("Caminho em diretório do sistema recusado: {}", p.display()));
        }
    }
    if let Some(cfg) = cfg_path {
        let is_conf = cfg
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("conf"));
        if !is_conf {
            return Err("Arquivo de configuração precisa ter extensão .conf.".into());
        }
        validate_supervisor_config(cfg)?;
    }
    if gui_pid != 0 && !is_valid_caller_golive(gui_pid) {
        return Err("Processo solicitante não é o GoLiveRustCord.exe.".into());
    }
    Ok(())
}

fn validate_restore_result_path(result_path: &Path) -> Result<(), String> {
    if has_parent_dir_component(result_path)
        || win32::has_reparse_point_in_ancestors(result_path)
        || is_forbidden_system_dir(result_path)
    {
        return Err("Caminho de resultado inválido para restauração.".into());
    }
    let fname_ok = result_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            let l = n.to_ascii_lowercase();
            l.starts_with("golive-rustcord-restore-") && l.ends_with(".json")
        });
    if !fname_ok {
        return Err("Nome de arquivo inválido para resultado de restauração.".into());
    }
    Ok(())
}

fn log_slice_has_handshake(log_path: &Path, start_offset: u64) -> bool {
    let Ok(mut f) = fs::File::open(log_path) else {
        return false;
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let effective_offset = if len < start_offset { 0 } else { start_offset };
    if len <= effective_offset {
        return false;
    }
    let _ = f.seek(SeekFrom::Start(effective_offset));
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return false;
    }
    let txt = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    txt.contains("handshake response received") || txt.contains("handshake completed")
}

/// Runs inside the elevated SYSTEM supervisor so even an elevated `rustcord.exe` renamed
/// during an in-place auto-update gets appended to `#@ws:AllowedApps` automatically.
fn augment_supervisor_config_for_live_rustcord(cfg_path: &Path) {
    if win32::is_reparse_point(cfg_path) {
        return;
    }
    let live_paths: Vec<PathBuf> = win32::enumerate_processes_by_name("rustcord.exe")
        .into_iter()
        .filter_map(|(_, p)| p)
        .collect();
    if live_paths.is_empty() {
        return;
    }
    let Ok(raw) = fs::read_to_string(cfg_path) else {
        return;
    };
    if let Some(updated) = crate::wg_sanitize::augment_config_allowed_apps(&raw, &live_paths) {
        write_atomic(cfg_path, &updated);
    }
}

fn run_supervisor_inner(
    args: &[String],
    ext_stop: Option<&std::sync::atomic::AtomicBool>,
) {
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
    augment_supervisor_config_for_live_rustcord(&cfg_path);

    // Honor a cancel request that arrived while the service/elevation was still starting!
    if stop_flag.exists()
        || ext_stop.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
    {
        return;
    }

    stop_own_wiresock_orphans(&cfg_path);
    let _ = fs::remove_file(&stop_result);
    let _ = fs::remove_file(&cmd_flag);
    let _ = fs::remove_file(&cmd_result);

    let log_start_offset = fs::metadata(&runtime_log).map(|m| m.len()).unwrap_or(0);
    let mut child: Option<Child> = Some(match spawn_wiresock_child(&ws_exe, &cfg_path, &runtime_log) {
        Ok(c) => c,
        Err(e) => {
            write_atomic(&result_path, &format!("1\nGOLIVE_WIRESOCK_DIRECT_ERROR: {e}"));
            return;
        }
    });

    // Verify startup: return early as soon as WireGuard handshake succeeds (~150-300ms),
    // aborting immediately if stop_flag / ext_stop arrives!
    let start_check = Instant::now();
    let mut aborted_during_start = false;
    while start_check.elapsed() < Duration::from_millis(2000) {
        if stop_flag.exists()
            || ext_stop.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
        {
            aborted_during_start = true;
            break;
        }
        if let Some(ref mut c) = child
            && let Ok(Some(status)) = c.try_wait()
        {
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
        if start_check.elapsed() >= Duration::from_millis(120)
            && log_slice_has_handshake(&runtime_log, log_start_offset)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if aborted_during_start {
        if let Some(mut c) = child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        stop_own_wiresock_orphans(&cfg_path);
        let _ = win32::flush_dns_cache();
        return;
    }

    let gui_handle = win32::open_process_wait_handle(gui_pid);
    // Create dir_watch BEFORE signaling DIRECT_RUNNING so immediate pause/reload/stop commands never sleep 3s.
    let dir_watch = stop_flag.parent().and_then(win32::watch_dir_changes);

    let ws_pid = child.as_ref().map(|c| c.id()).unwrap_or(0);
    let sup_pid = std::process::id();
    write_atomic(
        &result_path,
        &format!("0\nDIRECT_RUNNING: pid={ws_pid} supervisor={sup_pid}"),
    );

    let mut tunnel_gone = false;

    loop {
        if stop_flag.exists()
            || ext_stop.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
        {
            break;
        }
        if let Some(h) = gui_handle
            && win32::is_handle_signaled(h)
        {
            break;
        }
        if let Some(ref mut c) = child
            && let Ok(Some(_)) = c.try_wait()
        {
            child = None;
            tunnel_gone = true;
            break;
        }

        if !cmd_flag.exists() {
            #[cfg(windows)]
            let child_raw: isize = child
                .as_ref()
                .map(|c| std::os::windows::io::AsRawHandle::as_raw_handle(c) as isize)
                .unwrap_or(0);
            #[cfg(not(windows))]
            let child_raw: isize = 0;

            if let Some(dw) = dir_watch {
                let handles = [gui_handle.unwrap_or(0), child_raw, dw];
                let _ = win32::wait_any_handle(&handles, 3000);
                let _ = win32::reset_dir_watch(dw);
                if let Some(h) = gui_handle
                    && win32::is_handle_signaled(h)
                {
                    break;
                }
            } else if gui_handle.is_some() || child_raw != 0 {
                let handles = [gui_handle.unwrap_or(0), child_raw];
                let _ = win32::wait_any_handle(&handles, 500);
                if let Some(h) = gui_handle
                    && win32::is_handle_signaled(h)
                {
                    break;
                }
            } else {
                std::thread::sleep(Duration::from_millis(500));
                if gui_pid != 0 && !win32::is_pid_running(gui_pid) {
                    break;
                }
            }
        }

        if stop_flag.exists()
            || ext_stop.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
        {
            break;
        }

        if cmd_flag.exists() {
            let cmd_text = fs::read_to_string(&cmd_flag).unwrap_or_default();
            let _ = fs::remove_file(&cmd_flag);
            let cmd_trim = cmd_text.trim().to_ascii_lowercase();
            if cmd_trim == "pause" {
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                stop_own_wiresock_orphans(&cfg_path);
                let _ = win32::flush_dns_cache();
                win32::trim_working_set();
                write_atomic(&cmd_result, "{\"paused\":true}");
            } else if cmd_trim == "reload" || cmd_trim == "resume" {
                if let Err(e) = validate_supervisor_config(&cfg_path) {
                    write_atomic(
                        &cmd_result,
                        &format!(
                            "{{\"reloaded\":false,\"resumed\":false,\"error\":{}}}",
                            serde_json::json!(e)
                        ),
                    );
                    continue;
                }
                augment_supervisor_config_for_live_rustcord(&cfg_path);
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                    let _ = win32::flush_dns_cache();
                    std::thread::sleep(Duration::from_millis(120));
                }
                stop_own_wiresock_orphans(&cfg_path);
                let reload_log_off = fs::metadata(&runtime_log).map(|m| m.len()).unwrap_or(0);
                match spawn_wiresock_child(&ws_exe, &cfg_path, &runtime_log) {
                    Ok(mut new_child) => {
                        let check = Instant::now();
                        let mut died = None;
                        let mut stopped_mid_reload = false;
                        while check.elapsed() < Duration::from_millis(1500) {
                            if stop_flag.exists()
                                || ext_stop
                                    .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
                            {
                                stopped_mid_reload = true;
                                break;
                            }
                            if let Ok(Some(st)) = new_child.try_wait() {
                                died = Some(st);
                                break;
                            }
                            if check.elapsed() >= Duration::from_millis(120)
                                && log_slice_has_handshake(&runtime_log, reload_log_off)
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        if stopped_mid_reload {
                            let _ = new_child.kill();
                            let _ = new_child.wait();
                            break;
                        } else if let Some(st) = died {
                            let tail = read_log_tail(&runtime_log, 400);
                            write_atomic(
                                &cmd_result,
                                &format!(
                                    "{{\"reloaded\":false,\"resumed\":false,\"error\":{}}}",
                                    serde_json::json!(format!(
                                        "WireSock encerrou no {cmd_trim} (código {}): {tail}",
                                        st.code().unwrap_or(-1)
                                    ))
                                ),
                            );
                            child = None;
                            tunnel_gone = true;
                            break;
                        } else {
                            let npid = new_child.id();
                            child = Some(new_child);
                            write_atomic(
                                &cmd_result,
                                &format!("{{\"reloaded\":true,\"resumed\":true,\"pid\":{npid}}}"),
                            );
                        }
                    }
                    Err(e) => {
                        write_atomic(
                            &cmd_result,
                            &format!(
                                "{{\"reloaded\":false,\"resumed\":false,\"error\":{}}}",
                                serde_json::json!(e)
                            ),
                        );
                        child = None;
                        tunnel_gone = true;
                        break;
                    }
                }
            }
        }

        if let Some(ref mut c) = child
            && let Ok(Some(_)) = c.try_wait()
        {
            child = None;
            tunnel_gone = true;
            break;
        }
    }

    if let Some(dw) = dir_watch {
        win32::close_dir_watch(dw);
    }
    if let Some(h) = gui_handle {
        win32::close_handle(h);
    }

    if tunnel_gone {
        let _ = win32::flush_dns_cache();
        return;
    }

    let had_stop_flag = stop_flag.exists();
    let last_pid = if let Some(mut c) = child.take() {
        let pid = c.id();
        let _ = c.kill();
        let _ = c.wait();
        Some(pid)
    } else {
        None
    };
    stop_own_wiresock_orphans(&cfg_path);
    let _ = win32::flush_dns_cache();
    if had_stop_flag {
        let stopped_ok = last_pid.map(|p| !win32::is_pid_running(p)).unwrap_or(true);
        write_atomic(
            &stop_result,
            if stopped_ok {
                "{\"stopped\":true}"
            } else {
                "{\"stopped\":false}"
            },
        );
    }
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
        return "O Windows não autorizou a ativação do WireSock. Aceite a janela de permissão e tente novamente."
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

    // Clear orphan ProTUN/WireSock/WireGuard default routes via native iphlpapi (zero PowerShell/netsh!)
    let routes_cleared = win32::clear_orphan_tunnel_routes();

    let dns_flushed = win32::flush_dns_cache();
    let payload = serde_json::json!({
        "ok": true,
        "lockReset": lock_reset,
        "routesCleared": routes_cleared,
        "dnsFlushed": dns_flushed
    });
    write_atomic(&result_path, &payload.to_string());
}

/// Entry point for `--install-service [--install-wiresock-latest | --ensure-latest-wiresock]`
/// (runs elevated once in installer).
pub fn run_install_service_mode(args: &[String]) -> i32 {
    let Ok(self_exe) = std::env::current_exe() else {
        return 2;
    };
    if let Err(_e) = win32::install_tunnel_service(&self_exe) {
        return 3;
    }
    let force_latest = args.iter().any(|a| a == "--install-wiresock-latest");
    let ensure_latest = args.iter().any(|a| a == "--ensure-latest-wiresock");
    if force_latest || ensure_latest {
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let rel = resolve_latest_wiresock_or_fallback(&cancel, None);
        if ensure_latest
            && !force_latest
            && detect_wiresock_sdk().is_some_and(|cur| cur.exe_version >= rel.version)
        {
            return 0;
        }
        let temp_dir = std::env::temp_dir().join("golive-rustcord-ws-setup");
        let _ = fs::create_dir_all(&temp_dir);
        let installer = temp_dir.join("wiresock-sdk.exe");
        let _ = fs::remove_file(&installer);
        let dl_ok = download_wiresock_binary(&rel, &installer, &cancel, |_, _| {}).is_ok();
        if !dl_ok {
            let _ = fs::remove_dir_all(&temp_dir);
            return 10;
        }
        let mut cmd = Command::new(&installer);
        for sw in rel.silent_switches.split_whitespace() {
            cmd.arg(sw);
        }
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let rc = match cmd.status() {
            Ok(st) => {
                let code = st.code().unwrap_or(1);
                if code == 0 || code == 3010 {
                    if detect_wiresock_sdk().is_some_and(|ws| ws.exe_version >= rel.version) {
                        0
                    } else {
                        12
                    }
                } else {
                    11
                }
            }
            Err(_) => 11,
        };
        let _ = fs::remove_dir_all(&temp_dir);
        return rc;
    }
    0
}

/// Entry point for `--uninstall-service` (runs elevated once in uninstaller).
pub fn run_uninstall_service_mode() -> i32 {
    if win32::uninstall_tunnel_service().is_ok() {
        0
    } else {
        1
    }
}

/// Entry point for Windows SCM on-demand service mode (`GoLiveRustCord-Helper.exe --service`).
pub fn run_service_mode() {
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
        use windows_sys::Win32::System::Services::{
            RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
            SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
            SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS,
            SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
            SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        };

        static SVC_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
        static SVC_STOP_REQ: AtomicBool = AtomicBool::new(false);

        fn set_svc_state(state: u32, accept: u32, wait_hint: u32, exit_code: u32) {
            let h = SVC_STATUS_HANDLE.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
            if h.is_null() {
                return;
            }
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: state,
                dwControlsAccepted: accept,
                dwWin32ExitCode: exit_code,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: wait_hint,
            };
            unsafe {
                let _ = SetServiceStatus(h, &status);
            }
        }

        unsafe extern "system" fn ctrl_handler(
            control: u32,
            _event_type: u32,
            _event_data: *mut std::ffi::c_void,
            _context: *mut std::ffi::c_void,
        ) -> u32 {
            match control {
                SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                    SVC_STOP_REQ.store(true, Ordering::Release);
                    set_svc_state(SERVICE_STOP_PENDING, 0, 5000, 0);
                    0
                }
                SERVICE_CONTROL_INTERROGATE => 0,
                _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
            }
        }

        unsafe extern "system" fn svc_main(argc: u32, argv: *mut *mut u16) {
            let name_w = win32::wide(win32::TUNNEL_SERVICE_NAME);
            let h = unsafe {
                RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(ctrl_handler), null_mut())
            };
            if h.is_null() {
                return;
            }
            SVC_STATUS_HANDLE.store(h as isize, Ordering::Release);
            SVC_STOP_REQ.store(false, Ordering::Release);
            set_svc_state(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                0,
            );

            // Collect arguments passed by StartServiceW (skipping argv[0] service name)
            let mut args: Vec<String> = Vec::new();
            if !argv.is_null() && argc > 1 {
                for i in 1..argc as usize {
                    let p = unsafe { *argv.add(i) };
                    if p.is_null() {
                        continue;
                    }
                    let mut len = 0usize;
                    while unsafe { *p.add(len) } != 0 && len < 4096 {
                        len += 1;
                    }
                    let slice = unsafe { std::slice::from_raw_parts(p, len) };
                    args.push(String::from_utf16_lossy(slice));
                }
            }

            if args.iter().any(|a| a == "--restore-network") {
                if let Some(res_s) = get_arg_value(&args, "--result") {
                    let res_p = PathBuf::from(&res_s);
                    if validate_restore_result_path(&res_p).is_ok() {
                        run_restore_network_mode(&args);
                    }
                }
            } else {
                let ws_s = get_arg_value(&args, "--ws-exe");
                let cfg_s = get_arg_value(&args, "--config");
                let res_s = get_arg_value(&args, "--result");
                let stop_s = get_arg_value(&args, "--stop-flag");
                let cmd_s = get_arg_value(&args, "--cmd-flag");
                let log_s = get_arg_value(&args, "--runtime-log");
                let gui_pid: u32 = get_arg_value(&args, "--gui-pid")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);

                if let (Some(ws), Some(cfg), Some(res), Some(stop), Some(cmd), Some(log)) =
                    (ws_s, cfg_s, res_s, stop_s, cmd_s, log_s)
                {
                    let ws_p = PathBuf::from(&ws);
                    let cfg_p = PathBuf::from(&cfg);
                    let res_p = PathBuf::from(&res);
                    let stop_p = PathBuf::from(&stop);
                    let cmd_p = PathBuf::from(&cmd);
                    let log_p = PathBuf::from(&log);
                    let check_list = [
                        cfg_p.as_path(),
                        res_p.as_path(),
                        stop_p.as_path(),
                        cmd_p.as_path(),
                        log_p.as_path(),
                    ];
                    match validate_service_paths(&ws_p, Some(cfg_p.as_path()), &check_list, gui_pid) {
                        Ok(()) => {
                            run_supervisor_inner(&args, Some(&SVC_STOP_REQ));
                        }
                        Err(e) => {
                            // Never write as SYSTEM unless caller is verified GoLiveRustCord.exe
                            // AND target is strictly ...\golive-rustcord-*\activate-result.txt.
                            if is_valid_caller_golive(gui_pid)
                                && is_safe_activate_result_path(&res_p)
                            {
                                write_atomic(
                                    &res_p,
                                    &format!("1\nGOLIVE_WIRESOCK_DIRECT_ERROR: {e}"),
                                );
                            }
                        }
                    }
                }
            }

            set_svc_state(SERVICE_STOPPED, 0, 0, 0);
        }

        let mut name_w = win32::wide(win32::TUNNEL_SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(svc_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];
        let _ = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        let _ = null::<u16>;
    }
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
    } else if win32::is_tunnel_service_installed()
        && win32::start_tunnel_service(&[
            "--restore-network".into(),
            "--result".into(),
            result_path.to_string_lossy().to_string(),
        ])
        .is_ok()
    {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if result_path.exists() {
                std::thread::sleep(Duration::from_millis(80));
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
    } else {
        let args = format!("--restore-network --result \"{}\"", result_path.display());
        match win32::shell_execute_runas(&self_exe, &args) {
            Ok(h_opt) => {
                if let Some(h) = h_opt {
                    let _ = win32::wait_any_handle(&[h], 20_000);
                    win32::close_handle(h);
                }
            }
            Err(1223) => return Err("Restauração cancelada na permissão do Windows.".into()),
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

fn download_wiresock_binary(
    rel: &WireSockReleaseInfo,
    installer: &Path,
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: impl Fn(u64, Option<u64>),
) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::io::Write;
        const WIRESOCK_ALLOWED_HOSTS: &[&str] = &[
            "wiresock.net",
            "ntkernel.com",
            "github.com",
            "githubusercontent.com",
        ];

        let mut out_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(installer)
            .map_err(|e| format!("Falha ao criar arquivo temporário: {e}"))?;

        const MAX_WIRESOCK_SETUP_BYTES: u64 = 100 * 1024 * 1024;
        let mut magic = [0u8; 2];
        let mut magic_len = 0usize;
        let mut total_written = 0u64;
        let mut hasher = Sha256::new();
        let dl_res = crate::updater::https_get_stream_with_hosts(
            &rel.url,
            WIRESOCK_ALLOWED_HOSTS,
            cancel,
            180,
            on_progress,
            |chunk| {
                let next_total = total_written.saturating_add(chunk.len() as u64);
                if next_total > MAX_WIRESOCK_SETUP_BYTES {
                    return Err("Instalador WireSock excedeu o limite máximo de 100 MB.".into());
                }
                if magic_len < 2 {
                    let take = (2 - magic_len).min(chunk.len());
                    magic[magic_len..magic_len + take].copy_from_slice(&chunk[..take]);
                    magic_len += take;
                    if magic_len == 2 && &magic != b"MZ" {
                        return Err("Arquivo baixado não é um executável Windows válido (MZ).".into());
                    }
                }
                out_file
                    .write_all(chunk)
                    .map_err(|e| format!("Erro gravando instalador WireSock: {e}"))?;
                hasher.update(chunk);
                total_written = next_total;
                Ok(())
            },
        )
        .and_then(|_| {
            out_file
                .sync_all()
                .map_err(|e| format!("Erro finalizando instalador WireSock: {e}"))
        });
        drop(out_file);
        if let Err(err) = dl_res {
            let _ = fs::remove_file(installer);
            return Err(format!("Falha ao baixar WireSock oficial: {err}"));
        }

        let got_hash: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if !got_hash.eq_ignore_ascii_case(&rel.sha256) {
            let _ = fs::remove_file(installer);
            return Err(format!(
                "SHA-256 do instalador WireSock inválido (esperado {}, obtido {got_hash}).",
                rel.sha256
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (rel, installer, cancel, on_progress);
        Err("Disponível apenas no Windows.".into())
    }
}

pub fn download_and_install_wiresock(
    logger: &AppLogger,
    on_progress: impl Fn(u64, Option<u64>),
) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::sync::atomic::AtomicBool;

        let cancel = AtomicBool::new(false);
        let rel = resolve_latest_wiresock_or_fallback(&cancel, Some(logger));
        let temp_dir = std::env::temp_dir().join("golive-rustcord-ws-setup");
        let _ = fs::create_dir_all(&temp_dir);
        let installer = temp_dir.join("wiresock-sdk.exe");
        let _ = fs::remove_file(&installer);

        logger.info(
            "wiresock",
            format!("Baixando instalador oficial WireSock SDK v{} (WinHTTP)...", rel.version_label),
        );
        if let Err(err) = download_wiresock_binary(&rel, &installer, &cancel, on_progress) {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(err);
        }
        logger.info("wiresock", "SHA-256 validado. Executando instalador silencioso...");

        let exit_code_opt: Option<i32> = if win32::is_process_elevated() {
            let mut cmd = Command::new(&installer);
            for sw in rel.silent_switches.split_whitespace() {
                cmd.arg(sw);
            }
            cmd.creation_flags(CREATE_NO_WINDOW);
            match cmd.status() {
                Ok(st) => st.code(),
                Err(e) => {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err(format!("Falha ao iniciar instalador: {e}"));
                }
            }
        } else {
            match win32::shell_execute_runas(&installer, &rel.silent_switches) {
                Ok(Some(h)) => {
                    let code = win32::wait_handle_exit_code(h, 180_000);
                    win32::close_handle(h);
                    code
                }
                Ok(None) => Some(0),
                Err(1223) => {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err("Instalação do WireSock cancelada na permissão do Windows.".into());
                }
                Err(code) => {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err(format!("Falha ao iniciar instalador (erro {code})."));
                }
            }
        };
        let _ = fs::remove_dir_all(&temp_dir);

        if let Some(code) = exit_code_opt {
            if code != 0 && code != 3010 {
                return Err(format!(
                    "O instalador do WireSock SDK retornou erro (código {code})."
                ));
            }
        }

        match detect_wiresock_sdk() {
            Some(ws) if ws.exe_version >= rel.version => Ok(format!(
                "WireSock SDK v{} instalado com sucesso!",
                ws.version_string()
            )),
            Some(ws) => Err(format!(
                "A atualização para o WireSock SDK v{} não foi aplicada (versão atual: v{}). Feche outros túneis ou reinicie o PC e tente novamente.",
                rel.version_label,
                ws.version_string()
            )),
            None => Ok(
                "Instalador executado. Se ainda não aparecer, reinicie o PC e clique em Atualizar."
                    .to_string(),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (logger, on_progress);
        Err("Disponível apenas no Windows.".to_string())
    }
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
        assert_eq!(parse_flexible_version("3.8.2.1"), Some((3, 8, 2, 1)));
        assert!(parse_flexible_version("3.8.2.1").unwrap() >= MIN_WIRESOCK_VERSION);
        assert!(parse_flexible_version("3.4.8.1").unwrap() < MIN_WIRESOCK_VERSION);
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
        t.handshake_confirmed = false;
        t.classify_line(
            r#"2026-12-27 06:20:41 {"log_level":"info","message":"[TUN]: Handshake response received from 194.180.34.9 : 51820"}"#,
        );
        assert!(t.handshake_confirmed);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn service_path_validation_rejects_unsafe_targets() {
        let ok_ws = Path::new(r"C:\Program Files\WireSock Secure Connect\sdk\wiresock-client.exe");
        let bad_ws = Path::new(r"C:\Users\alice\AppData\Local\Temp\wiresock-client.exe");
        let bad_name = Path::new(r"C:\Program Files\WireSock Secure Connect\sdk\evil.exe");
        let sys_out = Path::new(r"C:\Windows\System32\evil.log");
        let pf_out = Path::new(r"C:\Program Files\GoLiveRustCord\hack.txt");
        let user_out = Path::new(r"C:\Users\alice\AppData\Local\Temp\result.txt");
        let bad_ext = Path::new(r"C:\Users\alice\AppData\Local\Temp\route.txt");

        assert!(validate_service_paths(bad_ws, None, &[user_out], 0).is_err());
        assert!(validate_service_paths(bad_name, None, &[user_out], 0).is_err());
        assert!(validate_service_paths(ok_ws, None, &[sys_out], 0).is_err());
        assert!(validate_service_paths(ok_ws, None, &[pf_out], 0).is_err());
        assert!(validate_service_paths(ok_ws, Some(bad_ext), &[user_out], 0).is_err());
        assert!(validate_service_paths(ok_ws, None, &[user_out], 0).is_ok());
    }

    #[test]
    fn parses_flexible_versions_and_winget_yaml() {
        assert_eq!(parse_flexible_version("3.10.1"), Some((3, 10, 1, 0)));
        assert_eq!(parse_flexible_version("v3.8.2.1"), Some((3, 8, 2, 1)));
        assert!(parse_flexible_version("bad").is_none());

        let yaml = r#"
PackageIdentifier: NTKERNEL.WireSockVPNClientCLI
PackageVersion: 3.10.1
InstallerSwitches:
  Silent: /S /NCRC
Installers:
- Architecture: x86
  InstallerUrl: https://wiresock.net/_api/download-release.php?product=wiresock-secure-connect-sdk&platform=x86&version=3.10.1.0&channel=winget
  InstallerSha256: 3A01863420216807F90007ECB5AA865A9A6EB35B20DE83965DB72C4A3A24408C
- Architecture: x64
  InstallerUrl: https://wiresock.net/_api/download-release.php?product=wiresock-secure-connect-sdk&platform=x64&version=3.10.1.0&channel=winget
  InstallerSha256: 24544FC90E7518BDC42D80A50764F726093BC1D215DF9B99A42D014D97A88432
"#;
        let parsed = parse_winget_wiresock_yaml(yaml).unwrap();
        assert_eq!(parsed.version, (3, 10, 1, 0));
        assert_eq!(parsed.version_label, "3.10.1");
        assert_eq!(parsed.silent_switches, "/S /NCRC");
        assert_eq!(
            parsed.sha256,
            "24544fc90e7518bdc42d80a50764f726093bc1d215df9b99a42d014d97a88432"
        );

        let evil_yaml = yaml.replace("https://wiresock.net/", "https://evil.example/");
        assert!(parse_winget_wiresock_yaml(&evil_yaml).is_none());
        let bad_sha = yaml.replace("24544FC9", "ZZZZZZZZ");
        assert!(parse_winget_wiresock_yaml(&bad_sha).is_none());

        let evil_sw = yaml.replace("/S /NCRC", "/S & calc.exe");
        assert_eq!(
            parse_winget_wiresock_yaml(&evil_sw).unwrap().silent_switches,
            WIRESOCK_FALLBACK_SILENT
        );
        assert!(validate_restore_result_path(Path::new(
            r"C:\Users\alice\AppData\Local\Temp\golive-rustcord-restore-123.json"
        ))
        .is_ok());
        assert!(validate_restore_result_path(Path::new(
            r"C:\Users\alice\AppData\Local\Temp\evil.json"
        ))
        .is_err());
        assert!(validate_restore_result_path(Path::new(
            r"C:\Users\alice\AppData\Local\Temp\..\golive-rustcord-restore-123.json"
        ))
        .is_err());
    }

    #[test]
    fn log_slice_has_handshake_handles_truncation_past_start_offset() {
        let p = std::env::temp_dir().join(format!(
            "golive-hs-trunc-test-{}.log",
            std::process::id()
        ));
        let _ = fs::write(
            &p,
            "2027-01-01 {\"message\":\"[TUN]: Handshake response received from 1.2.3.4 : 51820\"}\n",
        );
        // Simulate log having been >2MB and truncated back to byte 0 before writing the handshake.
        assert!(log_slice_has_handshake(&p, 2_000_000));
        let _ = fs::remove_file(&p);
    }
}
