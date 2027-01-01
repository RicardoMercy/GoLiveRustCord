use crate::autostart;
use crate::config::{
    app_data_dir, cmd_flag_path, custom_routes_dir, ensure_device_seed, import_custom_conf,
    load_all_routes, load_settings, pick_next_route_with_cooldown, resolve_selected_route,
    resolve_selected_route_with_cooldown, route_dedupe_key, runtime_log_path, save_settings,
    stop_flag_path, wiresock_config_path, AppSettings, EconomyMode, RouteProfile,
};
use crate::discovery::{
    discover_rustcord, discover_rustcord_with_procs, kill_rustcord_only, launch_rustcord_native,
    running_rustcord_pids, validate_rustcord_path, RustCordInstall,
};
use crate::icon::IconTone;
use crate::logger::{install_panic_hook, redact_secrets, sanitize_path, AppLogger, LogEntry};
use crate::ping::ping_host;
use crate::rustcord_log::{ParsedLogEvent, RustCordLogTailer, RustCordTelemetry, WatchPhase};
use crate::stability::{
    evaluate_economy_release, evaluate_standby_watch, evaluate_tunnel_stability, StabilityAction,
    StabilityInput, StandbyAction, POST_CALL_SHUTDOWN_SECS,
};
use crate::wg_sanitize::{
    allowed_apps_has_new_entry, config_fingerprint, format_allowed_apps, merge_disallowed_ips,
    resolve_discord_disallowed_ips_detailed, rustcord_allowed_apps_with_live_paths,
    sanitize_wireguard_config, SanitizeOptions,
};
use crate::win32;
use crate::wiresock::{
    cleanup_stale_temp_dirs, detect_wiresock_sdk, download_and_install_wiresock,
    inspect_wiresock_ownership, inspect_wiresock_ownership_with_procs, restore_network,
    start_wiresock_supervised, ActiveTunnelHandle, ExternalWireSockState, WireSockLogTailer,
    WireSockSdkInfo,
};
use chrono::Local;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const ROUTE_COOLDOWN_SECS: u64 = 600; // 10 min session cooldown after instability

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TunnelStatus {
    Inactive,
    Connecting,
    Active {
        route_name: String,
        endpoint: String,
        key_hash: String,
        key_label: String,
        is_shared_key: bool,
    },
    EconomyReleased { reason: String },
    ExternalActive { description: String },
    Error(String),
}

impl TunnelStatus {
    pub fn icon_tone(&self) -> IconTone {
        match self {
            TunnelStatus::Inactive | TunnelStatus::EconomyReleased { .. } => IconTone::Idle,
            TunnelStatus::Connecting => IconTone::Connecting,
            TunnelStatus::Active { .. } => IconTone::Active,
            TunnelStatus::ExternalActive { .. } | TunnelStatus::Error(_) => IconTone::Error,
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            TunnelStatus::Inactive => "Desativado",
            TunnelStatus::Connecting => "Conectando…",
            TunnelStatus::Active { .. } => "Túnel Ativo",
            TunnelStatus::EconomyReleased { .. } => "Standby adaptativo (rede direta)",
            TunnelStatus::ExternalActive { .. } => "WireSock Externo Ativo",
            TunnelStatus::Error(_) => "Erro",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SharedSnapshot {
    pub status: TunnelStatus,
    pub busy: bool,
    pub busy_message: Option<String>,
    pub rustcord: Option<RustCordInstall>,
    pub rustcord_pids: Vec<u32>,
    pub wiresock: Option<WireSockSdkInfo>,
    pub external_ws: ExternalWireSockState,
    pub routes: Vec<RouteProfile>,
    pub cooldown_route_ids: Vec<String>,
    pub settings: AppSettings,
    pub telemetry: RustCordTelemetry,
    pub logs: Vec<LogEntry>,
    pub ws_runtime_logs: Vec<String>,
    pub active_elapsed_secs: Option<u64>,
    pub economy_countdown_secs: Option<u64>,
    pub economy_hold_note: Option<String>,
    pub block_alert: Option<String>,
    pub last_notice: Option<(String, bool)>,
    pub pinging: bool,
    pub failover_count: u32,
    pub generated_allowed_apps: String,
    pub data_dir_display: String,
    pub last_gateway_dns_summary: String,
    pub voice_direct_ips: Vec<String>,
    pub hotkey_paused: bool,
    pub app_started_at: Instant,
}

#[derive(Debug)]
pub enum ControllerCmd {
    ToggleTunnel,
    ActivateTunnel { auto_armed: bool },
    DeactivateTunnel { economy_reason: Option<String> },
    PauseToStandby { reason: String },
    ResumeFromStandby {
        reason: String,
        lock_continuous: bool,
        is_freeze_recovery: bool,
    },
    SwitchToNextRoute { avoid_current: bool, auto_reason: Option<String> },
    StepDownMtu { next_mtu: u16, reason: String },
    ReloadVoiceBypass,
    ReloadAllowedApps,
    DisableVoiceDirectBypass { reason: String },
    ToggleAvoidKey { key_hash: String, label: String, switch_if_active: bool },
    ClearAvoidedKeys,
    RefreshEnvironment,
    PingAllRoutes,
    PingAllRoutesSilent,
    UpdateSettings(AppSettings),
    SetHotkeyPaused(bool),
    ReportHotkeyConflict(String),
    ToggleStartWithWindows(bool),
    ImportConf(PathBuf),
    LaunchRustCord,
    RestoreNetwork,
    InstallWireSock,
    CopyFullLog,
    ClearNotice,
    OpenDataDir,
    OpenRoutesDir,
    SystemResumed,
    Shutdown,
}

#[derive(Clone)]
pub struct ControllerHandle {
    pub tx: Sender<ControllerCmd>,
    pub state: Arc<Mutex<SharedSnapshot>>,
    cancel_connect: Arc<AtomicBool>,
    on_ui_repaint: Arc<dyn Fn() + Send + Sync>,
    shutdown_started: Arc<AtomicBool>,
    shutdown_done: Arc<(Mutex<bool>, Condvar)>,
}

impl ControllerHandle {
    pub fn snapshot(&self) -> SharedSnapshot {
        self.state.lock().unwrap().clone()
    }

    pub fn tray_visual_state(&self) -> (IconTone, &'static str, bool) {
        let s = self.state.lock().unwrap();
        (
            s.status.icon_tone(),
            s.status.short_label(),
            matches!(s.status, TunnelStatus::Active { .. }),
        )
    }

    pub fn hotkey_config(&self) -> (bool, bool, String) {
        let s = self.state.lock().unwrap();
        (
            s.settings.hotkey_enabled,
            s.hotkey_paused,
            s.settings.hotkey_shortcut.clone(),
        )
    }

    pub fn send(&self, cmd: ControllerCmd) {
        if matches!(cmd, ControllerCmd::ToggleTunnel) {
            let mut cancelling = false;
            if let Ok(mut s) = self.state.lock() {
                if matches!(s.status, TunnelStatus::Connecting) {
                    self.cancel_connect.store(true, Ordering::SeqCst);
                    s.busy_message = Some("Cancelando conexão…".into());
                    cancelling = true;
                }
            }
            if cancelling {
                (self.on_ui_repaint)();
                return;
            }
        }
        let _ = self.tx.send(cmd);
    }

    pub fn shutdown_and_wait(&self, timeout: Duration) {
        if !self.shutdown_started.swap(true, Ordering::SeqCst) {
            let _ = self.tx.send(ControllerCmd::Shutdown);
        }
        let (lock, cvar) = &*self.shutdown_done;
        if let Ok(guard) = lock.lock() {
            if !*guard {
                let _ = cvar.wait_timeout(guard, timeout);
            }
        }
    }
}

pub fn build_diagnostic_report_from_snapshot(s: &SharedSnapshot) -> String {
    let data_dir = app_data_dir();
    let ws_cfg_path = wiresock_config_path(&data_dir);
    let ram_mb = win32::process_working_set_kb()
        .map(|kb| format!("{:.1} MB", kb as f64 / 1024.0))
        .unwrap_or_else(|| "?".into());
    let uptime_s = s.app_started_at.elapsed().as_secs();
    let os_ver = win32::os_version_string();
    let elevated = win32::is_process_elevated();
    let autostart_on = autostart::is_enabled();
    let helper_ver = if win32::is_tunnel_service_installed() {
        win32::read_pe_product_version(&win32::helper_service_exe_path())
            .unwrap_or_else(|| "?".into())
    } else {
        "ausente".into()
    };

    let rc_path = s
        .rustcord
        .as_ref()
        .map(|r| sanitize_path(&r.exe_path.to_string_lossy()))
        .unwrap_or_else(|| "nao encontrado".into());
    let rc_ver = s
        .rustcord
        .as_ref()
        .and_then(|r| r.version.clone())
        .unwrap_or_else(|| "?".into());
    let ws_ver = s
        .wiresock
        .as_ref()
        .map(|w| {
            format!(
                "exe={} dll={} (rec={})",
                format_ver(w.exe_version),
                format_ver(w.booster_version),
                w.is_recommended()
            )
        })
        .unwrap_or_else(|| {
            if let Some(mismatch) = crate::wiresock::diagnose_wiresock_mismatch() {
                format!("ausente ({mismatch})")
            } else {
                "ausente".into()
            }
        });
    let ws_drv = s
        .wiresock
        .as_ref()
        .map(|w| {
            format!(
                "{} ({})",
                w.driver_name.as_deref().unwrap_or("?"),
                if w.driver_running { "RUNNING" } else { "STOPPED" }
            )
        })
        .unwrap_or_else(|| "ausente".into());
    let selected = resolve_selected_route_with_cooldown(&s.routes, &s.settings, &s.cooldown_route_ids)
        .map(|r| {
            format!(
                "{} [{} | {} | hash={}]",
                r.name,
                r.endpoint_display(),
                r.key_badge(),
                r.key_hash
            )
        })
        .unwrap_or_else(|| "nenhuma".into());

    let mut report = String::with_capacity(8192);
    report.push_str("=== GoLiveRustCord Diagnostico Completo (sanitizado) ===\n");
    report.push_str(&format!(
        "gerado_em: {}\nversao_app: {} (helper={})\nos: {}\nelevado: {} | autostart: {} | ram: {} | uptime: {}s\n",
        Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
        env!("CARGO_PKG_VERSION"),
        helper_ver,
        os_ver,
        elevated,
        autostart_on,
        ram_mb,
        uptime_s
    ));
    let active_elapsed_str = s
        .active_elapsed_secs
        .map(|v| format!("{v}s"))
        .unwrap_or_else(|| "-".into());
    report.push_str(&format!(
        "status_tunel: {} | ativo_ha: {active_elapsed_str} | failovers_sessao: {}\n",
        s.status.short_label(),
        s.failover_count
    ));
    if let TunnelStatus::Active {
        route_name,
        endpoint,
        key_hash,
        key_label,
        is_shared_key,
    } = &s.status
    {
        report.push_str(&format!(
            "tunel_ativo: rota='{route_name}' ep={endpoint} chave='{key_label}' compartilhada={is_shared_key} hash={key_hash}\n"
        ));
    }
    let proc_imgs_suffix = if !s.rustcord_pids.is_empty() {
        let base_norm = s
            .rustcord
            .as_ref()
            .map(|r| {
                let raw = r.exe_path.to_string_lossy();
                raw.trim()
                    .strip_prefix(r"\\?\")
                    .unwrap_or(raw.trim())
                    .to_ascii_lowercase()
            });
        let mut imgs = Vec::with_capacity(s.rustcord_pids.len());
        let mut any_diff = false;
        for &pid in &s.rustcord_pids {
            match win32::query_process_image_path(pid) {
                Some(p) => {
                    let raw = p.to_string_lossy();
                    let cleaned = raw.trim().strip_prefix(r"\\?\").unwrap_or(raw.trim());
                    if base_norm.as_deref() != Some(cleaned.to_ascii_lowercase().as_str()) {
                        any_diff = true;
                    }
                    imgs.push(sanitize_path(cleaned));
                }
                None => {
                    any_diff = true;
                    imgs.push("<inaccessible>".to_string());
                }
            }
        }
        if any_diff {
            format!(" proc_imgs=[{}]", imgs.join(", "))
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    report.push_str(&format!(
        "rustcord: {} (v{}, log_ver={}, detectado_por={}, pids={:?}{})\n",
        rc_path,
        rc_ver,
        s.telemetry.detected_version.as_deref().unwrap_or("?"),
        s.rustcord.as_ref().map(|r| r.detected_by).unwrap_or("none"),
        s.rustcord_pids,
        proc_imgs_suffix
    ));
    report.push_str(&format!("wiresock_sdk: {} | driver={}\n", ws_ver, ws_drv));
    report.push_str(&format!(
        "wiresock_externo: active={} owned={} desc={}\n",
        s.external_ws.active,
        s.external_ws.owned,
        s.external_ws.description.as_deref().unwrap_or("-")
    ));
    report.push_str(&format!(
        "gateway_dns: {} | voz_direta=[{}]\n",
        s.last_gateway_dns_summary,
        s.voice_direct_ips.join(", ")
    ));
    report.push_str(&format!("rota_selecionada: {}\n", selected));
    report.push_str(&format!(
        "anti_colisao: preferir_exclusiva={} evitadas=[{}] cooldown=[{}]\n",
        s.settings.prefer_exclusive_route,
        s.settings.avoided_key_hashes.join(", "),
        s.cooldown_route_ids.join(", ")
    ));
    report.push_str(&format!(
        "opcoes: auto_failover={} auto_live={} ipv6={} mtu={} keep_gateway_direct={} reiniciar_rustcord={} economia={:?} delay={}s timer_fixo={}s\n",
        s.settings.auto_failover_on_instability,
        s.settings.auto_activate_on_block,
        s.settings.tunnel_ipv6,
        s.settings.mtu,
        s.settings.keep_gateway_direct,
        s.settings.restart_rustcord_on_activate,
        s.settings.economy_mode,
        s.settings.economy_delay_secs,
        s.settings.fixed_timer_secs
    ));
    let udp_ping_str = s
        .telemetry
        .last_udp_ping_ms
        .map(|m| format!("{m}ms"))
        .unwrap_or_else(|| "-".into());
    let max_udp_ping_str = s
        .telemetry
        .max_udp_ping_ms
        .map(|m| format!("{m}ms"))
        .unwrap_or_else(|| "-".into());
    report.push_str(&format!(
        "rustcord_log_telemetria: existe={} path={} gateway={} gw_last_disc={} voz={}({}) udp_ping={udp_ping_str} (max={max_udp_ping_str}) voz_discs={} last_disc={} voz_rx={} ocultados={}({}%) gaps={} worst_tick={}ms stream={:?}(tx={} waiting_peer={}) {} {} {}fps {}kbps drop={} kf={}(+{}) stream_drop={} stall={}\n",
        s.telemetry.log_exists,
        s.telemetry
            .log_path
            .as_ref()
            .map(|p| sanitize_path(&p.to_string_lossy()))
            .unwrap_or_else(|| "ausente".into()),
        s.telemetry.gateway_connected,
        s.telemetry.last_gateway_disconnect_reason.as_deref().unwrap_or("-"),
        s.telemetry.voice_connected,
        s.telemetry.voice_server.as_deref().unwrap_or("-"),
        s.telemetry.voice_disconnect_count,
        s.telemetry.last_voice_disconnect_reason.as_deref().unwrap_or("-"),
        s.telemetry.voice_packets_rx,
        s.telemetry.voice_packets_concealed,
        s.telemetry.voice_loss_pct,
        s.telemetry.voice_playback_gaps,
        s.telemetry.voice_worst_tick_delay_ms,
        s.telemetry.watch_phase,
        s.telemetry.is_broadcasting,
        s.telemetry.waiting_for_peer,
        s.telemetry.last_codec.as_deref().unwrap_or("-"),
        s.telemetry.last_resolution.as_deref().unwrap_or("-"),
        s.telemetry.last_fps,
        s.telemetry.last_kbps,
        s.telemetry.last_dropped,
        s.telemetry.last_keyframe_requests,
        s.telemetry.keyframe_request_delta,
        s.telemetry.last_stream_drop_reason.as_deref().unwrap_or("-"),
        s.telemetry.last_video_stall_detail.as_deref().unwrap_or("-"),
    ));

    report.push_str("--- Tabela de Rotas ---\n");
    for r in &s.routes {
        let ping = r
            .ping_ms
            .map(|m| format!("{m}ms/{}%loss", r.last_loss_pct.unwrap_or(0)))
            .unwrap_or_else(|| if r.ping_tested { "OFFLINE".into() } else { "untested".into() });
        let flags = format!(
            "{}{}{}",
            if r.is_avoided(&s.settings.avoided_key_hashes) { " [EVITADA]" } else { "" },
            if s.cooldown_route_ids.iter().any(|c| c == &r.id) { " [COOLDOWN]" } else { "" },
            if r.fallback_only { " [FALLBACK]" } else { "" },
        );
        report.push_str(&format!(
            "  - [{}|{}]{flags} {} ({}) ping={ping}\n",
            r.source.badge(),
            r.key_badge(),
            r.name,
            r.endpoint_display()
        ));
    }

    if let Ok(cfg_raw) = fs::read_to_string(&ws_cfg_path) {
        report.push_str("--- wiresock-rustcord.conf (sanitizado) ---\n");
        report.push_str(&redact_secrets(&cfg_raw));
        if !cfg_raw.ends_with('\n') {
            report.push('\n');
        }
    }

    if !s.ws_runtime_logs.is_empty() {
        report.push_str("--- WireSock runtime (ultimas 60 linhas) ---\n");
        for l in s.ws_runtime_logs.iter().rev().take(60).rev() {
            report.push_str(l);
            report.push('\n');
        }
    }

    if !s.telemetry.recent_raw_lines.is_empty() {
        report.push_str("--- rustcord.log (ultimas 80 linhas relevantes) ---\n");
        for l in s.telemetry.recent_raw_lines.iter().rev().take(80).rev() {
            report.push_str(l);
            report.push('\n');
        }
    }

    report.push_str("--- GoLiveRustCord logs (ultimas 120 linhas) ---\n");
    for entry in s.logs.iter().rev().take(120).rev() {
        report.push_str(&entry.format_line());
        report.push('\n');
    }
    report
}

fn format_ver(v: (u32, u32, u32, u32)) -> String {
    format!("{}.{}.{}.{}", v.0, v.1, v.2, v.3)
}

pub fn spawn_controller(
    window_visible: Arc<AtomicBool>,
    on_ui_repaint: Arc<dyn Fn() + Send + Sync>,
    on_tray_sync: Arc<dyn Fn() + Send + Sync>,
) -> ControllerHandle {
    let data_dir = app_data_dir();
    let mut settings = load_settings(&data_dir);
    ensure_device_seed(&data_dir, &mut settings);
    let routes = load_all_routes(&data_dir);
    let logger = AppLogger::new(&data_dir);
    install_panic_hook(logger.clone());
    logger.info(
        "app",
        format!(
            "GoLiveRustCord v{} iniciado (os='{}', autostart={})",
            env!("CARGO_PKG_VERSION"),
            win32::os_version_string(),
            settings.start_with_windows
        ),
    );

    // Perform fast synchronous native Win32 discovery (<1ms, 0 subprocesses) BEFORE creating
    // the initial snapshot so the GUI never flashes "WireSock não instalado" on the first frame.
    // Slow cleanup (stopping any leftover service / temp dirs / DNS prewarm) runs inside worker_loop!
    let rc_init = discover_rustcord(settings.manual_rustcord_path.as_deref());
    let pids_init = running_rustcord_pids();
    let ws_init = detect_wiresock_sdk();
    let ws_cfg_init = wiresock_config_path(&data_dir);
    let ext_init = inspect_wiresock_ownership(&ws_cfg_init, None);
    let live_rc_paths_init = live_rustcord_proc_paths(&pids_init);
    let allowed_init = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
        rc_init.as_ref().map(|r| r.exe_path.as_path()),
        &live_rc_paths_init,
    ))
    .unwrap_or_else(|_| "rustcord.exe".into());
    let init_status = if ext_init.active && !ext_init.owned {
        TunnelStatus::ExternalActive {
            description: ext_init
                .description
                .clone()
                .unwrap_or_else(|| "instância externa".into()),
        }
    } else {
        TunnelStatus::Inactive
    };

    let initial = SharedSnapshot {
        status: init_status,
        busy: false,
        busy_message: None,
        rustcord: rc_init,
        rustcord_pids: pids_init,
        wiresock: ws_init,
        external_ws: ext_init,
        routes,
        cooldown_route_ids: Vec::new(),
        settings,
        telemetry: RustCordTelemetry::default(),
        logs: logger.recent(),
        ws_runtime_logs: Vec::new(),
        active_elapsed_secs: None,
        economy_countdown_secs: None,
        economy_hold_note: None,
        block_alert: None,
        last_notice: None,
        pinging: false,
        failover_count: 0,
        data_dir_display: data_dir.to_string_lossy().to_string(),
        generated_allowed_apps: allowed_init,
        last_gateway_dns_summary: "não verificado".to_string(),
        voice_direct_ips: Vec::new(),
        hotkey_paused: false,
        app_started_at: Instant::now(),
    };

    let state = Arc::new(Mutex::new(initial));
    let (tx, rx) = mpsc::channel::<ControllerCmd>();
    let state_clone = Arc::clone(&state);
    let tx_clone = tx.clone();
    let cancel_connect = Arc::new(AtomicBool::new(false));
    let cancel_connect_worker = Arc::clone(&cancel_connect);
    let on_ui_repaint_handle = Arc::clone(&on_ui_repaint);
    let shutdown_started = Arc::new(AtomicBool::new(false));
    let shutdown_done = Arc::new((Mutex::new(false), Condvar::new()));
    let shutdown_done_worker = Arc::clone(&shutdown_done);

    thread::spawn(move || {
        win32::set_current_thread_below_normal();
        worker_loop(
            rx,
            tx_clone,
            state_clone,
            data_dir,
            logger,
            window_visible,
            on_ui_repaint,
            on_tray_sync,
            cancel_connect_worker,
            shutdown_done_worker,
        );
    });

    ControllerHandle {
        tx,
        state,
        cancel_connect,
        on_ui_repaint: on_ui_repaint_handle,
        shutdown_started,
        shutdown_done,
    }
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    rx: Receiver<ControllerCmd>,
    self_tx: Sender<ControllerCmd>,
    state: Arc<Mutex<SharedSnapshot>>,
    data_dir: PathBuf,
    logger: AppLogger,
    window_visible: Arc<AtomicBool>,
    on_ui_repaint: Arc<dyn Fn() + Send + Sync>,
    on_tray_sync: Arc<dyn Fn() + Send + Sync>,
    cancel_connect: Arc<AtomicBool>,
    shutdown_done: Arc<(Mutex<bool>, Condvar)>,
) {
    let mut active_handle: Option<ActiveTunnelHandle> = None;
    let mut active_route_id: Option<String> = None;
    let mut active_route_key_hash: Option<String> = None;
    let mut active_route_key_label: Option<String> = None;
    let mut active_route_is_shared = false;
    let mut active_allowed_apps = String::new();
    let mut tailer = RustCordLogTailer::new();
    let mut ws_tailer = WireSockLogTailer::new(runtime_log_path(&data_dir));
    let mut last_env_check = Instant::now();
    let mut auto_triggered_for_stream: Option<String> = None;
    let mut auto_triggered_for_call = false;
    let mut tunnel_auto_armed_for_call = false;
    let mut needs_voice_resync = false;
    let mut voice_left_at: Option<Instant> = None;
    let mut rustcord_seen_while_active = false;
    let mut rustcord_closed_since: Option<Instant> = None;
    let mut last_shared_ip_check: Option<Instant> = None;
    let mut adaptive_locked_continuous = false;
    let mut standby_recovery_count: u32 = 0;
    let mut standby_idle_since: Option<Instant> = None;
    let mut stream_seen_while_active = false;
    let mut active_idle_since: Option<Instant> = None;
    let mut ping_result_rx: Option<Receiver<(String, Option<u32>, u32)>> = None;
    let mut ping_remaining: usize = 0;
    let mut ping_silent = false;
    let mut route_cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut failover_timestamps: Vec<Instant> = Vec::new();
    let mut session_mtu_cap: u16 = crate::ping::DEFAULT_WG_MTU;
    let mut last_mtu_stepdown_at: Option<Instant> = None;
    let mut voice_udp_ips: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut voice_ip_probe_attempts: u8 = 0;
    let mut last_voice_ip_probe: Option<Instant> = None;
    let mut voice_bypass_active_on_tunnel = false;
    let mut voice_bypass_disabled_for_call = false;
    let mut reload_voice_bypass_attempted = false;
    let mut last_flow_log_at: Option<Instant> = None;
    let mut dismissed_alert: Option<String> = None;
    let mut last_log_revision: u64 = u64::MAX;
    let mut last_tray_sig: Option<(IconTone, &'static str, bool)> = None;
    let mut last_pushed_elapsed: Option<u64> = None;
    let mut last_pushed_countdown: Option<u64> = None;
    let mut last_pushed_hold: Option<String> = None;
    let mut last_pushed_alert: Option<String> = None;

    let mut refresh_logs = |state: &Arc<Mutex<SharedSnapshot>>, logger: &AppLogger| {
        let rev = logger.revision();
        if rev == last_log_revision {
            return;
        }
        last_log_revision = rev;
        if let Ok(mut s) = state.lock() {
            s.logs = logger.recent();
        }
    };

    let notify = |state: &Arc<Mutex<SharedSnapshot>>,
                  last_tray: &mut Option<(IconTone, &'static str, bool)>| {
        let sig = {
            let s = state.lock().unwrap();
            (
                s.status.icon_tone(),
                s.status.short_label(),
                matches!(s.status, TunnelStatus::Active { .. }),
            )
        };
        if *last_tray != Some(sig) {
            *last_tray = Some(sig);
            on_tray_sync();
        }
        if window_visible.load(Ordering::Relaxed) {
            on_ui_repaint();
        }
    };

    // Background startup hygiene (never blocks window/tray spawn!)
    cleanup_stale_temp_dirs();
    let _ = fs::remove_file(stop_flag_path(&data_dir));
    let _ = fs::remove_file(stop_flag_path(&data_dir).with_file_name("wiresock-stop.flag.result"));
    let _ = fs::remove_file(cmd_flag_path(&data_dir));
    let _ = fs::remove_file(cmd_flag_path(&data_dir).with_file_name("wiresock-cmd.flag.result"));
    if win32::is_service_running_fast(win32::TUNNEL_SERVICE_NAME) {
        logger.info("wiresock", "Encerrando sessão anterior do serviço sob demanda…");
        let _ = win32::stop_tunnel_service();
    }
    crate::wg_sanitize::prewarm_discord_dns_cache(false);

    let _ = self_tx.send(ControllerCmd::PingAllRoutesSilent);

    loop {
        // Adaptive sleep: cut wakeups deeply when hidden in tray and RustCord isn't running!
        let timeout = {
            let s = state.lock().unwrap();
            let active_running = active_handle.as_ref().is_some_and(|h| !h.paused);
            let in_standby = active_handle.as_ref().is_some_and(|h| h.paused);
            let auto_live_in_call = active_handle.is_none()
                && !s.rustcord_pids.is_empty()
                && s.settings.auto_activate_on_block
                && tailer.telemetry.voice_connected;
            let auto_live_armed = active_handle.is_none()
                && !s.rustcord_pids.is_empty()
                && s.settings.auto_activate_on_block;
            if in_standby || auto_live_in_call {
                // Fast poll during standby or voice call so zero-click autopilot wakes before WebRTC completes!
                Duration::from_millis(80)
            } else if active_running || s.busy || s.pinging {
                Duration::from_millis(500)
            } else if auto_live_armed || window_visible.load(Ordering::Relaxed) {
                Duration::from_millis(1000)
            } else if s.rustcord_pids.is_empty() {
                Duration::from_millis(5000)
            } else {
                Duration::from_millis(3000)
            }
        };

        match rx.recv_timeout(timeout) {
            Ok(cmd) => match cmd {
                ControllerCmd::Shutdown => {
                    logger.info("app", "Encerrando GoLiveRustCord…");
                    if let Some(handle) = active_handle.take() {
                        if let Err(e) = handle.stop(&logger) {
                            logger.warn("wiresock", format!("Erro ao parar túnel no encerramento: {e}"));
                        }
                    }
                    refresh_logs(&state, &logger);
                    break;
                }
                ControllerCmd::SystemResumed => {
                    logger.info("app", "Windows acordou de suspensão — invalidando caches de rede/PMTU.");
                    crate::ping::invalidate_mtu_cache();
                    crate::wg_sanitize::invalidate_discord_dns_cache();
                    session_mtu_cap = crate::ping::DEFAULT_WG_MTU;
                    last_mtu_stepdown_at = None;
                    voice_udp_ips.clear();
                    voice_ip_probe_attempts = 0;
                    last_voice_ip_probe = None;
                    voice_bypass_active_on_tunnel = false;
                    voice_bypass_disabled_for_call = false;
                    reload_voice_bypass_attempted = false;
                    last_flow_log_at = None;
                    auto_triggered_for_call = false;
                    tunnel_auto_armed_for_call = false;
                    needs_voice_resync = false;
                    voice_left_at = None;
                    rustcord_seen_while_active = false;
                    rustcord_closed_since = None;
                    last_shared_ip_check = None;
                    auto_triggered_for_stream = None;
                    tailer.clear_zero_flow_stall_streak();
                    if let Ok(mut s) = state.lock() {
                        s.voice_direct_ips.clear();
                    }
                    if let Some(h) = active_handle.take() {
                        let _ = h.stop(&logger);
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                        stream_seen_while_active = false;
                        active_idle_since = None;
                        if let Ok(mut s) = state.lock() {
                            s.status = TunnelStatus::Inactive;
                            s.active_elapsed_secs = None;
                            s.economy_countdown_secs = None;
                            s.economy_hold_note = None;
                        }
                    }
                    crate::wg_sanitize::prewarm_discord_dns_cache(false);
                    last_env_check = Instant::now() - Duration::from_secs(60);
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ClearNotice => {
                    if let Ok(mut s) = state.lock() {
                        if let Some(ref alert) = s.block_alert {
                            dismissed_alert = Some(alert.clone());
                        }
                        s.last_notice = None;
                        s.block_alert = None;
                    }
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::OpenDataDir => {
                    let logs_dir = data_dir.join("logs");
                    let _ = fs::create_dir_all(&logs_dir);
                    open_folder(&logs_dir);
                }
                ControllerCmd::OpenRoutesDir => {
                    open_folder(&custom_routes_dir(&data_dir));
                }
                ControllerCmd::CopyFullLog => {
                    // Flush latest log lines from both RustCord and WireSock before building report
                    let _ = tailer.poll();
                    let _ = ws_tailer.poll();
                    let snap_clone = {
                        let mut s = state.lock().unwrap();
                        s.telemetry = tailer.telemetry.clone();
                        s.ws_runtime_logs = ws_tailer.recent_lines.iter().cloned().collect();
                        s.logs = logger.recent();
                        s.clone()
                    };
                    // Build diagnostic report & touch registry/disk/clipboard OUTSIDE the state lock!
                    let report = build_diagnostic_report_from_snapshot(&snap_clone);
                    let ok = win32::copy_text_to_clipboard(&report);
                    if ok {
                        logger.info(
                            "diag",
                            format!("Log completo copiado ({} bytes).", report.len()),
                        );
                        if let Ok(mut s) = state.lock() {
                            s.last_notice = Some((
                                "Log completo copiado! Cole para enviar ao suporte.".into(),
                                false,
                            ));
                        }
                    } else {
                        logger.warn("diag", "Falha ao copiar log para a área de transferência.");
                        if let Ok(mut s) = state.lock() {
                            s.last_notice = Some(("Falha ao copiar log.".into(), true));
                        }
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ToggleStartWithWindows(enable) => {
                    match autostart::set_enabled(enable) {
                        Ok(()) => {
                            let msg = if enable {
                                "Inicialização com o Windows ativada (inicia na bandeja).".to_string()
                            } else {
                                "Inicialização com o Windows desativada.".to_string()
                            };
                            logger.info("autostart", msg.clone());
                            if let Ok(mut s) = state.lock() {
                                s.settings.start_with_windows = enable;
                                let _ = save_settings(&data_dir, &s.settings);
                                s.last_notice = Some((msg, false));
                            }
                        }
                        Err(e) => {
                            logger.warn("autostart", e.clone());
                            if let Ok(mut s) = state.lock() {
                                s.settings.start_with_windows = autostart::is_enabled();
                                s.last_notice = Some((e, true));
                            }
                        }
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::UpdateSettings(mut new_settings) => {
                    new_settings.hotkey_shortcut =
                        crate::hotkey::normalize_shortcut(&new_settings.hotkey_shortcut);
                    if let Some(ref manual_raw) = new_settings.manual_rustcord_path
                        && validate_rustcord_path(manual_raw).is_none()
                    {
                        let msg = "Selecione exatamente o arquivo rustcord.exe.".to_string();
                        logger.warn("config", msg.clone());
                        if let Ok(mut s) = state.lock() {
                            s.last_notice = Some((msg, true));
                        }
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                        continue;
                    }
                    let (prev_manual, prev_hk_enabled, prev_hk_shortcut, prev_route_id, prev_pref_excl, prev_ipv6, prev_gw, prev_runtime_mtu, prev_auto_activate) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.manual_rustcord_path.clone(),
                            s.settings.hotkey_enabled,
                            s.settings.hotkey_shortcut.clone(),
                            s.settings.selected_route_id.clone(),
                            s.settings.prefer_exclusive_route,
                            s.settings.tunnel_ipv6,
                            s.settings.keep_gateway_direct,
                            s.settings.mtu,
                            s.settings.auto_activate_on_block,
                        )
                    };
                    if !prev_auto_activate && new_settings.auto_activate_on_block {
                        auto_triggered_for_call = false;
                    }
                    // Preserve automatically discovered MTU — toggling unrelated settings must never reload the tunnel!
                    new_settings.mtu = prev_runtime_mtu;
                    if let Err(e) = save_settings(&data_dir, &new_settings) {
                        logger.error("config", e);
                    }
                    if let Ok(mut s) = state.lock() {
                        s.settings = new_settings.clone();
                    }
                    if prev_manual != new_settings.manual_rustcord_path {
                        last_env_check = Instant::now() - Duration::from_secs(60);
                    }
                    if prev_hk_enabled != new_settings.hotkey_enabled
                        || prev_hk_shortcut != new_settings.hotkey_shortcut
                    {
                        on_tray_sync();
                    }
                    let tunnel_cfg_changed = prev_route_id != new_settings.selected_route_id
                        || prev_pref_excl != new_settings.prefer_exclusive_route
                        || prev_ipv6 != new_settings.tunnel_ipv6
                        || prev_gw != new_settings.keep_gateway_direct;
                    if tunnel_cfg_changed {
                        if active_handle.as_ref().is_some_and(|h| h.paused) {
                            if prev_route_id != new_settings.selected_route_id
                                || (new_settings.selected_route_id == "auto"
                                    && prev_pref_excl != new_settings.prefer_exclusive_route)
                            {
                                active_route_id = None;
                            }
                        } else if active_handle.as_ref().is_some_and(|h| !h.paused) {
                            let (routes_now, cooldowns_now, rc_opt, rc_pids_now) = {
                                let s = state.lock().unwrap();
                                (
                                    s.routes.clone(),
                                    s.cooldown_route_ids.clone(),
                                    s.rustcord.clone(),
                                    s.rustcord_pids.clone(),
                                )
                            };
                            if let Some(next_route) = resolve_selected_route_with_cooldown(
                                &routes_now,
                                &new_settings,
                                &cooldowns_now,
                            )
                            .cloned()
                            {
                                let force_reload = prev_ipv6 != new_settings.tunnel_ipv6
                                    || prev_gw != new_settings.keep_gateway_direct;
                                if force_reload || active_route_id.as_deref() != Some(next_route.id.as_str()) {
                                    cancel_connect.store(false, Ordering::SeqCst);
                                    if let Ok(mut s) = state.lock() {
                                        s.busy = true;
                                        s.busy_message =
                                            Some(format!("Trocando para {}…", next_route.name));
                                        s.status = TunnelStatus::Connecting;
                                        s.block_alert = None;
                                    }
                                    notify(&state, &mut last_tray_sig);

                                    let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                                        &live_paths,
                                    ))
                                    .unwrap_or_else(|_| "rustcord.exe".into());
                                    let dns_res = resolve_discord_disallowed_ips_detailed(
                                        new_settings.tunnel_ipv6,
                                        new_settings.keep_gateway_direct,
                                    );
                                    let effective_mtu = resolve_effective_mtu(
                                        &next_route.endpoint_host,
                                        session_mtu_cap,
                                        Some(&cancel_connect),
                                        &logger,
                                    );
                                    if let Ok(mut s) = state.lock() {
                                        s.settings.mtu = effective_mtu;
                                    }
                                    let eff_voice_ips = effective_voice_bypass_ips(
                                        &voice_udp_ips,
                                        &next_route.endpoint_host,
                                        new_settings.keep_gateway_direct,
                                        voice_bypass_disabled_for_call,
                                    );
                                    let sanitized_res = sanitize_wireguard_config(
                                        &next_route.raw_config,
                                        &allowed,
                                        &SanitizeOptions {
                                            tunnel_ipv6: new_settings.tunnel_ipv6,
                                            mtu: Some(effective_mtu),
                                            keepalive: Some(10),
                                            disallowed_ips: merge_disallowed_ips(
                                                dns_res.cidr_list,
                                                &eff_voice_ips,
                                            ),
                                        },
                                    );
                                    let mut reload_ok = false;
                                    let mut reload_cancelled =
                                        cancel_connect.load(Ordering::Acquire);
                                    if !reload_cancelled
                                        && let (Ok(sanitized), Some(ref mut handle)) =
                                            (sanitized_res, active_handle.as_mut())
                                    {
                                        let cfg_path = wiresock_config_path(&data_dir);
                                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok() {
                                            ws_tailer.reset_for_new_session();
                                            tailer.clear_zero_flow_stall_streak();
                                            match handle.reload_config(&logger, Some(&cancel_connect))
                                            {
                                                Ok(_) => {
                                                    reload_ok = true;
                                                    voice_bypass_active_on_tunnel =
                                                        !eff_voice_ips.is_empty();
                                                }
                                                Err(e) if e == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                                    reload_cancelled = true;
                                                }
                                                Err(e) => {
                                                    logger.warn(
                                                        "rotas",
                                                        format!("Recarregamento direto falhou ({e}); tentando reinício completo."),
                                                    );
                                                }
                                            }
                                        }
                                    }

                                    if reload_cancelled {
                                        if let Some(h) = active_handle.take() {
                                            let _ = h.stop(&logger);
                                        }
                                        active_route_id = None;
                                        active_route_key_hash = None;
                                        active_route_key_label = None;
                                        active_route_is_shared = false;
                                        active_allowed_apps.clear();
                                        logger.info("ativacao", "Troca de rota cancelada pelo usuário.");
                                        if let Ok(mut s) = state.lock() {
                                            s.busy = false;
                                            s.busy_message = None;
                                            s.active_elapsed_secs = None;
                                            s.economy_countdown_secs = None;
                                            s.status = TunnelStatus::Inactive;
                                            s.last_notice = None;
                                        }
                                    } else if reload_ok {
                                        tailer.reset_stream_timers();
                                        last_flow_log_at = None;
                                        active_route_id = Some(next_route.id.clone());
                                        active_route_key_hash = Some(next_route.key_hash.clone());
                                        active_route_key_label =
                                            Some(next_route.key_badge().to_string());
                                        active_route_is_shared = next_route.is_shared_key;
                                        active_allowed_apps = allowed.clone();
                                        let notice = format!(
                                            "Trocado para {} ({}).",
                                            next_route.name,
                                            next_route.key_badge()
                                        );
                                        logger.info("rotas", notice.clone());
                                        if let Ok(mut s) = state.lock() {
                                            s.busy = false;
                                            s.busy_message = None;
                                            let endpoint = next_route.endpoint_display();
                                            s.status = TunnelStatus::Active {
                                                route_name: next_route.name,
                                                endpoint,
                                                key_hash: next_route.key_hash,
                                                key_label: next_route.key_label,
                                                is_shared_key: next_route.is_shared_key,
                                            };
                                            s.last_notice = Some((notice, false));
                                        }
                                    } else {
                                        if let Some(h) = active_handle.take() {
                                            let _ = h.stop(&logger);
                                        }
                                        let mut restart_settings = new_settings.clone();
                                        restart_settings.selected_route_id = next_route.id.clone();
                                        ws_tailer.reset_for_new_session();
                                        tailer.clear_zero_flow_stall_streak();
                                        cancel_connect.store(false, Ordering::SeqCst);
                                        match activate_flow(
                                            &data_dir,
                                            &restart_settings,
                                            &routes_now,
                                            &[],
                                            &logger,
                                            &state,
                                            &cancel_connect,
                                            session_mtu_cap,
                                            if voice_bypass_disabled_for_call {
                                                &[]
                                            } else {
                                                &voice_udp_ips
                                            },
                                            rc_opt.as_ref(),
                                            None,
                                            &[],
                                        ) {
                                            Ok(act) => {
                                                tailer.reset_stream_timers();
                                                last_flow_log_at = None;
                                                voice_bypass_active_on_tunnel =
                                                    act.voice_bypass_active;
                                                active_route_id = Some(act.route_id);
                                                active_route_key_hash = Some(act.key_hash.clone());
                                                active_route_key_label =
                                                    Some(act.key_label.clone());
                                                active_route_is_shared = act.is_shared_key;
                                                active_allowed_apps = act.allowed_apps;
                                                active_handle = Some(act.handle);
                                                if let Ok(mut s) = state.lock() {
                                                    s.busy = false;
                                                    s.busy_message = None;
                                                    s.rustcord = Some(act.rc_info);
                                                    s.status = TunnelStatus::Active {
                                                        route_name: act.route_name.clone(),
                                                        endpoint: act.endpoint,
                                                        key_hash: act.key_hash,
                                                        key_label: act.key_label.clone(),
                                                        is_shared_key: act.is_shared_key,
                                                    };
                                                    s.last_notice = Some((
                                                        format!(
                                                            "Trocado para {} ({}).",
                                                            act.route_name, act.key_label
                                                        ),
                                                        false,
                                                    ));
                                                }
                                            }
                                            Err(err) if err == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                                logger.info("ativacao", "Troca de rota cancelada pelo usuário.");
                                                if let Ok(mut s) = state.lock() {
                                                    s.busy = false;
                                                    s.busy_message = None;
                                                    s.active_elapsed_secs = None;
                                                    s.economy_countdown_secs = None;
                                                    s.status = TunnelStatus::Inactive;
                                                    s.last_notice = None;
                                                }
                                            }
                                            Err(err) => {
                                                logger.error("ativacao", err.clone());
                                                if let Ok(mut s) = state.lock() {
                                                    s.busy = false;
                                                    s.busy_message = None;
                                                    s.active_elapsed_secs = None;
                                                    s.economy_countdown_secs = None;
                                                    s.status = TunnelStatus::Error(err.clone());
                                                    s.last_notice = Some((err, true));
                                                }
                                            }
                                        }
                                    }
                                    last_env_check = Instant::now();
                                    refresh_logs(&state, &logger);
                                }
                            }
                        }
                    }
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::SetHotkeyPaused(paused) => {
                    if let Ok(mut s) = state.lock() {
                        s.hotkey_paused = paused;
                    }
                    on_tray_sync();
                }
                ControllerCmd::ReportHotkeyConflict(spec) => {
                    logger.warn(
                        "hotkey",
                        format!("Atalho global {spec} já está em uso por outro programa."),
                    );
                    if let Ok(mut s) = state.lock() {
                        s.last_notice = Some((
                            format!("Atalho {spec} já está em uso por outro app."),
                            true,
                        ));
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ImportConf(src) => {
                    match import_custom_conf(&data_dir, &src) {
                        Ok((suggested_id, dedupe_k)) => {
                            let mut routes = load_all_routes(&data_dir);
                            let mut selected_id = suggested_id.clone();
                            let prev_pings: HashMap<String, (Option<u32>, bool, Option<u32>)> = {
                                let s = state.lock().unwrap();
                                s.routes
                                    .iter()
                                    .map(|r| (r.id.clone(), (r.ping_ms, r.ping_tested, r.last_loss_pct)))
                                    .collect()
                            };
                            let mut new_host_to_ping: Option<String> = None;
                            for r in &mut routes {
                                if let Some(&(ms, tested, loss)) = prev_pings.get(&r.id) {
                                    r.ping_ms = ms;
                                    r.ping_tested = tested;
                                    r.last_loss_pct = loss;
                                }
                                if r.id == suggested_id || route_dedupe_key(r) == dedupe_k {
                                    selected_id = r.id.clone();
                                    if !r.ping_tested {
                                        new_host_to_ping = Some(r.endpoint_host.clone());
                                    }
                                }
                            }
                            logger.info("rotas", format!("Perfil .conf importado: {selected_id}"));
                            let updated_settings = {
                                let mut s = state.lock().unwrap();
                                s.routes = routes;
                                s.settings.selected_route_id = selected_id.clone();
                                let _ = save_settings(&data_dir, &s.settings);
                                s.last_notice = Some((
                                    "Arquivo .conf importado e selecionado com sucesso!".into(),
                                    false,
                                ));
                                s.settings.clone()
                            };
                            if let Some(host) = new_host_to_ping {
                                let st_c = Arc::clone(&state);
                                let cb = Arc::clone(&on_ui_repaint);
                                let vis = Arc::clone(&window_visible);
                                thread::spawn(move || {
                                    win32::set_current_thread_below_normal();
                                    let res = ping_host(&host, 2);
                                    if let Ok(mut s) = st_c.lock() {
                                        for r in &mut s.routes {
                                            if r.endpoint_host.eq_ignore_ascii_case(&host) {
                                                r.ping_ms = res.avg_ms;
                                                r.last_loss_pct = Some(res.loss_pct);
                                                r.ping_tested = true;
                                            }
                                        }
                                    }
                                    if vis.load(Ordering::Relaxed) {
                                        cb();
                                    }
                                });
                            }
                            // Hot-switch immediately if tunnel is currently active
                            if active_handle.as_ref().is_some_and(|h| !h.paused)
                                && active_route_id.as_deref() != Some(selected_id.as_str())
                            {
                                let _ = self_tx.send(ControllerCmd::UpdateSettings(updated_settings));
                            } else if active_handle.as_ref().is_some_and(|h| h.paused) {
                                active_route_id = None;
                            }
                        }
                        Err(e) => {
                            logger.warn("rotas", e.clone());
                            if let Ok(mut s) = state.lock() {
                                s.last_notice = Some((e, true));
                            }
                        }
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::RefreshEnvironment => {
                    let is_visible = window_visible.load(Ordering::Relaxed);
                    let (manual, had_rc, had_ws, prev_rc_path, prev_rc_pids, prev_ws, prev_ext, prev_auto, prev_status_ext) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.manual_rustcord_path.clone(),
                            s.rustcord.is_some(),
                            s.wiresock.is_some(),
                            s.rustcord.as_ref().map(|r| r.exe_path.clone()),
                            s.rustcord_pids.clone(),
                            s.wiresock.clone(),
                            s.external_ws.clone(),
                            s.settings.start_with_windows,
                            matches!(s.status, TunnelStatus::ExternalActive { .. }),
                        )
                    };
                    // Single Toolhelp32 snapshot for both rustcord.exe and wiresock-client.exe!
                    let procs = win32::snapshot_processes_by_names(&["rustcord.exe", "wiresock-client.exe"]);
                    let rc_procs: Vec<(u32, Option<PathBuf>)> = procs
                        .iter()
                        .filter(|(n, _, _)| n == "rustcord.exe")
                        .map(|(_, pid, p)| (*pid, p.clone()))
                        .collect();
                    let ws_procs: Vec<(u32, Option<PathBuf>)> = procs
                        .iter()
                        .filter(|(n, _, _)| n == "wiresock-client.exe")
                        .map(|(_, pid, p)| (*pid, p.clone()))
                        .collect();
                    let pids: Vec<u32> = rc_procs.iter().map(|(pid, _)| *pid).collect();

                    // When hidden in tray and both apps are already known, skip disk/PE/SCM checks to protect 1%/0.1% lows!
                    if !is_visible && had_rc && had_ws && ws_procs.is_empty() {
                        if pids != prev_rc_pids {
                            if let Ok(mut s) = state.lock() {
                                s.rustcord_pids = pids;
                            }
                            notify(&state, &mut last_tray_sig);
                        }
                        last_env_check = Instant::now();
                        continue;
                    }

                    let rc = discover_rustcord_with_procs(manual.as_deref(), &rc_procs);
                    let ws = detect_wiresock_sdk();
                    let cfg = wiresock_config_path(&data_dir);
                    let known_pid = active_handle
                        .as_ref()
                        .filter(|h| !h.paused)
                        .map(|h| h.wiresock_pid);
                    let ext = inspect_wiresock_ownership_with_procs(&cfg, known_pid, &ws_procs);
                    let live_rc_paths: Vec<PathBuf> = rc_procs
                        .iter()
                        .filter_map(|(_, p)| p.clone())
                        .collect();
                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                        rc.as_ref().map(|r| r.exe_path.as_path()),
                        &live_rc_paths,
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    let auto_now = autostart::is_enabled();

                    let rc_path_now = rc.as_ref().map(|r| r.exe_path.clone());
                    let mut changed = rc_path_now != prev_rc_path
                        || pids != prev_rc_pids
                        || ws != prev_ws
                        || ext != prev_ext
                        || auto_now != prev_auto;

                    if let Ok(mut s) = state.lock() {
                        if prev_rc_path != rc_path_now {
                            if let Some(ref info) = rc {
                                logger.info(
                                    "discovery",
                                    format!(
                                        "RustCord encontrado ({}) v{} em {}",
                                        info.detected_by,
                                        info.version.as_deref().unwrap_or("?"),
                                        sanitize_path(&info.exe_path.to_string_lossy())
                                    ),
                                );
                            } else {
                                logger.warn("discovery", "RustCord não encontrado automaticamente.");
                            }
                        }
                        s.rustcord = rc;
                        s.rustcord_pids = pids;
                        s.wiresock = ws;
                        s.external_ws = ext.clone();
                        s.generated_allowed_apps = allowed.clone();
                        s.settings.start_with_windows = auto_now;

                        let is_standby = active_handle.as_ref().is_some_and(|h| h.paused);
                        if active_handle.is_none() {
                            if ext.active && !ext.owned {
                                let desc = ext
                                    .description
                                    .unwrap_or_else(|| "instância externa".into());
                                s.status = TunnelStatus::ExternalActive { description: desc };
                                changed = true;
                            } else if prev_status_ext {
                                s.status = TunnelStatus::Inactive;
                                changed = true;
                            }
                        } else if is_standby && ext.active && !ext.owned {
                            // Keep Standby intact when an external WireSock briefly appears; don't overwrite EconomyReleased with Inactive!
                        }
                    }
                    last_env_check = Instant::now();
                    if active_handle
                        .as_ref()
                        .is_some_and(|h| !h.paused && h.started_at.elapsed() >= Duration::from_secs(5))
                        && !active_allowed_apps.is_empty()
                        && allowed_apps_has_new_entry(&active_allowed_apps, &allowed)
                        && tailer.telemetry.watch_phase == WatchPhase::Idle
                        && tailer
                            .telemetry
                            .last_stream_drop_at
                            .is_none_or(|t| Instant::now().saturating_duration_since(t) >= Duration::from_secs(8))
                    {
                        let _ = self_tx.send(ControllerCmd::ReloadAllowedApps);
                    }
                    if changed {
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                    }
                }
                ControllerCmd::PingAllRoutes | ControllerCmd::PingAllRoutesSilent => {
                    let is_silent = matches!(cmd, ControllerCmd::PingAllRoutesSilent);
                    let routes_snap = state.lock().unwrap().routes.clone();
                    if routes_snap.is_empty() || ping_result_rx.is_some() {
                        continue;
                    }
                    // Deduplicate ICMP probes by unique endpoint host (8 routes -> 5 probes!)
                    let mut unique_hosts: Vec<String> = Vec::new();
                    for r in &routes_snap {
                        if !unique_hosts
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(&r.endpoint_host))
                        {
                            unique_hosts.push(r.endpoint_host.clone());
                        }
                    }
                    ping_silent = is_silent;
                    let count = if is_silent { 1 } else { 2 };
                    if !is_silent {
                        logger.info(
                            "ping",
                            format!(
                                "Testando latência ICMP nativa de {} servidores ({} rotas)…",
                                unique_hosts.len(),
                                routes_snap.len()
                            ),
                        );
                    }
                    let (ptx, prx) = mpsc::channel();
                    ping_remaining = unique_hosts.len();
                    ping_result_rx = Some(prx);
                    if !is_silent {
                        if let Ok(mut s) = state.lock() {
                            s.pinging = true;
                        }
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                    }

                    for host in unique_hosts {
                        let tx_i = ptx.clone();
                        thread::spawn(move || {
                            win32::set_current_thread_below_normal();
                            let res = ping_host(&host, count);
                            let _ = tx_i.send((host, res.avg_ms, res.loss_pct));
                        });
                    }
                }
                ControllerCmd::LaunchRustCord => {
                    let rc = state.lock().unwrap().rustcord.clone().or_else(|| {
                        let manual = state.lock().unwrap().settings.manual_rustcord_path.clone();
                        discover_rustcord(manual.as_deref())
                    });
                    match rc {
                        Some(info) => match launch_rustcord_native(&info.exe_path) {
                            Ok(()) => {
                                logger.info("rustcord", "RustCord iniciado em modo nativo (sem --disable-quic).");
                                if let Ok(mut s) = state.lock() {
                                    s.last_notice = Some(("RustCord iniciado.".into(), false));
                                }
                            }
                            Err(e) => {
                                logger.error("rustcord", e.clone());
                                if let Ok(mut s) = state.lock() {
                                    s.last_notice = Some((e, true));
                                }
                            }
                        },
                        None => {
                            let msg = "RustCord não encontrado. Clique em 'Localizar RustCord' no topo.";
                            logger.warn("rustcord", msg);
                            if let Ok(mut s) = state.lock() {
                                s.last_notice = Some((msg.into(), true));
                            }
                        }
                    }
                    last_env_check = Instant::now() - Duration::from_secs(60);
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ToggleTunnel => {
                    if let Some(ref h) = active_handle {
                        if h.paused {
                            let lock_cont = !matches!(tailer.telemetry.watch_phase, WatchPhase::Idle);
                            let _ = self_tx.send(ControllerCmd::ResumeFromStandby {
                                reason: "Religando túnel…".into(),
                                lock_continuous: lock_cont,
                                is_freeze_recovery: false,
                            });
                        } else {
                            let _ = self_tx.send(ControllerCmd::DeactivateTunnel {
                                economy_reason: None,
                            });
                        }
                    } else {
                        let _ = self_tx.send(ControllerCmd::ActivateTunnel { auto_armed: false });
                    }
                }
                ControllerCmd::ActivateTunnel { auto_armed } => {
                    if let Some(ref h) = active_handle {
                        if h.paused {
                            let lock_cont = !matches!(tailer.telemetry.watch_phase, WatchPhase::Idle);
                            let _ = self_tx.send(ControllerCmd::ResumeFromStandby {
                                reason: "Religando túnel…".into(),
                                lock_continuous: lock_cont,
                                is_freeze_recovery: false,
                            });
                        }
                        continue;
                    }
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some("Preparando túnel para RustCord…".into());
                        s.status = TunnelStatus::Connecting;
                        s.block_alert = None;
                        s.last_notice = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    let (settings, routes, cooldowns, cached_rc, cached_ws, cached_pids) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.clone(),
                            s.routes.clone(),
                            s.cooldown_route_ids.clone(),
                            s.rustcord.clone(),
                            s.wiresock.clone(),
                            s.rustcord_pids.clone(),
                        )
                    };
                    // Capture voice UDP IP right before activating if user clicked immediately after joining call.
                    if voice_udp_ips.is_empty() && !voice_bypass_disabled_for_call {
                        let rc_pids = if cached_pids.is_empty() {
                            running_rustcord_pids()
                        } else {
                            cached_pids.clone()
                        };
                        let captured = try_capture_voice_udp_ips(
                            &rc_pids,
                            &tailer.telemetry.watch_phase,
                            tailer.telemetry.voice_connected,
                        );
                        if !captured.is_empty() {
                            let list: Vec<String> = captured.iter().map(|ip| ip.to_string()).collect();
                            logger.info(
                                "config",
                                format!(
                                    "IP de voz detectado para rota direta (ping baixo durante a live): {}",
                                    list.join(", ")
                                ),
                            );
                            if let Ok(mut s) = state.lock() {
                                s.voice_direct_ips = list;
                            }
                            voice_udp_ips = captured;
                        }
                    }
                    // Reset WireSock runtime log cursor BEFORE starting so startup lines are captured from byte 0
                    cancel_connect.store(false, Ordering::SeqCst);
                    ws_tailer.reset_for_new_session();
                    tailer.clear_zero_flow_stall_streak();
                    let result = activate_flow(
                        &data_dir,
                        &settings,
                        &routes,
                        &cooldowns,
                        &logger,
                        &state,
                        &cancel_connect,
                        session_mtu_cap,
                        if voice_bypass_disabled_for_call {
                            &[]
                        } else {
                            &voice_udp_ips
                        },
                        cached_rc.as_ref(),
                        cached_ws.as_ref(),
                        &cached_pids,
                    );

                    match result {
                        Ok(act) => {
                            tailer.reset_stream_timers();
                            last_flow_log_at = None;
                            reload_voice_bypass_attempted = false;
                            auto_triggered_for_stream = None;
                            tunnel_auto_armed_for_call = auto_armed;
                            needs_voice_resync = false;
                            voice_left_at = None;
                            rustcord_seen_while_active = !cached_pids.is_empty();
                            rustcord_closed_since = None;
                            last_shared_ip_check = None;
                            adaptive_locked_continuous = false;
                            standby_recovery_count = 0;
                            standby_idle_since = None;
                            stream_seen_while_active = !matches!(tailer.telemetry.watch_phase, WatchPhase::Idle);
                            active_idle_since = None;
                            voice_bypass_active_on_tunnel = act.voice_bypass_active;
                            active_route_id = Some(act.route_id.clone());
                            active_route_key_hash = Some(act.key_hash.clone());
                            active_route_key_label = Some(act.key_label.clone());
                            active_route_is_shared = act.is_shared_key;
                            active_allowed_apps = act.allowed_apps;
                            active_handle = Some(act.handle);
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.rustcord = Some(act.rc_info);
                                s.rustcord_pids = act.rc_pids;
                                s.status = TunnelStatus::Active {
                                    route_name: act.route_name.clone(),
                                    endpoint: act.endpoint,
                                    key_hash: act.key_hash,
                                    key_label: act.key_label.clone(),
                                    is_shared_key: act.is_shared_key,
                                };
                                s.last_notice = Some((
                                    if auto_armed {
                                        format!(
                                            "Túnel pré-armado ({}) — voz direta com ping baixo!",
                                            act.route_name
                                        )
                                    } else {
                                        format!(
                                            "Túnel ativo para RustCord: {} ({}).",
                                            act.route_name, act.key_label
                                        )
                                    },
                                    false,
                                ));
                            }
                        }
                        Err(err) if err == crate::wiresock::CONNECT_CANCELLED_ERR => {
                            logger.info("ativacao", "Conexão cancelada pelo usuário.");
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.status = TunnelStatus::Inactive;
                                s.last_notice = None;
                            }
                        }
                        Err(err) => {
                            logger.error("ativacao", err.clone());
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.status = TunnelStatus::Error(err.clone());
                                s.last_notice = Some((err, true));
                            }
                        }
                    }
                    last_env_check = Instant::now();
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::SwitchToNextRoute {
                    avoid_current,
                    auto_reason,
                } => {
                    let (mut settings_now, routes_now, cooldowns_now) = {
                        let s = state.lock().unwrap();
                        (s.settings.clone(), s.routes.clone(), s.cooldown_route_ids.clone())
                    };
                    let current_route =
                        resolve_selected_route_with_cooldown(&routes_now, &settings_now, &cooldowns_now)
                            .cloned();
                    let current_key_hash = active_route_key_hash
                        .clone()
                        .or_else(|| current_route.as_ref().map(|r| r.key_hash.clone()))
                        .unwrap_or_default();
                    let current_key_label = active_route_key_label
                        .clone()
                        .or_else(|| current_route.as_ref().map(|r| r.key_badge().to_string()))
                        .unwrap_or_else(|| "atual".into());

                    if let Some(ref reason) = auto_reason {
                        crate::ping::invalidate_mtu_cache();
                        if let Some(ref rid) = active_route_id {
                            route_cooldowns.insert(rid.clone(), Instant::now());
                        }
                        let now_f = Instant::now();
                        failover_timestamps.retain(|t| {
                            now_f.saturating_duration_since(*t) < Duration::from_secs(300)
                        });
                        failover_timestamps.push(now_f);
                        let reason_low = reason.to_ascii_lowercase();
                        if session_mtu_cap > crate::ping::SAFE_WG_MTU
                            && (failover_timestamps.len() >= 2
                                || reason_low.contains("handshake")
                                || reason_low.contains("travad"))
                        {
                            session_mtu_cap = crate::ping::SAFE_WG_MTU;
                            logger.info(
                                "config",
                                "Ativando MTU de segurança (1280) após instabilidade/falha de handshake.",
                            );
                        }
                        if let Ok(mut s) = state.lock() {
                            s.failover_count = s.failover_count.saturating_add(1);
                            s.cooldown_route_ids = route_cooldowns.keys().cloned().collect();
                        }
                    }

                    let mut avoided_after = settings_now.avoided_key_hashes.clone();
                    if avoid_current
                        && !current_key_hash.is_empty()
                        && !avoided_after
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(&current_key_hash))
                    {
                        avoided_after.push(current_key_hash.clone());
                    }

                    let cooldown_keys: Vec<String> = route_cooldowns.keys().cloned().collect();
                    let Some(next_route) = pick_next_route_with_cooldown(
                        &routes_now,
                        &current_key_hash,
                        &avoided_after,
                        &cooldown_keys,
                    )
                    .cloned() else {
                        let msg = "Não há outra chave livre disponível (clique em 'Limpar' nas evitadas).".to_string();
                        logger.warn("rotas", msg.clone());
                        if let Ok(mut s) = state.lock() {
                            s.last_notice = Some((msg, true));
                        }
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                        continue;
                    };

                    settings_now.avoided_key_hashes = avoided_after;
                    if auto_reason.is_none() {
                        settings_now.selected_route_id = next_route.id.clone();
                        let _ = save_settings(&data_dir, &settings_now);
                    }
                    if let Ok(mut s) = state.lock() {
                        s.settings = settings_now.clone();
                    }

                    if active_handle.is_none() {
                        let msg = if avoid_current {
                            format!(
                                "{current_key_label} marcada como evitada. Próxima rota pronta: {} ({}).",
                                next_route.name,
                                next_route.key_badge()
                            )
                        } else {
                            format!(
                                "Rota alterada para: {} ({}).",
                                next_route.name,
                                next_route.key_badge()
                            )
                        };
                        logger.info("rotas", msg.clone());
                        if let Ok(mut s) = state.lock() {
                            s.last_notice = Some((msg, false));
                        }
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                        continue;
                    }

                    // Active tunnel: prefer hot reload through our Rust supervisor (no permission prompt)!
                    cancel_connect.store(false, Ordering::SeqCst);
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some(format!(
                            "{} → {}…",
                            auto_reason.as_deref().unwrap_or("Trocando rota"),
                            next_route.name
                        ));
                        s.status = TunnelStatus::Connecting;
                        s.block_alert = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    let (rc_opt, rc_pids_now) = {
                        let s = state.lock().unwrap();
                        (s.rustcord.clone(), s.rustcord_pids.clone())
                    };
                    let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                        &live_paths,
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    let dns_res = resolve_discord_disallowed_ips_detailed(
                        settings_now.tunnel_ipv6,
                        settings_now.keep_gateway_direct,
                    );
                    let effective_mtu = resolve_effective_mtu(
                        &next_route.endpoint_host,
                        session_mtu_cap,
                        Some(&cancel_connect),
                        &logger,
                    );
                    if let Ok(mut s) = state.lock() {
                        s.settings.mtu = effective_mtu;
                    }
                    let eff_voice_ips = effective_voice_bypass_ips(
                        &voice_udp_ips,
                        &next_route.endpoint_host,
                        settings_now.keep_gateway_direct,
                        voice_bypass_disabled_for_call,
                    );
                    let sanitized_res = sanitize_wireguard_config(
                        &next_route.raw_config,
                        &allowed,
                        &SanitizeOptions {
                            tunnel_ipv6: settings_now.tunnel_ipv6,
                            mtu: Some(effective_mtu),
                            keepalive: Some(10),
                            disallowed_ips: merge_disallowed_ips(
                                dns_res.cidr_list,
                                &eff_voice_ips,
                            ),
                        },
                    );
                    let mut reload_ok = false;
                    let mut reload_cancelled = cancel_connect.load(Ordering::Acquire);
                    if !reload_cancelled
                        && let (Ok(sanitized), Some(ref mut handle)) =
                            (sanitized_res, active_handle.as_mut())
                    {
                        let cfg_path = wiresock_config_path(&data_dir);
                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok() {
                            // Capture reload startup lines from byte 0
                            ws_tailer.reset_for_new_session();
                            tailer.clear_zero_flow_stall_streak();
                            match handle.reload_config(&logger, Some(&cancel_connect)) {
                                Ok(_) => {
                                    reload_ok = true;
                                    voice_bypass_active_on_tunnel = !eff_voice_ips.is_empty();
                                }
                                Err(e) if e == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                    reload_cancelled = true;
                                }
                                Err(e) => {
                                    logger.warn(
                                        "failover",
                                        format!("Recarregamento direto falhou ({e}); tentando reinício completo."),
                                    );
                                }
                            }
                        }
                    }

                    if reload_cancelled {
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        logger.info("ativacao", "Troca de rota cancelada pelo usuário.");
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.active_elapsed_secs = None;
                            s.economy_countdown_secs = None;
                            s.status = TunnelStatus::Inactive;
                            s.last_notice = None;
                        }
                    } else if reload_ok {
                        tailer.reset_stream_timers();
                        last_flow_log_at = None;
                        active_route_id = Some(next_route.id.clone());
                        active_route_key_hash = Some(next_route.key_hash.clone());
                        active_route_key_label = Some(next_route.key_badge().to_string());
                        active_route_is_shared = next_route.is_shared_key;
                        active_allowed_apps = allowed.clone();
                        let notice = if let Some(r) = auto_reason {
                            format!("{r} → agora em {} ({})", next_route.name, next_route.key_badge())
                        } else if avoid_current {
                            format!("{current_key_label} evitada → {} ({})", next_route.name, next_route.key_badge())
                        } else {
                            format!("Trocado para {} ({})", next_route.name, next_route.key_badge())
                        };
                        logger.info("rotas", notice.clone());
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            let endpoint = next_route.endpoint_display();
                            s.status = TunnelStatus::Active {
                                route_name: next_route.name,
                                endpoint,
                                key_hash: next_route.key_hash,
                                key_label: next_route.key_label,
                                is_shared_key: next_route.is_shared_key,
                            };
                            s.last_notice = Some((notice, false));
                        }
                    } else {
                        // Supervisor died — fallback to full stop+start
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        let mut restart_settings = settings_now.clone();
                        restart_settings.selected_route_id = next_route.id.clone();
                        ws_tailer.reset_for_new_session();
                        tailer.clear_zero_flow_stall_streak();
                        cancel_connect.store(false, Ordering::SeqCst);
                        match activate_flow(
                            &data_dir,
                            &restart_settings,
                            &routes_now,
                            &[],
                            &logger,
                            &state,
                            &cancel_connect,
                            session_mtu_cap,
                            if voice_bypass_disabled_for_call {
                                &[]
                            } else {
                                &voice_udp_ips
                            },
                            rc_opt.as_ref(),
                            None,
                            &[],
                        ) {
                            Ok(act) => {
                                tailer.reset_stream_timers();
                                last_flow_log_at = None;
                                voice_bypass_active_on_tunnel = act.voice_bypass_active;
                                active_route_id = Some(act.route_id);
                                active_route_key_hash = Some(act.key_hash.clone());
                                active_route_key_label = Some(act.key_label.clone());
                                active_route_is_shared = act.is_shared_key;
                                active_allowed_apps = act.allowed_apps;
                                active_handle = Some(act.handle);
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.rustcord = Some(act.rc_info);
                                    s.status = TunnelStatus::Active {
                                        route_name: act.route_name.clone(),
                                        endpoint: act.endpoint,
                                        key_hash: act.key_hash,
                                        key_label: act.key_label.clone(),
                                        is_shared_key: act.is_shared_key,
                                    };
                                    s.last_notice = Some((
                                        format!("Trocado para {} ({}).", act.route_name, act.key_label),
                                        false,
                                    ));
                                }
                            }
                            Err(err) if err == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                logger.info("ativacao", "Troca de rota cancelada pelo usuário.");
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.status = TunnelStatus::Inactive;
                                    s.last_notice = None;
                                }
                            }
                            Err(err) => {
                                logger.error("ativacao", err.clone());
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.status = TunnelStatus::Error(err.clone());
                                    s.last_notice = Some((err, true));
                                }
                            }
                        }
                    }
                    last_env_check = Instant::now();
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::StepDownMtu { next_mtu, reason } => {
                    if !active_handle.as_ref().is_some_and(|h| !h.paused) {
                        continue;
                    }
                    let target_mtu =
                        next_mtu.clamp(crate::ping::SAFE_WG_MTU, crate::ping::DEFAULT_WG_MTU);
                    session_mtu_cap = session_mtu_cap.min(target_mtu);
                    last_mtu_stepdown_at = Some(Instant::now());

                    let (settings_now, routes_now, cooldowns_now, rc_opt, rc_pids_now) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.clone(),
                            s.routes.clone(),
                            s.cooldown_route_ids.clone(),
                            s.rustcord.clone(),
                            s.rustcord_pids.clone(),
                        )
                    };
                    let Some(route) = active_route_id
                        .as_ref()
                        .and_then(|rid| routes_now.iter().find(|r| &r.id == rid))
                        .or_else(|| {
                            resolve_selected_route_with_cooldown(
                                &routes_now,
                                &settings_now,
                                &cooldowns_now,
                            )
                        })
                        .cloned()
                    else {
                        continue;
                    };

                    crate::ping::record_wg_mtu_ceiling(&route.endpoint_host, target_mtu);
                    cancel_connect.store(false, Ordering::SeqCst);
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message =
                            Some(format!("Ajustando MTU automático para {target_mtu}…"));
                        s.status = TunnelStatus::Connecting;
                        s.block_alert = None;
                        s.settings.mtu = target_mtu;
                    }
                    notify(&state, &mut last_tray_sig);

                    let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                        &live_paths,
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    let dns_res = resolve_discord_disallowed_ips_detailed(
                        settings_now.tunnel_ipv6,
                        settings_now.keep_gateway_direct,
                    );
                    let eff_voice_ips = effective_voice_bypass_ips(
                        &voice_udp_ips,
                        &route.endpoint_host,
                        settings_now.keep_gateway_direct,
                        voice_bypass_disabled_for_call,
                    );
                    let sanitized_res = sanitize_wireguard_config(
                        &route.raw_config,
                        &allowed,
                        &SanitizeOptions {
                            tunnel_ipv6: settings_now.tunnel_ipv6,
                            mtu: Some(target_mtu),
                            keepalive: Some(10),
                            disallowed_ips: merge_disallowed_ips(
                                dns_res.cidr_list,
                                &eff_voice_ips,
                            ),
                        },
                    );
                    let mut reload_ok = false;
                    let mut reload_cancelled = cancel_connect.load(Ordering::Acquire);
                    if !reload_cancelled
                        && let (Ok(sanitized), Some(ref mut handle)) =
                            (sanitized_res, active_handle.as_mut())
                    {
                        let cfg_path = wiresock_config_path(&data_dir);
                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok() {
                            ws_tailer.reset_for_new_session();
                            tailer.clear_zero_flow_stall_streak();
                            match handle.reload_config(&logger, Some(&cancel_connect)) {
                                Ok(_) => {
                                    reload_ok = true;
                                    voice_bypass_active_on_tunnel = !eff_voice_ips.is_empty();
                                }
                                Err(e) if e == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                    reload_cancelled = true;
                                }
                                Err(e) => {
                                    logger.warn(
                                        "config",
                                        format!("Recarregamento para ajuste de MTU falhou ({e}); tentando reinício completo."),
                                    );
                                }
                            }
                        }
                    }

                    if reload_cancelled {
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        logger.info("ativacao", "Ajuste de MTU cancelado pelo usuário.");
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.active_elapsed_secs = None;
                            s.economy_countdown_secs = None;
                            s.status = TunnelStatus::Inactive;
                            s.last_notice = None;
                        }
                    } else if reload_ok {
                        active_allowed_apps = allowed.clone();
                        tailer.reset_stream_timers();
                        last_flow_log_at = None;
                        logger.info(
                            "config",
                            format!(
                                "PLPMTUD passivo: MTU reduzido para {target_mtu} em {} ({}) — {reason}",
                                route.name,
                                route.key_badge()
                            ),
                        );
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.settings.mtu = target_mtu;
                            let endpoint = route.endpoint_display();
                            s.status = TunnelStatus::Active {
                                route_name: route.name,
                                endpoint,
                                key_hash: route.key_hash,
                                key_label: route.key_label,
                                is_shared_key: route.is_shared_key,
                            };
                            s.last_notice = Some((
                                format!("MTU ajustado automaticamente para {target_mtu} na rota atual."),
                                false,
                            ));
                        }
                    } else {
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        let mut restart_settings = settings_now;
                        restart_settings.selected_route_id = route.id.clone();
                        ws_tailer.reset_for_new_session();
                        tailer.clear_zero_flow_stall_streak();
                        cancel_connect.store(false, Ordering::SeqCst);
                        match activate_flow(
                            &data_dir,
                            &restart_settings,
                            &routes_now,
                            &[],
                            &logger,
                            &state,
                            &cancel_connect,
                            session_mtu_cap,
                            if voice_bypass_disabled_for_call {
                                &[]
                            } else {
                                &voice_udp_ips
                            },
                            rc_opt.as_ref(),
                            None,
                            &[],
                        ) {
                            Ok(act) => {
                                tailer.reset_stream_timers();
                                last_flow_log_at = None;
                                voice_bypass_active_on_tunnel = act.voice_bypass_active;
                                active_route_id = Some(act.route_id);
                                active_route_key_hash = Some(act.key_hash.clone());
                                active_route_key_label = Some(act.key_label.clone());
                                active_route_is_shared = act.is_shared_key;
                                active_allowed_apps = act.allowed_apps;
                                active_handle = Some(act.handle);
                                logger.info(
                                    "config",
                                    format!(
                                        "PLPMTUD passivo: MTU reduzido para {target_mtu} em {} ({}) — {reason}",
                                        act.route_name, act.key_label
                                    ),
                                );
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.rustcord = Some(act.rc_info);
                                    s.status = TunnelStatus::Active {
                                        route_name: act.route_name,
                                        endpoint: act.endpoint,
                                        key_hash: act.key_hash,
                                        key_label: act.key_label,
                                        is_shared_key: act.is_shared_key,
                                    };
                                    s.last_notice = Some((
                                        format!("MTU ajustado automaticamente para {target_mtu} na rota atual."),
                                        false,
                                    ));
                                }
                            }
                            Err(err) if err == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                logger.info("ativacao", "Ajuste de MTU cancelado pelo usuário.");
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.status = TunnelStatus::Inactive;
                                    s.last_notice = None;
                                }
                            }
                            Err(err) => {
                                logger.error("ativacao", err.clone());
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.status = TunnelStatus::Error(err.clone());
                                    s.last_notice = Some((err, true));
                                }
                            }
                        }
                    }
                    last_env_check = Instant::now();
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ReloadVoiceBypass => {
                    let drop_recent = tailer
                        .telemetry
                        .last_stream_drop_at
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(8));
                    let handle_fresh = active_handle
                        .as_ref()
                        .is_some_and(|h| h.started_at.elapsed() < Duration::from_secs(5));
                    if !active_handle.as_ref().is_some_and(|h| !h.paused)
                        || voice_bypass_disabled_for_call
                        || voice_bypass_active_on_tunnel
                        || voice_udp_ips.is_empty()
                        || tailer.telemetry.watch_phase != WatchPhase::Idle
                        || drop_recent
                        || handle_fresh
                    {
                        continue;
                    }
                    reload_voice_bypass_attempted = true;
                    let (settings_now, routes_now, cooldowns_now, rc_opt, rc_pids_now) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.clone(),
                            s.routes.clone(),
                            s.cooldown_route_ids.clone(),
                            s.rustcord.clone(),
                            s.rustcord_pids.clone(),
                        )
                    };
                    let Some(route) = active_route_id
                        .as_ref()
                        .and_then(|rid| routes_now.iter().find(|r| &r.id == rid))
                        .or_else(|| {
                            resolve_selected_route_with_cooldown(
                                &routes_now,
                                &settings_now,
                                &cooldowns_now,
                            )
                        })
                        .cloned()
                    else {
                        continue;
                    };
                    let eff_voice_ips = effective_voice_bypass_ips(
                        &voice_udp_ips,
                        &route.endpoint_host,
                        settings_now.keep_gateway_direct,
                        false,
                    );
                    if eff_voice_ips.is_empty() {
                        continue;
                    }
                    let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                        &live_paths,
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    let dns_res = resolve_discord_disallowed_ips_detailed(
                        settings_now.tunnel_ipv6,
                        settings_now.keep_gateway_direct,
                    );
                    let target_mtu = settings_now.mtu.clamp(
                        crate::ping::SAFE_WG_MTU,
                        crate::ping::DEFAULT_WG_MTU,
                    );
                    if let Ok(sanitized) = sanitize_wireguard_config(
                        &route.raw_config,
                        &allowed,
                        &SanitizeOptions {
                            tunnel_ipv6: settings_now.tunnel_ipv6,
                            mtu: Some(target_mtu),
                            keepalive: Some(10),
                            disallowed_ips: merge_disallowed_ips(dns_res.cidr_list, &eff_voice_ips),
                        },
                    ) {
                        let cfg_path = wiresock_config_path(&data_dir);
                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok()
                            && let Some(ref mut handle) = active_handle
                        {
                            ws_tailer.reset_for_new_session();
                            if handle.reload_config(&logger, None).is_ok() {
                                voice_bypass_active_on_tunnel = true;
                                active_allowed_apps = allowed.clone();
                                logger.info(
                                    "config",
                                    format!(
                                        "Voz direta aplicada no túnel ativo: {}",
                                        eff_voice_ips
                                            .iter()
                                            .map(|ip| ip.to_string())
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ),
                                );
                                refresh_logs(&state, &logger);
                                notify(&state, &mut last_tray_sig);
                            }
                        }
                    }
                }
                ControllerCmd::ReloadAllowedApps => {
                    let can_reload = active_handle
                        .as_ref()
                        .is_some_and(|h| !h.paused && h.started_at.elapsed() >= Duration::from_secs(5))
                        && tailer.telemetry.watch_phase == WatchPhase::Idle
                        && tailer
                            .telemetry
                            .last_stream_drop_at
                            .is_none_or(|t| Instant::now().saturating_duration_since(t) >= Duration::from_secs(8));
                    if !can_reload {
                        continue;
                    }
                    let (settings_now, routes_now, cooldowns_now, rc_opt, rc_pids_now) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.clone(),
                            s.routes.clone(),
                            s.cooldown_route_ids.clone(),
                            s.rustcord.clone(),
                            s.rustcord_pids.clone(),
                        )
                    };
                    let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                        &live_paths,
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    if !allowed_apps_has_new_entry(&active_allowed_apps, &allowed) {
                        continue;
                    }
                    let Some(route) = active_route_id
                        .as_ref()
                        .and_then(|rid| routes_now.iter().find(|r| &r.id == rid))
                        .or_else(|| {
                            resolve_selected_route_with_cooldown(
                                &routes_now,
                                &settings_now,
                                &cooldowns_now,
                            )
                        })
                        .cloned()
                    else {
                        continue;
                    };
                    let dns_res = resolve_discord_disallowed_ips_detailed(
                        settings_now.tunnel_ipv6,
                        settings_now.keep_gateway_direct,
                    );
                    let eff_voice_ips = effective_voice_bypass_ips(
                        &voice_udp_ips,
                        &route.endpoint_host,
                        settings_now.keep_gateway_direct,
                        voice_bypass_disabled_for_call,
                    );
                    let target_mtu = settings_now.mtu.clamp(
                        crate::ping::SAFE_WG_MTU,
                        crate::ping::DEFAULT_WG_MTU,
                    );
                    if let Ok(sanitized) = sanitize_wireguard_config(
                        &route.raw_config,
                        &allowed,
                        &SanitizeOptions {
                            tunnel_ipv6: settings_now.tunnel_ipv6,
                            mtu: Some(target_mtu),
                            keepalive: Some(10),
                            disallowed_ips: merge_disallowed_ips(dns_res.cidr_list, &eff_voice_ips),
                        },
                    ) {
                        let cfg_path = wiresock_config_path(&data_dir);
                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok()
                            && let Some(ref mut handle) = active_handle
                        {
                            ws_tailer.reset_for_new_session();
                            if handle.reload_config(&logger, None).is_ok() {
                                active_allowed_apps = allowed.clone();
                                if let Ok(mut s) = state.lock() {
                                    s.generated_allowed_apps = allowed;
                                }
                                logger.info(
                                    "config",
                                    "Executável vivo do RustCord atualizado em segundo plano — túnel recarregado sem reiniciar o RustCord.",
                                );
                                refresh_logs(&state, &logger);
                                notify(&state, &mut last_tray_sig);
                            }
                        }
                    }
                }
                ControllerCmd::DisableVoiceDirectBypass { reason } => {
                    if !active_handle.as_ref().is_some_and(|h| !h.paused)
                        || !voice_bypass_active_on_tunnel
                    {
                        continue;
                    }
                    voice_bypass_disabled_for_call = true;
                    voice_bypass_active_on_tunnel = false;
                    logger.warn("config", reason);

                    let (settings_now, routes_now, cooldowns_now, rc_opt, rc_pids_now) = {
                        let mut s = state.lock().unwrap();
                        s.voice_direct_ips.clear();
                        (
                            s.settings.clone(),
                            s.routes.clone(),
                            s.cooldown_route_ids.clone(),
                            s.rustcord.clone(),
                            s.rustcord_pids.clone(),
                        )
                    };
                    let Some(route) = active_route_id
                        .as_ref()
                        .and_then(|rid| routes_now.iter().find(|r| &r.id == rid))
                        .or_else(|| {
                            resolve_selected_route_with_cooldown(
                                &routes_now,
                                &settings_now,
                                &cooldowns_now,
                            )
                        })
                        .cloned()
                    else {
                        continue;
                    };

                    cancel_connect.store(false, Ordering::SeqCst);
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some("Incluindo voz no túnel para liberar o vídeo…".into());
                        s.status = TunnelStatus::Connecting;
                        s.block_alert = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                    let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                        &live_paths,
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    let dns_res = resolve_discord_disallowed_ips_detailed(
                        settings_now.tunnel_ipv6,
                        settings_now.keep_gateway_direct,
                    );
                    let target_mtu = settings_now.mtu.clamp(
                        crate::ping::SAFE_WG_MTU,
                        crate::ping::DEFAULT_WG_MTU,
                    );
                    let sanitized_res = sanitize_wireguard_config(
                        &route.raw_config,
                        &allowed,
                        &SanitizeOptions {
                            tunnel_ipv6: settings_now.tunnel_ipv6,
                            mtu: Some(target_mtu),
                            keepalive: Some(10),
                            disallowed_ips: dns_res.cidr_list,
                        },
                    );
                    let mut reload_ok = false;
                    let mut reload_cancelled = cancel_connect.load(Ordering::Acquire);
                    if !reload_cancelled
                        && let (Ok(sanitized), Some(ref mut handle)) =
                            (sanitized_res, active_handle.as_mut())
                    {
                        let cfg_path = wiresock_config_path(&data_dir);
                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok() {
                            ws_tailer.reset_for_new_session();
                            tailer.clear_zero_flow_stall_streak();
                            match handle.reload_config(&logger, Some(&cancel_connect)) {
                                Ok(_) => reload_ok = true,
                                Err(e) if e == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                    reload_cancelled = true;
                                }
                                Err(e) => {
                                    logger.warn(
                                        "config",
                                        format!("Recarregamento sem exceção de voz falhou ({e}); reiniciando túnel."),
                                    );
                                }
                            }
                        }
                    }

                    if reload_cancelled {
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.active_elapsed_secs = None;
                            s.economy_countdown_secs = None;
                            s.status = TunnelStatus::Inactive;
                            s.last_notice = None;
                        }
                    } else if reload_ok {
                        active_allowed_apps = allowed.clone();
                        tailer.reset_stream_timers();
                        last_flow_log_at = None;
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            let endpoint = route.endpoint_display();
                            s.status = TunnelStatus::Active {
                                route_name: route.name,
                                endpoint,
                                key_hash: route.key_hash,
                                key_label: route.key_label,
                                is_shared_key: route.is_shared_key,
                            };
                            s.last_notice = Some((
                                "Voz incluída no túnel nesta chamada para liberar o vídeo.".into(),
                                false,
                            ));
                        }
                    } else {
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        let mut restart_settings = settings_now;
                        restart_settings.selected_route_id = route.id.clone();
                        ws_tailer.reset_for_new_session();
                        tailer.clear_zero_flow_stall_streak();
                        cancel_connect.store(false, Ordering::SeqCst);
                        match activate_flow(
                            &data_dir,
                            &restart_settings,
                            &routes_now,
                            &[],
                            &logger,
                            &state,
                            &cancel_connect,
                            session_mtu_cap,
                            &[],
                            rc_opt.as_ref(),
                            None,
                            &[],
                        ) {
                            Ok(act) => {
                                tailer.reset_stream_timers();
                                last_flow_log_at = None;
                                voice_bypass_active_on_tunnel = act.voice_bypass_active;
                                active_route_id = Some(act.route_id);
                                active_route_key_hash = Some(act.key_hash.clone());
                                active_route_key_label = Some(act.key_label.clone());
                                active_route_is_shared = act.is_shared_key;
                                active_allowed_apps = act.allowed_apps;
                                active_handle = Some(act.handle);
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.rustcord = Some(act.rc_info);
                                    s.status = TunnelStatus::Active {
                                        route_name: act.route_name,
                                        endpoint: act.endpoint,
                                        key_hash: act.key_hash,
                                        key_label: act.key_label,
                                        is_shared_key: act.is_shared_key,
                                    };
                                    s.last_notice = Some((
                                        "Voz incluída no túnel nesta chamada para liberar o vídeo.".into(),
                                        false,
                                    ));
                                }
                            }
                            Err(err) if err == crate::wiresock::CONNECT_CANCELLED_ERR => {
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.status = TunnelStatus::Inactive;
                                    s.last_notice = None;
                                }
                            }
                            Err(err) => {
                                logger.error("ativacao", err.clone());
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.status = TunnelStatus::Error(err.clone());
                                    s.last_notice = Some((err, true));
                                }
                            }
                        }
                    }
                    last_env_check = Instant::now();
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ToggleAvoidKey {
                    key_hash,
                    label,
                    switch_if_active,
                } => {
                    if key_hash.is_empty() {
                        continue;
                    }
                    let is_active_key = active_handle.as_ref().is_some_and(|h| !h.paused)
                        && active_route_key_hash
                            .as_deref()
                            .map(|h| h.eq_ignore_ascii_case(&key_hash))
                            .unwrap_or(false);
                    let currently_avoided = state
                        .lock()
                        .unwrap()
                        .settings
                        .avoided_key_hashes
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(&key_hash));
                    if !currently_avoided && switch_if_active && is_active_key {
                        let _ = self_tx.send(ControllerCmd::SwitchToNextRoute {
                            avoid_current: true,
                            auto_reason: None,
                        });
                        continue;
                    }

                    let (mut settings_now, routes_now) = {
                        let s = state.lock().unwrap();
                        (s.settings.clone(), s.routes.clone())
                    };
                    let msg = if currently_avoided {
                        settings_now
                            .avoided_key_hashes
                            .retain(|h| !h.eq_ignore_ascii_case(&key_hash));
                        format!("{label} liberada novamente.")
                    } else {
                        settings_now.avoided_key_hashes.push(key_hash.clone());
                        if settings_now.selected_route_id != "auto" {
                            if let Some(sel) = routes_now
                                .iter()
                                .find(|r| r.id == settings_now.selected_route_id)
                            {
                                if sel.key_hash.eq_ignore_ascii_case(&key_hash) {
                                    settings_now.selected_route_id = pick_next_route_with_cooldown(
                                        &routes_now,
                                        &key_hash,
                                        &settings_now.avoided_key_hashes,
                                        &[],
                                    )
                                    .map(|r| r.id.clone())
                                    .unwrap_or_else(|| "auto".into());
                                }
                            }
                        }
                        format!("{label} marcada como evitada.")
                    };
                    let _ = save_settings(&data_dir, &settings_now);
                    logger.info("rotas", msg.clone());
                    if let Ok(mut s) = state.lock() {
                        s.settings = settings_now;
                        s.last_notice = Some((msg, false));
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ClearAvoidedKeys => {
                    let mut settings_now = state.lock().unwrap().settings.clone();
                    settings_now.avoided_key_hashes.clear();
                    route_cooldowns.clear();
                    let _ = save_settings(&data_dir, &settings_now);
                    let msg = "Lista de chaves evitadas e cooldowns limpa.".to_string();
                    logger.info("rotas", msg.clone());
                    if let Ok(mut s) = state.lock() {
                        s.settings = settings_now;
                        s.cooldown_route_ids.clear();
                        s.last_notice = Some((msg, false));
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::PauseToStandby { reason } => {
                    let paused_res = if let Some(ref mut handle) = active_handle {
                        if handle.paused {
                            continue;
                        }
                        Some(handle.pause(&logger))
                    } else {
                        None
                    };
                    match paused_res {
                        Some(Ok(())) => {
                            standby_idle_since = None;
                            if tailer.telemetry.watch_phase == WatchPhase::Idle {
                                standby_recovery_count = 0;
                            }
                            stream_seen_while_active = false;
                            active_idle_since = None;
                            voice_bypass_active_on_tunnel = false;
                            active_allowed_apps.clear();
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.active_elapsed_secs = None;
                                s.economy_countdown_secs = None;
                                s.economy_hold_note = None;
                                s.status = TunnelStatus::EconomyReleased {
                                    reason: reason.clone(),
                                };
                                s.last_notice = Some((reason, false));
                            }
                            last_env_check = Instant::now();
                            refresh_logs(&state, &logger);
                            notify(&state, &mut last_tray_sig);
                        }
                        Some(Err(e)) => {
                            logger.warn(
                                "economia",
                                format!("Standby indisponível ({e}); encerrando túnel normalmente."),
                            );
                            let _ = self_tx.send(ControllerCmd::DeactivateTunnel {
                                economy_reason: Some(reason),
                            });
                        }
                        None => {}
                    }
                }
                ControllerCmd::ResumeFromStandby {
                    reason,
                    lock_continuous,
                    is_freeze_recovery,
                } => {
                    let is_paused = active_handle.as_ref().is_some_and(|h| h.paused);
                    if !is_paused {
                        continue;
                    }
                    cancel_connect.store(false, Ordering::SeqCst);
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some(reason.clone());
                        s.status = TunnelStatus::Connecting;
                        s.block_alert = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    let (settings_now, routes_now, cooldowns_now, rc_opt, rc_pids_now) = {
                        let s = state.lock().unwrap();
                        (
                            s.settings.clone(),
                            s.routes.clone(),
                            s.cooldown_route_ids.clone(),
                            s.rustcord.clone(),
                            s.rustcord_pids.clone(),
                        )
                    };
                    let route_opt = active_route_id
                        .as_ref()
                        .and_then(|rid| routes_now.iter().find(|r| &r.id == rid))
                        .or_else(|| {
                            resolve_selected_route_with_cooldown(
                                &routes_now,
                                &settings_now,
                                &cooldowns_now,
                            )
                        })
                        .cloned();

                    let mut resume_err = None;
                    let mut resume_cancelled = cancel_connect.load(Ordering::Acquire);
                    if !resume_cancelled {
                        if let Some(ref route) = route_opt {
                            let live_paths = live_rustcord_proc_paths(&rc_pids_now);
                            let allowed = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
                                rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                                &live_paths,
                            ))
                            .unwrap_or_else(|_| "rustcord.exe".into());
                            let dns_res = resolve_discord_disallowed_ips_detailed(
                                settings_now.tunnel_ipv6,
                                settings_now.keep_gateway_direct,
                            );
                            let effective_mtu = resolve_effective_mtu(
                                &route.endpoint_host,
                                session_mtu_cap,
                                Some(&cancel_connect),
                                &logger,
                            );
                            if let Ok(mut s) = state.lock() {
                                s.settings.mtu = effective_mtu;
                            }
                            if cancel_connect.load(Ordering::Acquire) {
                                resume_cancelled = true;
                            } else {
                                let eff_voice_ips = effective_voice_bypass_ips(
                                    &voice_udp_ips,
                                    &route.endpoint_host,
                                    settings_now.keep_gateway_direct,
                                    voice_bypass_disabled_for_call,
                                );
                                match sanitize_wireguard_config(
                                    &route.raw_config,
                                    &allowed,
                                    &SanitizeOptions {
                                        tunnel_ipv6: settings_now.tunnel_ipv6,
                                        mtu: Some(effective_mtu),
                                        keepalive: Some(10),
                                        disallowed_ips: merge_disallowed_ips(
                                            dns_res.cidr_list,
                                            &eff_voice_ips,
                                        ),
                                    },
                                ) {
                                    Ok(sanitized) => {
                                        let cfg_path = wiresock_config_path(&data_dir);
                                        if let Err(e) = fs::write(&cfg_path, sanitized.as_bytes()) {
                                            resume_err = Some(format!("Falha ao gravar config: {e}"));
                                        } else {
                                            ws_tailer.reset_for_new_session();
                                            if let Some(ref mut handle) = active_handle
                                                && let Err(e) =
                                                    handle.resume(&logger, Some(&cancel_connect))
                                            {
                                                if e == crate::wiresock::CONNECT_CANCELLED_ERR {
                                                    resume_cancelled = true;
                                                } else {
                                                    resume_err = Some(e);
                                                }
                                            } else {
                                                voice_bypass_active_on_tunnel =
                                                    !eff_voice_ips.is_empty();
                                                active_allowed_apps = allowed.clone();
                                            }
                                        }
                                    }
                                    Err(e) => resume_err = Some(e),
                                }
                            }
                        } else {
                            resume_err = Some("Nenhuma rota WireGuard disponível.".into());
                        }
                    }

                    if resume_cancelled {
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                        logger.info("ativacao", "Religamento cancelado pelo usuário.");
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.active_elapsed_secs = None;
                            s.economy_countdown_secs = None;
                            s.status = TunnelStatus::Inactive;
                            s.last_notice = None;
                        }
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                    } else if let (true, Some(route)) = (resume_err.is_none(), route_opt) {
                        tailer.reset_stream_timers();
                        last_flow_log_at = None;
                        standby_idle_since = None;
                        stream_seen_while_active = !matches!(tailer.telemetry.watch_phase, WatchPhase::Idle);
                        active_idle_since = None;
                        if lock_continuous {
                            adaptive_locked_continuous = true;
                        } else if is_freeze_recovery {
                            standby_recovery_count = standby_recovery_count.saturating_add(1);
                        }
                        active_route_id = Some(route.id.clone());
                        active_route_key_hash = Some(route.key_hash.clone());
                        active_route_key_label = Some(route.key_badge().to_string());
                        active_route_is_shared = route.is_shared_key;
                        logger.info("economia", reason.clone());
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.status = TunnelStatus::Active {
                                route_name: route.name.clone(),
                                endpoint: route.endpoint_display(),
                                key_hash: route.key_hash,
                                key_label: route.key_label,
                                is_shared_key: route.is_shared_key,
                            };
                            s.last_notice = Some((reason, false));
                        }
                        last_env_check = Instant::now();
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                    } else {
                        let e_msg = resume_err.unwrap_or_else(|| "falha ao religar standby".into());
                        logger.warn(
                            "economia",
                            format!("Religamento automático falhou ({e_msg}); reiniciando túnel."),
                        );
                        if let Some(h) = active_handle.take() {
                            let _ = h.stop(&logger);
                        }
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                        if let Ok(mut s) = state.lock() {
                            s.busy = false;
                            s.busy_message = None;
                            s.status = TunnelStatus::Inactive;
                        }
                        let _ = self_tx.send(ControllerCmd::ActivateTunnel { auto_armed: false });
                    }
                }
                ControllerCmd::DeactivateTunnel { economy_reason } => {
                    if economy_reason.is_none() {
                        session_mtu_cap = crate::ping::DEFAULT_WG_MTU;
                        last_mtu_stepdown_at = None;
                        voice_bypass_disabled_for_call = false;
                        // Remember current stream/call so auto-activate doesn't immediately fight a manual disconnect.
                        if tailer.telemetry.voice_connected {
                            auto_triggered_for_call = true;
                        }
                        if tailer.telemetry.watch_phase != WatchPhase::Idle
                            || tailer.telemetry.pli_storm_since.is_some()
                        {
                            auto_triggered_for_stream = Some(
                                tailer
                                    .telemetry
                                    .last_stream_key
                                    .clone()
                                    .or_else(|| tailer.telemetry.active_stream_id.clone())
                                    .unwrap_or_else(|| "default".into()),
                            );
                        }
                    }
                    if let Some(handle) = active_handle.take() {
                        voice_bypass_active_on_tunnel = false;
                        reload_voice_bypass_attempted = false;
                        tunnel_auto_armed_for_call = false;
                        needs_voice_resync = false;
                        voice_left_at = None;
                        rustcord_seen_while_active = false;
                        rustcord_closed_since = None;
                        last_shared_ip_check = None;
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                        stream_seen_while_active = false;
                        active_idle_since = None;
                        if let Ok(mut s) = state.lock() {
                            s.busy = true;
                            s.busy_message = Some("Desligando túnel WireSock…".into());
                        }
                        notify(&state, &mut last_tray_sig);

                        match handle.stop(&logger) {
                            Ok(()) => {
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.active_elapsed_secs = None;
                                    s.economy_countdown_secs = None;
                                    s.economy_hold_note = None;
                                    if let Some(ref reason) = economy_reason {
                                        logger.info("economia", reason.clone());
                                        s.status = TunnelStatus::EconomyReleased {
                                            reason: reason.clone(),
                                        };
                                        s.last_notice = Some((reason.clone(), false));
                                    } else {
                                        s.status = TunnelStatus::Inactive;
                                        s.last_notice = Some((
                                            "Túnel desligado. RustCord voltou para rede direta.".into(),
                                            false,
                                        ));
                                    }
                                }
                            }
                            Err(err) => {
                                logger.error("wiresock", err.clone());
                                if let Ok(mut s) = state.lock() {
                                    s.busy = false;
                                    s.busy_message = None;
                                    s.status = TunnelStatus::Error(err.clone());
                                    s.last_notice = Some((err, true));
                                }
                            }
                        }
                        last_env_check = Instant::now();
                        refresh_logs(&state, &logger);
                        notify(&state, &mut last_tray_sig);
                    }
                }
                ControllerCmd::RestoreNetwork => {
                    session_mtu_cap = crate::ping::DEFAULT_WG_MTU;
                    last_mtu_stepdown_at = None;
                    voice_udp_ips.clear();
                    voice_ip_probe_attempts = 0;
                    last_voice_ip_probe = None;
                    voice_bypass_active_on_tunnel = false;
                    voice_bypass_disabled_for_call = false;
                    if let Ok(mut s) = state.lock() {
                        s.voice_direct_ips.clear();
                    }
                    crate::ping::invalidate_mtu_cache();
                    if let Some(h) = active_handle.take() {
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                        stream_seen_while_active = false;
                        active_idle_since = None;
                        let _ = h.stop(&logger);
                    }
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some("Restaurando rede do Windows…".into());
                        s.status = TunnelStatus::Inactive;
                        s.active_elapsed_secs = None;
                        s.economy_countdown_secs = None;
                        s.economy_hold_note = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    match restore_network(&logger) {
                        Ok(msg) => {
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.status = TunnelStatus::Inactive;
                                s.last_notice = Some((msg, false));
                            }
                        }
                        Err(err) => {
                            logger.error("restore", err.clone());
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.last_notice = Some((err, true));
                            }
                        }
                    }
                    last_env_check = Instant::now();
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::InstallWireSock => {
                    if let Some(h) = active_handle.take() {
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        active_allowed_apps.clear();
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                        let _ = h.stop(&logger);
                    }
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some("Baixando última versão do WireSock SDK…".into());
                        s.status = TunnelStatus::Inactive;
                        s.active_elapsed_secs = None;
                        s.economy_countdown_secs = None;
                        s.economy_hold_note = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    let last_prog_push = std::cell::Cell::new(Instant::now() - Duration::from_secs(1));
                    let res = download_and_install_wiresock(&logger, |done, total_opt| {
                        let now = Instant::now();
                        let finished = total_opt.is_some_and(|t| done >= t);
                        if !finished && now.saturating_duration_since(last_prog_push.get()) < Duration::from_millis(150) {
                            return;
                        }
                        last_prog_push.set(now);
                        let msg = if let Some(total) = total_opt {
                            let pct = ((done as f64 / total.max(1) as f64) * 100.0).min(100.0);
                            if finished {
                                "Validando e instalando WireSock SDK…".into()
                            } else {
                                format!(
                                    "Baixando WireSock SDK… {pct:.0}% ({} / {})",
                                    crate::updater::format_bytes(done),
                                    crate::updater::format_bytes(total)
                                )
                            }
                        } else {
                            format!(
                                "Baixando WireSock SDK… {}",
                                crate::updater::format_bytes(done)
                            )
                        };
                        if let Ok(mut s) = state.lock() {
                            s.busy_message = Some(msg);
                        }
                        if window_visible.load(Ordering::Relaxed) {
                            on_ui_repaint();
                        }
                    });

                    match res {
                        Ok(msg) => {
                            logger.info("wiresock", msg.clone());
                            let refreshed_ws = detect_wiresock_sdk();
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.wiresock = refreshed_ws;
                                if matches!(s.status, TunnelStatus::Error(_)) {
                                    s.status = TunnelStatus::Inactive;
                                }
                                s.last_notice = Some((msg, false));
                            }
                        }
                        Err(err) => {
                            logger.error("wiresock", err.clone());
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.last_notice = Some((err, true));
                            }
                        }
                    }
                    last_env_check = Instant::now() - Duration::from_secs(60);
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
            },
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        // Expire old route cooldowns
        let now = Instant::now();
        route_cooldowns.retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(ROUTE_COOLDOWN_SECS));

        // Drain ICMP ping results (keyed by endpoint_host so deduped pings update all sibling routes!)
        let mut need_notify = false;
        if let Some(ref prx) = ping_result_rx {
            while let Ok((host, avg_ms, loss_pct)) = prx.try_recv() {
                if let Ok(mut s) = state.lock() {
                    for r in &mut s.routes {
                        if r.endpoint_host.eq_ignore_ascii_case(&host) {
                            r.ping_ms = avg_ms;
                            r.last_loss_pct = Some(loss_pct);
                            r.ping_tested = true;
                        }
                    }
                }
                ping_remaining = ping_remaining.saturating_sub(1);
                need_notify = true;
            }
            if ping_remaining == 0 {
                ping_result_rx = None;
                let was_silent = std::mem::take(&mut ping_silent);
                if !was_silent {
                    crate::ping::invalidate_mtu_cache();
                    if active_handle.is_none() {
                        session_mtu_cap = crate::ping::DEFAULT_WG_MTU;
                    }
                }
                let prewarm_hosts: Vec<String> = if let Ok(mut s) = state.lock() {
                    s.pinging = false;
                    if !was_silent {
                        let mut auto_settings = s.settings.clone();
                        auto_settings.selected_route_id = "auto".to_string();
                        if let Some(best) = resolve_selected_route(&s.routes, &auto_settings) {
                            let msg = if let Some(ms) = best.ping_ms {
                                format!(
                                    "Teste concluído! Recomendada: {} [{}] ({ms} ms).",
                                    best.name,
                                    best.key_badge()
                                )
                            } else {
                                "Nenhuma rota respondeu ao ping ICMP.".into()
                            };
                            logger.info("ping", msg.clone());
                            s.last_notice = Some((msg, best.ping_ms.is_none()));
                        }
                    }
                    let sel_id = s.settings.selected_route_id.clone();
                    s.routes
                        .iter()
                        .filter(|r| {
                            (!r.fallback_only && (!r.ping_tested || r.ping_ms.is_some()))
                                || r.id == sel_id
                        })
                        .map(|r| r.endpoint_host.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                crate::ping::prewarm_wg_mtu_hosts(prewarm_hosts);
                if !was_silent {
                    refresh_logs(&state, &logger);
                }
                need_notify = true;
            }
        }

        // Tail rustcord.log & wiresock-runtime.log
        let (new_events, is_backfill) = tailer.poll();
        let active_running = active_handle.as_ref().is_some_and(|h| !h.paused);
        let ws_changed = if active_running {
            ws_tailer.poll()
        } else {
            false
        };
        if !new_events.is_empty() || ws_changed {
            need_notify = true;
        }
        if !is_backfill {
            // Fix #9: eliminate the 30s blind spot when RustCord starts after GoLiveRustCord.
            if !new_events.is_empty() {
                let need_pid_refresh = state
                    .lock()
                    .ok()
                    .is_some_and(|s| s.rustcord_pids.is_empty());
                if need_pid_refresh {
                    let live_pids = running_rustcord_pids();
                    if !live_pids.is_empty()
                        && let Ok(mut s) = state.lock()
                    {
                        s.rustcord_pids = live_pids;
                    }
                }
            }
            for ev in &new_events {
                match ev {
                    ParsedLogEvent::Starting { .. } => {
                        voice_udp_ips.clear();
                        voice_ip_probe_attempts = 0;
                        last_voice_ip_probe = None;
                        voice_bypass_disabled_for_call = false;
                        auto_triggered_for_call = false;
                        needs_voice_resync = false;
                        voice_left_at = None;
                        if let Ok(mut s) = state.lock() {
                            s.voice_direct_ips.clear();
                        }
                    }
                    ParsedLogEvent::VoiceJoining | ParsedLogEvent::VoiceServer(_) => {
                        voice_udp_ips.clear();
                        voice_ip_probe_attempts = 0;
                        last_voice_ip_probe = None;
                        voice_bypass_disabled_for_call = false;
                        reload_voice_bypass_attempted = false;
                        auto_triggered_for_call = false;
                        voice_left_at = None;
                        if let Ok(mut s) = state.lock() {
                            s.voice_direct_ips.clear();
                        }
                        if active_handle.as_ref().is_some_and(|h| !h.paused)
                            && voice_bypass_active_on_tunnel
                            && tailer.telemetry.watch_phase == WatchPhase::Idle
                        {
                            needs_voice_resync = true;
                        }
                    }
                    ParsedLogEvent::VoiceLeft => {
                        voice_udp_ips.clear();
                        voice_ip_probe_attempts = 0;
                        last_voice_ip_probe = None;
                        voice_bypass_disabled_for_call = false;
                        reload_voice_bypass_attempted = false;
                        auto_triggered_for_call = false;
                        needs_voice_resync = false;
                        voice_left_at = Some(now);
                        if let Ok(mut s) = state.lock() {
                            s.voice_direct_ips.clear();
                        }
                    }
                    ParsedLogEvent::VoiceUdpPing { rtt_ms } if *rtt_ms >= 500 => {
                        logger.warn("rustcord-log", format!("Ping UDP alto na voz: {rtt_ms} ms"));
                    }
                    ParsedLogEvent::VoiceDisconnected { reason } => {
                        logger.warn("rustcord-log", format!("Voz desconectou: {reason}"));
                    }
                    ParsedLogEvent::VoiceRejoin { attempt, reason } => {
                        logger.warn("rustcord-log", format!("Voz reconectando (#{attempt}): {reason}"));
                    }
                    ParsedLogEvent::VoiceGaveUp { attempts, reason } => {
                        logger.error("rustcord-log", format!("Voz desistiu após {attempts}x: {reason}"));
                    }
                    ParsedLogEvent::GoLiveWaitingForPeer(_) => {
                        logger.info("rustcord-log", "Sua Go Live está pronta — aguardando 1º espectador.");
                    }
                    ParsedLogEvent::GoLiveLive(_) => {
                        last_flow_log_at = None;
                        logger.info("rustcord-log", "Sua Go Live entrou no ar no RustCord.");
                    }
                    ParsedLogEvent::GoLiveVideoStalled { detail } => {
                        if crate::rustcord_log::is_clean_network_video_stall(detail) {
                            logger.info(
                                "rustcord-log",
                                format!(
                                    "Aviso de quadro parado com rede limpa (tela estática/DAVE, ignorado pelo watchdog): {detail}"
                                ),
                            );
                        } else {
                            logger.warn("rustcord-log", format!("Vídeo Go Live travado (10s): {detail}"));
                        }
                    }
                    ParsedLogEvent::WatchConnected(_) => {
                        last_flow_log_at = None;
                        logger.info("rustcord-log", "Stream conectada no RustCord.");
                    }
                    ParsedLogEvent::GoLiveStats {
                        resolution,
                        fps,
                        kbps,
                        waiting_for_peer: false,
                        ..
                    } if *kbps > 0 || *fps > 0 => {
                        if tailer.telemetry.pli_storm_since.is_some() {
                            logger.warn(
                                "rustcord-log",
                                format!(
                                    "Go Live com tempestade de keyframes (+{}/10s): {resolution} {fps}fps {kbps}kbps.",
                                    tailer.telemetry.keyframe_request_delta
                                ),
                            );
                        } else if last_flow_log_at
                            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(300))
                        {
                            last_flow_log_at = Some(now);
                            logger.info("rustcord-log", format!("Go Live fluindo: {resolution} {fps}fps {kbps}kbps."));
                        }
                    }
                    ParsedLogEvent::WatchStats {
                        resolution,
                        fps,
                        kbps,
                        ..
                    } if *kbps > 0 || *fps > 0 => {
                        if last_flow_log_at
                            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(300))
                        {
                            last_flow_log_at = Some(now);
                            logger.info("rustcord-log", format!("Vídeo fluindo: {resolution} {fps}fps {kbps}kbps."));
                        }
                    }
                    ParsedLogEvent::StreamEnded {
                        stream_id,
                        reason: Some(reason),
                    } => {
                        last_flow_log_at = None;
                        auto_triggered_for_stream = None;
                        logger.warn(
                            "rustcord-log",
                            format!("Transmissão {stream_id} caiu involuntariamente: {reason}"),
                        );
                    }
                    ParsedLogEvent::StreamEnded { reason: None, .. } | ParsedLogEvent::WatchStopped => {
                        last_flow_log_at = None;
                        auto_triggered_for_stream = None;
                        adaptive_locked_continuous = false;
                        standby_recovery_count = 0;
                        standby_idle_since = None;
                    }
                    _ => {}
                }
            }
            if need_notify {
                refresh_logs(&state, &logger);
            }
        }

        // Verify WireSock / standby supervisor process is still alive (fast SCM check!)
        if let Some(ref handle) = active_handle
            && !handle.is_alive()
        {
            // Capture final crash/exit lines from wiresock-runtime.log before clearing handle!
            let _ = ws_tailer.poll();
            let was_paused = handle.paused;
            active_handle = None;
            active_route_id = None;
            active_route_key_hash = None;
            active_route_key_label = None;
            active_route_is_shared = false;
            active_allowed_apps.clear();
            adaptive_locked_continuous = false;
            standby_recovery_count = 0;
            standby_idle_since = None;
            stream_seen_while_active = false;
            active_idle_since = None;
            voice_bypass_active_on_tunnel = false;
            tunnel_auto_armed_for_call = false;
            needs_voice_resync = false;
            voice_left_at = None;
            rustcord_seen_while_active = false;
            rustcord_closed_since = None;
            last_shared_ip_check = None;
            if was_paused {
                logger.info("wiresock", "Supervisor em standby encerrou normalmente.");
                if let Ok(mut s) = state.lock() {
                    s.status = TunnelStatus::Inactive;
                    s.active_elapsed_secs = None;
                    s.economy_countdown_secs = None;
                    s.economy_hold_note = None;
                }
            } else {
                logger.warn("wiresock", "O processo WireSock encerrou inesperadamente.");
                if let Ok(mut s) = state.lock() {
                    s.status = TunnelStatus::Inactive;
                    s.active_elapsed_secs = None;
                    s.economy_countdown_secs = None;
                    s.economy_hold_note = None;
                    s.last_notice = Some(("O túnel WireSock foi encerrado externamente.".into(), true));
                }
            }
            refresh_logs(&state, &logger);
            need_notify = true;
        }

        // Proactive zero-cost-outside-call voice UDP IP capture for direct-voice split tunneling.
        if tailer.telemetry.voice_connected
            && voice_udp_ips.is_empty()
            && !voice_bypass_disabled_for_call
            && matches!(
                tailer.telemetry.watch_phase,
                WatchPhase::Idle | WatchPhase::Requesting
            )
            && voice_ip_probe_attempts < 3
            && last_voice_ip_probe.is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
        {
            let rc_pids = {
                let s = state.lock().unwrap();
                if s.rustcord_pids.is_empty() {
                    running_rustcord_pids()
                } else {
                    s.rustcord_pids.clone()
                }
            };
            if !rc_pids.is_empty() {
                voice_ip_probe_attempts = voice_ip_probe_attempts.saturating_add(1);
                last_voice_ip_probe = Some(now);
                let captured = try_capture_voice_udp_ips(
                    &rc_pids,
                    &tailer.telemetry.watch_phase,
                    tailer.telemetry.voice_connected,
                );
                if !captured.is_empty() {
                    let list: Vec<String> = captured.iter().map(|ip| ip.to_string()).collect();
                    logger.info(
                        "config",
                        format!(
                            "IP de voz detectado para rota direta (ping baixo durante a live): {}",
                            list.join(", ")
                        ),
                    );
                    if let Ok(mut s) = state.lock() {
                        s.voice_direct_ips = list;
                    }
                    voice_udp_ips = captured;
                    need_notify = true;
                }
            }
        }

        // Fix #2 (guarded in v0.6.1): if tunnel was started manually before joining voice,
        // apply direct-voice bypass once, strictly outside recent drops or freshly reloaded tunnels.
        if active_handle
            .as_ref()
            .is_some_and(|h| !h.paused && h.started_at.elapsed() >= Duration::from_secs(5))
            && !voice_udp_ips.is_empty()
            && !voice_bypass_active_on_tunnel
            && !voice_bypass_disabled_for_call
            && !reload_voice_bypass_attempted
            && !needs_voice_resync
            && tailer.telemetry.watch_phase == WatchPhase::Idle
            && tailer
                .telemetry
                .last_stream_drop_at
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(8))
        {
            reload_voice_bypass_attempted = true;
            let _ = self_tx.send(ControllerCmd::ReloadVoiceBypass);
        }

        let (economy_mode_now, fixed_timer_secs_now, auto_failover_now, auto_activate_now, hk_enabled_now, hk_shortcut_now, rustcord_alive, wiresock_installed, active_mtu_now) = {
            let s = state.lock().unwrap();
            (
                s.settings.economy_mode,
                s.settings.fixed_timer_secs,
                s.settings.auto_failover_on_instability,
                s.settings.auto_activate_on_block,
                s.settings.hotkey_enabled,
                if s.settings.hotkey_enabled && tailer.telemetry.watch_phase == WatchPhase::StuckZeroKbps {
                    s.settings.hotkey_shortcut.clone()
                } else {
                    String::new()
                },
                !s.rustcord_pids.is_empty(),
                s.wiresock.is_some(),
                s.settings.mtu,
            )
        };
        // Fix #8: if RustCord closes without logging `voice: left`, clear stale voice/pre-arm state cleanly.
        if rustcord_alive {
            if active_handle.is_some() {
                rustcord_seen_while_active = true;
            }
            rustcord_closed_since = None;
        } else if active_handle.is_none() {
            rustcord_seen_while_active = false;
            rustcord_closed_since = None;
            if tailer.telemetry.voice_connected || !voice_udp_ips.is_empty() {
                tailer.telemetry.voice_connected = false;
                tailer.telemetry.voice_server = None;
                voice_udp_ips.clear();
                voice_ip_probe_attempts = 0;
                last_voice_ip_probe = None;
                auto_triggered_for_call = false;
                needs_voice_resync = false;
                if let Ok(mut s) = state.lock() {
                    s.voice_direct_ips.clear();
                }
            }
        } else if rustcord_seen_while_active {
            let closed_at = *rustcord_closed_since.get_or_insert(now);
            if now.saturating_duration_since(closed_at) >= Duration::from_secs(POST_CALL_SHUTDOWN_SECS) {
                tailer.telemetry.voice_connected = false;
                tailer.telemetry.voice_server = None;
                voice_udp_ips.clear();
                voice_ip_probe_attempts = 0;
                last_voice_ip_probe = None;
                auto_triggered_for_call = false;
                needs_voice_resync = false;
                if let Ok(mut s) = state.lock() {
                    s.voice_direct_ips.clear();
                }
            }
        }

        if tailer.telemetry.voice_connected {
            voice_left_at = None;
        } else if voice_left_at.is_none() && active_handle.as_ref().is_some_and(|h| !h.paused) && tunnel_auto_armed_for_call {
            voice_left_at = Some(now);
        }

        let mut economy_trigger: Option<String> = None;
        let mut economy_countdown = None;
        let mut economy_hold_note = None;
        let mut active_elapsed = None;
        let mut disable_voice_bypass_trigger: Option<String> = None;
        let mut mtu_stepdown_trigger: Option<(u16, String)> = None;
        let mut auto_failover_trigger: Option<String> = None;
        let mut emergency_release_trigger: Option<String> = None;
        let mut post_call_shutdown_trigger: Option<String> = None;
        let mut voice_resync_pause_trigger = false;

        let mut standby_trigger: Option<ControllerCmd> = None;
        let active_is_running = active_handle.as_ref().is_some_and(|h| !h.paused);

        if let Some(ref handle) = active_handle {
            if !handle.paused {
                let elapsed = handle.started_at.elapsed().as_secs();
                active_elapsed = Some(elapsed);

                if tailer.telemetry.watch_phase != WatchPhase::Idle {
                    stream_seen_while_active = true;
                    active_idle_since = None;
                } else if stream_seen_while_active {
                    active_idle_since.get_or_insert(now);
                }

                // Fix #2: pause briefly on voice channel switch (no active stream) so the new
                // voice channel handshakes 100% direct on the real IP, then auto-resume with it excluded.
                if needs_voice_resync && tailer.telemetry.watch_phase == WatchPhase::Idle {
                    voice_resync_pause_trigger = true;
                }

                // Fix #1: clean shutdown after leaving voice call (outside call in Idle for POST_CALL_SHUTDOWN_SECS).
                let left_call_long_enough = !tailer.telemetry.voice_connected
                    && tailer.telemetry.watch_phase == WatchPhase::Idle
                    && voice_left_at.is_some_and(|t| {
                        now.saturating_duration_since(t) >= Duration::from_secs(POST_CALL_SHUTDOWN_SECS)
                    });
                let rc_closed_long_enough = !rustcord_alive
                    && rustcord_seen_while_active
                    && rustcord_closed_since.is_some_and(|t| {
                        now.saturating_duration_since(t) >= Duration::from_secs(POST_CALL_SHUTDOWN_SECS)
                    });
                if !voice_resync_pause_trigger
                    && economy_mode_now != EconomyMode::Off
                    && !adaptive_locked_continuous
                    && (tunnel_auto_armed_for_call || stream_seen_while_active)
                    && (left_call_long_enough || rc_closed_long_enough)
                {
                    post_call_shutdown_trigger = Some(if rc_closed_long_enough {
                        "RustCord fechado — túnel desligado automaticamente.".into()
                    } else {
                        "Chamada de voz encerrada — túnel desligado automaticamente.".into()
                    });
                }

                // Adaptive economy release (never disconnects mid-stream; keeps pre-armed during voice call
                // when direct-voice bypass is active so streams always start in 0 ms!).
                let effective_eco_mode = if adaptive_locked_continuous
                    || economy_mode_now == EconomyMode::Off
                {
                    EconomyMode::Off
                } else {
                    EconomyMode::OnVideoFlow
                };
                let keep_prearmed_in_call = voice_bypass_active_on_tunnel
                    && auto_activate_now
                    && tailer.telemetry.voice_connected;
                let econ = evaluate_economy_release(
                    now,
                    elapsed,
                    effective_eco_mode,
                    5,
                    fixed_timer_secs_now,
                    stream_seen_while_active,
                    active_idle_since,
                    keep_prearmed_in_call,
                    &tailer.telemetry,
                );
                economy_trigger = econ.release_reason;
                economy_countdown = econ.countdown_secs;
                economy_hold_note = econ.hold_note;

                // Instability / 5000ms ping watchdog
                if !voice_resync_pause_trigger
                    && post_call_shutdown_trigger.is_none()
                    && economy_trigger.is_none()
                {
                    // Fix #14: only disable direct-voice bypass if live UDP confirms Voice & Go Live
                    // truly share a single IP; otherwise preserve direct voice and let PLPMTUD/failover run.
                    let shared_ip_stall = voice_bypass_active_on_tunnel
                        && !voice_bypass_disabled_for_call
                        && tailer.telemetry.peak_stream_kbps < 1500
                        && ((tailer.telemetry.watch_phase == WatchPhase::StuckZeroKbps
                            && tailer.telemetry.stuck_since.is_some_and(|s| {
                                now.saturating_duration_since(s)
                                    >= Duration::from_secs(crate::stability::STALL_FAILOVER_SECS)
                            }))
                            || (!tailer.telemetry.waiting_for_peer
                                && tailer.telemetry.video_stalled_at.is_some_and(|s| {
                                    now.saturating_duration_since(s)
                                        >= Duration::from_secs(crate::stability::STALL_FAILOVER_SECS)
                                }))
                            || (!tailer.telemetry.waiting_for_peer
                                && tailer.telemetry.pli_storm_since.is_some_and(|s| {
                                    now.saturating_duration_since(s) >= Duration::from_secs(8)
                                })));
                    let confirmed_shared_ip = if shared_ip_stall
                        && last_shared_ip_check
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
                    {
                        last_shared_ip_check = Some(now);
                        let rc_pids = state.lock().unwrap().rustcord_pids.clone();
                        let live_udp = win32::query_process_connected_udp_ipv4(&rc_pids);
                        live_udp.len() == 1 && voice_udp_ips.contains(&live_udp[0])
                    } else {
                        false
                    };
                    if confirmed_shared_ip {
                        disable_voice_bypass_trigger = Some(
                            "Voz e Go Live estão compartilhando o mesmo IP — incluindo voz no túnel para liberar o vídeo.".into(),
                        );
                    } else {
                        let stab = evaluate_tunnel_stability(&StabilityInput {
                            now,
                            tunnel_uptime_secs: elapsed,
                            telemetry: &tailer.telemetry,
                            wiresock_handshake_failed: ws_tailer.handshake_failed,
                            wiresock_error_detail: ws_tailer.last_error.as_deref(),
                            auto_failover_enabled: auto_failover_now,
                            failover_timestamps: &failover_timestamps,
                            economy_mode: effective_eco_mode,
                            active_mtu: active_mtu_now,
                            last_mtu_stepdown_at,
                            voice_bypass_active: voice_bypass_active_on_tunnel,
                        });
                        match stab {
                            StabilityAction::Healthy => {}
                            StabilityAction::StepDownMtu { next_mtu, reason } => {
                                logger.warn("config", reason.clone());
                                mtu_stepdown_trigger = Some((next_mtu, reason));
                            }
                            StabilityAction::AutoFailover { reason, .. } => {
                                logger.warn("failover", reason.clone());
                                auto_failover_trigger = Some(reason);
                            }
                            StabilityAction::EmergencyRelease { reason } => {
                                logger.error("failover", reason.clone());
                                emergency_release_trigger = Some(reason);
                            }
                        }
                    }
                }
            } else {
                // Standby mode: WireSock stopped (low BR ping!), supervisor waiting silently for mid-live freeze
                // or newly captured voice channel IP after a channel switch.
                if needs_voice_resync {
                    if tailer.telemetry.watch_phase != WatchPhase::Idle {
                        needs_voice_resync = false;
                    } else if tailer.telemetry.voice_connected && !voice_udp_ips.is_empty() {
                        needs_voice_resync = false;
                        standby_trigger = Some(ControllerCmd::ResumeFromStandby {
                            reason: "Nova sala de voz detectada — religando túnel com voz direta!".into(),
                            lock_continuous: false,
                            is_freeze_recovery: false,
                        });
                    } else if (tailer.telemetry.voice_connected && voice_ip_probe_attempts >= 3)
                        || handle.standby_since.is_some_and(|t| {
                            now.saturating_duration_since(t) >= Duration::from_secs(10)
                        })
                    {
                        needs_voice_resync = false;
                    } else if !tailer.telemetry.voice_connected
                        && voice_left_at.is_some_and(|t| {
                            now.saturating_duration_since(t) >= Duration::from_secs(POST_CALL_SHUTDOWN_SECS)
                        })
                    {
                        needs_voice_resync = false;
                        post_call_shutdown_trigger = Some(
                            "Chamada de voz encerrada — túnel desligado automaticamente.".into(),
                        );
                    }
                }
                if !needs_voice_resync
                    && standby_trigger.is_none()
                    && post_call_shutdown_trigger.is_none()
                {
                    if tailer.telemetry.watch_phase == WatchPhase::Idle {
                        standby_idle_since.get_or_insert(now);
                    } else {
                        standby_idle_since = None;
                    }
                    match evaluate_standby_watch(
                        now,
                        handle.standby_since.unwrap_or(now),
                        standby_idle_since,
                        rustcord_alive,
                        economy_mode_now == EconomyMode::Off,
                        standby_recovery_count,
                        &tailer.telemetry,
                    ) {
                        StandbyAction::HoldStandby => {}
                        StandbyAction::ResumeTemporary {
                            reason,
                            is_freeze_recovery,
                        } => {
                            standby_trigger = Some(ControllerCmd::ResumeFromStandby {
                                reason,
                                lock_continuous: false,
                                is_freeze_recovery,
                            });
                        }
                        StandbyAction::ResumeAndLock { reason } => {
                            standby_trigger = Some(ControllerCmd::ResumeFromStandby {
                                reason,
                                lock_continuous: true,
                                is_freeze_recovery: false,
                            });
                        }
                        StandbyAction::DismissStandby { reason } => {
                            logger.info("economia", reason);
                            standby_trigger = Some(ControllerCmd::DeactivateTunnel {
                                economy_reason: None,
                            });
                        }
                    }
                }
            }
        }

        // User-facing alert banners
        let voice_degraded_recently = tailer
            .telemetry
            .voice_health_at
            .map(|t| t.elapsed() < Duration::from_secs(45))
            .unwrap_or(false)
            && tailer.telemetry.voice_packets_rx > 0
            && (tailer.telemetry.voice_packets_concealed >= 12
                || tailer.telemetry.voice_loss_pct >= 3);
        let mut block_alert = None;
        if active_is_running && rustcord_alive && tailer.telemetry.voice_timed_out {
            let key_lbl = active_route_key_label.as_deref().unwrap_or("atual");
            block_alert = Some(if active_route_is_shared {
                format!("RTC travado na {key_lbl} (chave compartilhada). Abra 'Rotas' e clique em 'Evitar' para trocar de chave.")
            } else {
                "RTC travado (servidor de voz não respondeu). Escolha outra rota em 'Rotas' ou desligue o túnel.".into()
            });
        } else if active_is_running && rustcord_alive && tailer.telemetry.watch_phase == WatchPhase::StuckZeroKbps {
            block_alert = Some("Stream travada em 0 kbps com o túnel ativo. Escolha outra rota em 'Rotas'.".into());
        } else if active_is_running && rustcord_alive && tailer.telemetry.pli_storm_since.is_some() {
            let delta = tailer.telemetry.keyframe_request_delta;
            block_alert = Some(format!(
                "Go Live sem vídeo para espectadores (tempestade de keyframes +{delta}/10s). Ajustando automaticamente ou troque de rota em 'Rotas'."
            ));
        } else if active_is_running && rustcord_alive && voice_degraded_recently {
            let pct = tailer.telemetry.voice_loss_pct;
            let conc = tailer.telemetry.voice_packets_concealed;
            block_alert = Some(if economy_mode_now == EconomyMode::Off {
                format!("Voz degradada na VPN ({conc} ocultados / ~{pct}%). Desmarque 'Manter túnel ligado após encerrar a live' nas Configurações ou troque de rota!")
            } else {
                format!("Perda de pacotes na rota atual ({conc} ocultados / ~{pct}%).")
            });
        } else if active_handle.is_none() && rustcord_alive {
            let fresh_stream_starting = matches!(
                tailer.telemetry.watch_phase,
                WatchPhase::Requesting | WatchPhase::Connecting | WatchPhase::WaitingForPeer
            ) && tailer
                .telemetry
                .stream_started_live_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(15));
            let stream_key_id = || {
                tailer
                    .telemetry
                    .last_stream_key
                    .clone()
                    .or_else(|| tailer.telemetry.active_stream_id.clone())
                    .unwrap_or_else(|| "default".into())
            };
            if auto_activate_now
                && wiresock_installed
                && tailer.telemetry.voice_connected
                && !voice_udp_ips.is_empty()
                && !auto_triggered_for_call
            {
                auto_triggered_for_call = true;
                logger.info(
                    "deteccao",
                    "Piloto automático: chamada de voz + IP direto detectado — pré-armando túnel (0 ms para lives)!",
                );
                let _ = self_tx.send(ControllerCmd::ActivateTunnel { auto_armed: true });
            } else if auto_activate_now && wiresock_installed && fresh_stream_starting {
                let sk = stream_key_id();
                if auto_triggered_for_stream.as_deref() != Some(sk.as_str()) {
                    auto_triggered_for_stream = Some(sk);
                    logger.info("deteccao", "Piloto automático: nova live detectada — ativando túnel!");
                    let _ = self_tx.send(ControllerCmd::ActivateTunnel { auto_armed: false });
                }
            } else if tailer.telemetry.watch_phase == WatchPhase::StuckZeroKbps
                || tailer.telemetry.pli_storm_since.is_some()
            {
                let hk_hint = if hk_enabled_now && !hk_shortcut_now.is_empty() {
                    format!(" ou pressione {hk_shortcut_now}")
                } else {
                    String::new()
                };
                block_alert = Some(if tailer.telemetry.pli_storm_since.is_some() {
                    let delta = tailer.telemetry.keyframe_request_delta;
                    format!(
                        "Go Live sem vídeo para espectadores (tempestade de keyframes +{delta}/10s). Clique no botão principal para ativar o túnel{hk_hint}."
                    )
                } else {
                    format!(
                        "Stream travada em 0x0 / 0fps / 0kbps (provável bloqueio da operadora). Clique no botão principal para ativar o túnel{hk_hint}."
                    )
                });
                if auto_activate_now && wiresock_installed {
                    let sk = stream_key_id();
                    if auto_triggered_for_stream.as_deref() != Some(sk.as_str()) {
                        auto_triggered_for_stream = Some(sk);
                        logger.warn("deteccao", "Stream travada/sem vídeo detectada — auto-ativando túnel!");
                        let _ = self_tx.send(ControllerCmd::ActivateTunnel { auto_armed: false });
                    }
                }
            } else if tailer.telemetry.watch_phase == WatchPhase::Idle {
                auto_triggered_for_stream = None;
            }
        } else if tailer.telemetry.watch_phase == WatchPhase::Idle {
            auto_triggered_for_stream = None;
        }

        if block_alert.is_none() || dismissed_alert.as_deref() != block_alert.as_deref() {
            if block_alert.is_none() {
                dismissed_alert = None;
            }
        } else {
            block_alert = None;
        }

        if active_elapsed != last_pushed_elapsed
            || economy_countdown != last_pushed_countdown
            || economy_hold_note != last_pushed_hold
            || block_alert != last_pushed_alert
        {
            last_pushed_elapsed = active_elapsed;
            last_pushed_countdown = economy_countdown;
            last_pushed_hold = economy_hold_note.clone();
            last_pushed_alert = block_alert.clone();
            need_notify = true;
        }

        if let Ok(mut s) = state.lock() {
            // Only clone telemetry/runtime log Vecs when new lines actually arrived!
            if !new_events.is_empty() {
                s.telemetry = tailer.telemetry.clone();
            }
            if ws_changed {
                s.ws_runtime_logs = ws_tailer.recent_lines.iter().cloned().collect();
            }
            if s.cooldown_route_ids.len() != route_cooldowns.len() {
                s.cooldown_route_ids = route_cooldowns.keys().cloned().collect();
            }
            s.active_elapsed_secs = active_elapsed;
            s.economy_countdown_secs = economy_countdown;
            s.economy_hold_note = economy_hold_note;
            s.block_alert = block_alert;
        }

        if voice_resync_pause_trigger {
            let _ = self_tx.send(ControllerCmd::PauseToStandby {
                reason: "Troca de sala de voz — pausando brevemente para manter ping baixo direto.".into(),
            });
        } else if let Some(reason) = post_call_shutdown_trigger {
            let _ = self_tx.send(ControllerCmd::DeactivateTunnel {
                economy_reason: Some(reason),
            });
        } else if let Some(reason) = economy_trigger {
            let _ = self_tx.send(ControllerCmd::PauseToStandby { reason });
        } else if let Some(reason) = emergency_release_trigger {
            let _ = self_tx.send(ControllerCmd::DeactivateTunnel {
                economy_reason: Some(reason),
            });
        } else if let Some(cmd) = standby_trigger {
            let _ = self_tx.send(cmd);
        } else if let Some(reason) = disable_voice_bypass_trigger {
            let _ = self_tx.send(ControllerCmd::DisableVoiceDirectBypass { reason });
        } else if let Some((next_mtu, reason)) = mtu_stepdown_trigger {
            let _ = self_tx.send(ControllerCmd::StepDownMtu { next_mtu, reason });
        } else if let Some(reason) = auto_failover_trigger {
            let _ = self_tx.send(ControllerCmd::SwitchToNextRoute {
                avoid_current: false,
                auto_reason: Some(reason),
            });
        }

        // Periodic native Win32 env refresh (15s visible, 30s hidden — takes <0.3ms, 0 subprocesses!)
        let env_interval = if window_visible.load(Ordering::Relaxed) {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(30)
        };
        if last_env_check.elapsed() >= env_interval {
            let _ = self_tx.send(ControllerCmd::RefreshEnvironment);
            last_env_check = Instant::now();
        }

        if need_notify {
            notify(&state, &mut last_tray_sig);
        }
    }

    let (lock, cvar) = &*shutdown_done;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cvar.notify_all();
    }
}

struct ActivatedTunnel {
    handle: ActiveTunnelHandle,
    route_id: String,
    route_name: String,
    endpoint: String,
    key_hash: String,
    key_label: String,
    is_shared_key: bool,
    rc_info: RustCordInstall,
    rc_pids: Vec<u32>,
    voice_bypass_active: bool,
    allowed_apps: String,
}

fn live_rustcord_proc_paths(pids: &[u32]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = pids
        .iter()
        .filter_map(|&pid| win32::query_process_image_path(pid))
        .collect();
    if out.is_empty() {
        out = win32::enumerate_processes_by_name("rustcord.exe")
            .into_iter()
            .filter_map(|(_, p)| p)
            .collect();
    }
    out
}

fn try_capture_voice_udp_ips(
    rc_pids: &[u32],
    watch_phase: &WatchPhase,
    voice_connected: bool,
) -> Vec<std::net::Ipv4Addr> {
    if !voice_connected || rc_pids.is_empty() {
        return Vec::new();
    }
    if !matches!(watch_phase, WatchPhase::Idle | WatchPhase::Requesting) {
        return Vec::new();
    }
    // Strictly require exactly 1 remote UDP IPv4 so we never accidentally exclude a Go Live stream IP.
    let ips = win32::query_process_connected_udp_ipv4(rc_pids);
    if ips.len() == 1 {
        ips
    } else {
        Vec::new()
    }
}

fn effective_voice_bypass_ips(
    voice_ips: &[std::net::Ipv4Addr],
    endpoint_host: &str,
    keep_gateway_direct: bool,
    disabled_for_call: bool,
) -> Vec<std::net::Ipv4Addr> {
    if !keep_gateway_direct || disabled_for_call || voice_ips.is_empty() {
        return Vec::new();
    }
    let ep_ip = endpoint_host.trim().parse::<std::net::Ipv4Addr>().ok();
    voice_ips
        .iter()
        .copied()
        .filter(|ip| Some(*ip) != ep_ip)
        .collect()
}

fn resolve_effective_mtu(
    host: &str,
    session_mtu_cap: u16,
    cancel: Option<&AtomicBool>,
    logger: &AppLogger,
) -> u16 {
    if session_mtu_cap <= crate::ping::SAFE_WG_MTU {
        return crate::ping::SAFE_WG_MTU;
    }
    let mtu = crate::ping::discover_optimal_wg_mtu_cancellable(host, cancel).min(session_mtu_cap);
    if mtu != crate::ping::DEFAULT_WG_MTU {
        logger.info(
            "config",
            format!("MTU automático ajustado para {mtu} (PMTU da rede para {host})."),
        );
    }
    mtu
}

#[allow(clippy::too_many_arguments)]
fn activate_flow(
    data_dir: &Path,
    settings: &AppSettings,
    routes: &[RouteProfile],
    cooldown_ids: &[String],
    logger: &AppLogger,
    state: &Arc<Mutex<SharedSnapshot>>,
    cancel: &AtomicBool,
    session_mtu_cap: u16,
    voice_bypass_ips: &[std::net::Ipv4Addr],
    cached_rc: Option<&RustCordInstall>,
    cached_ws: Option<&WireSockSdkInfo>,
    cached_rc_pids: &[u32],
) -> Result<ActivatedTunnel, String> {
    let rc = cached_rc
        .filter(|r| r.exe_path.is_file())
        .cloned()
        .or_else(|| discover_rustcord(settings.manual_rustcord_path.as_deref()))
        .ok_or_else(|| {
            "RustCord não encontrado! Clique em 'Localizar RustCord' no topo e tente novamente."
                .to_string()
        })?;

    let ws = cached_ws
        .filter(|w| w.executable.is_file() && w.booster.is_file() && w.driver_running)
        .cloned()
        .or_else(detect_wiresock_sdk)
        .ok_or_else(|| {
            "WireSock SDK não encontrado. Clique em 'Instalar WireSock'.".to_string()
        })?;
    if !ws.is_usable() {
        return Err(format!(
            "Versão WireSock incompatível ({}). Clique em 'Instalar WireSock'.",
            ws.version_string()
        ));
    }
    if !ws.is_recommended() {
        logger.warn(
            "wiresock",
            format!(
                "Usando WireSock {} (há uma versão mais recente disponível em Atualizações).",
                ws.version_string()
            ),
        );
    }

    let route = resolve_selected_route_with_cooldown(routes, settings, cooldown_ids)
        .ok_or_else(|| "Nenhuma rota WireGuard disponível.".to_string())?;

    let live_rc_paths = live_rustcord_proc_paths(cached_rc_pids);
    for p in &live_rc_paths {
        let raw = p.to_string_lossy();
        let cleaned = raw.trim().strip_prefix(r"\\?\").unwrap_or(raw.trim());
        if let Some(fname) = Path::new(cleaned).file_name().and_then(|n| n.to_str())
            && !fname.eq_ignore_ascii_case("rustcord.exe")
        {
            logger.info(
                "discovery",
                format!(
                    "RustCord em execução está com executável renomeado ({}) — incluído automaticamente em AllowedApps.",
                    sanitize_path(cleaned)
                ),
            );
        }
    }
    let allowed_apps = format_allowed_apps(&rustcord_allowed_apps_with_live_paths(
        Some(rc.exe_path.as_path()),
        &live_rc_paths,
    ))?;
    let dns_res = resolve_discord_disallowed_ips_detailed(
        settings.tunnel_ipv6,
        settings.keep_gateway_direct,
    );
    let dns_summary = format!(
        "ok={} falhas=[{}]",
        dns_res.resolved_count,
        dns_res.failed_hosts.join(", ")
    );
    if let Ok(mut s) = state.lock() {
        s.last_gateway_dns_summary = dns_summary.clone();
    }

    if cancel.load(Ordering::Acquire) {
        return Err(crate::wiresock::CONNECT_CANCELLED_ERR.to_string());
    }
    let effective_mtu = resolve_effective_mtu(
        &route.endpoint_host,
        session_mtu_cap,
        Some(cancel),
        logger,
    );
    if let Ok(mut s) = state.lock() {
        s.settings.mtu = effective_mtu;
    }

    let eff_voice_ips = effective_voice_bypass_ips(
        voice_bypass_ips,
        &route.endpoint_host,
        settings.keep_gateway_direct,
        false,
    );
    let sanitized = sanitize_wireguard_config(
        &route.raw_config,
        &allowed_apps,
        &SanitizeOptions {
            tunnel_ipv6: settings.tunnel_ipv6,
            mtu: Some(effective_mtu),
            keepalive: Some(10),
            disallowed_ips: merge_disallowed_ips(dns_res.cidr_list, &eff_voice_ips),
        },
    )?;

    let cfg_path = wiresock_config_path(data_dir);
    fs::write(&cfg_path, sanitized.as_bytes())
        .map_err(|e| format!("Falha ao gravar wiresock-rustcord.conf: {e}"))?;

    let allowed_display = allowed_apps
        .split(',')
        .map(|part| sanitize_path(part.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let voice_display = eff_voice_ips
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    logger.info(
        "config",
        format!(
            "Perfil preparado: rota='{}' ({}) chave='{}' compartilhada={} mtu={} ipv6={} gateway_direto={} dns=({}) voz_direta=[{}] hash={} AllowedApps='{}'",
            route.name,
            route.endpoint_display(),
            route.key_badge(),
            route.is_shared_key,
            effective_mtu,
            settings.tunnel_ipv6,
            settings.keep_gateway_direct,
            dns_summary,
            voice_display,
            config_fingerprint(&sanitized),
            allowed_display
        ),
    );

    let rc_pids = if !cached_rc_pids.is_empty() && !settings.restart_rustcord_on_activate {
        cached_rc_pids.to_vec()
    } else {
        running_rustcord_pids()
    };
    let had_rustcord_running = !rc_pids.is_empty();
    if settings.restart_rustcord_on_activate && had_rustcord_running {
        if let Ok(mut s) = state.lock() {
            s.busy_message = Some("Fechando RustCord (sem afetar o Discord)…".into());
        }
        logger.info("rustcord", "Encerrando apenas rustcord.exe para entrar no túnel limpo…");
        kill_rustcord_only()?;
    }

    if cancel.load(Ordering::Acquire) {
        return Err(crate::wiresock::CONNECT_CANCELLED_ERR.to_string());
    }
    if let Ok(mut s) = state.lock() {
        s.busy_message = Some("Iniciando túnel WireSock…".into());
    }
    let handle = start_wiresock_supervised(
        &ws.executable,
        &cfg_path,
        &stop_flag_path(data_dir),
        &cmd_flag_path(data_dir),
        &runtime_log_path(data_dir),
        logger,
        cancel,
    )?;

    // Supervisor already waits for WireGuard handshake confirmation; check cancel + liveness immediately.
    if cancel.load(Ordering::Acquire) {
        let _ = handle.stop(logger);
        return Err(crate::wiresock::CONNECT_CANCELLED_ERR.to_string());
    }
    if !handle.is_alive() {
        let _ = handle.stop(logger);
        return Err("O processo WireSock encerrou logo após iniciar.".to_string());
    }

    if settings.restart_rustcord_on_activate || !had_rustcord_running {
        if let Ok(mut s) = state.lock() {
            s.busy_message = Some("Abrindo RustCord dentro do túnel…".into());
        }
        if let Err(e) = launch_rustcord_native(&rc.exe_path) {
            let _ = handle.stop(logger);
            return Err(format!("Túnel iniciado, mas falhou ao abrir RustCord: {e}"));
        }
        logger.info("rustcord", "RustCord reaberto em modo nativo dentro do túnel.");
    } else {
        logger.info("rustcord", "RustCord mantido aberto (opção de reiniciar desmarcada).");
    }

    let final_rc_pids = if settings.restart_rustcord_on_activate || !had_rustcord_running {
        running_rustcord_pids()
    } else {
        rc_pids
    };

    Ok(ActivatedTunnel {
        handle,
        route_id: route.id.clone(),
        route_name: route.name.clone(),
        endpoint: route.endpoint_display(),
        key_hash: route.key_hash.clone(),
        key_label: route.key_badge().to_string(),
        is_shared_key: route.is_shared_key,
        rc_info: rc,
        rc_pids: final_rc_pids,
        voice_bypass_active: !eff_voice_ips.is_empty(),
        allowed_apps,
    })
}

fn open_folder(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}
