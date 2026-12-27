use crate::autostart;
use crate::config::{
    app_data_dir, cmd_flag_path, custom_routes_dir, ensure_device_seed, import_custom_conf,
    load_all_routes, load_settings, pick_next_route_with_cooldown, resolve_selected_route,
    resolve_selected_route_with_cooldown, runtime_log_path, save_settings, stop_flag_path,
    wiresock_config_path, AppSettings, EconomyMode, RouteProfile,
};
use crate::discovery::{
    discover_rustcord, kill_rustcord_only, launch_rustcord_native, running_rustcord_pids,
    RustCordInstall,
};
use crate::icon::IconTone;
use crate::logger::{install_panic_hook, redact_secrets, sanitize_path, AppLogger, LogEntry};
use crate::ping::ping_host;
use crate::rustcord_log::{ParsedLogEvent, RustCordLogTailer, RustCordTelemetry, WatchPhase};
use crate::stability::{
    evaluate_economy_release, evaluate_tunnel_stability, StabilityAction, StabilityInput,
};
use crate::wg_probe::{probe_wireguard_config, WgProbeResult};
use crate::wg_sanitize::{
    config_fingerprint, format_allowed_apps, resolve_discord_disallowed_ips_detailed,
    rustcord_allowed_apps, sanitize_wireguard_config, SanitizeOptions,
};
use crate::win32;
use crate::wiresock::{
    detect_wiresock_sdk, download_and_install_wiresock, inspect_wiresock_ownership,
    restore_network, start_wiresock_supervised, ActiveTunnelHandle, ExternalWireSockState,
    WireSockLogTailer, WireSockSdkInfo,
};
use chrono::Local;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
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
            TunnelStatus::EconomyReleased { .. } => "Modo Economia (rede direta)",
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
    pub probing_wg: bool,
    pub failover_count: u32,
    pub generated_allowed_apps: String,
    pub data_dir_display: String,
    pub last_gateway_dns_summary: String,
    pub app_started_at: Instant,
}

#[derive(Debug)]
pub enum ControllerCmd {
    ToggleTunnel,
    ActivateTunnel,
    DeactivateTunnel { economy_reason: Option<String> },
    SwitchToNextRoute { avoid_current: bool, auto_reason: Option<String> },
    ToggleAvoidKey { key_hash: String, label: String, switch_if_active: bool },
    ClearAvoidedKeys,
    RefreshEnvironment,
    PingAllRoutes,
    ProbeSelectedRouteWg,
    UpdateSettings(AppSettings),
    ToggleStartWithWindows(bool),
    ImportConf(PathBuf),
    ReloadRoutes,
    LaunchRustCord,
    RestoreNetwork,
    InstallWireSock,
    CopyFullLog,
    ClearNotice,
    OpenDataDir,
    OpenRoutesDir,
    Shutdown,
}

#[derive(Clone)]
pub struct ControllerHandle {
    pub tx: Sender<ControllerCmd>,
    pub state: Arc<Mutex<SharedSnapshot>>,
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

    pub fn send(&self, cmd: ControllerCmd) {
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

    #[allow(dead_code)]
    pub fn build_diagnostic_report(&self) -> String {
        build_diagnostic_report_from_snapshot(&self.snapshot())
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
        "gerado_em: {}\nversao_app: {}\nos: {}\nelevado: {} | autostart: {} | ram: {} | uptime: {}s\n",
        Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
        env!("CARGO_PKG_VERSION"),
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
    report.push_str(&format!(
        "rustcord: {} (v{}, log_ver={}, detectado_por={}, pids={:?})\n",
        rc_path,
        rc_ver,
        s.telemetry.detected_version.as_deref().unwrap_or("?"),
        s.rustcord.as_ref().map(|r| r.detected_by).unwrap_or("none"),
        s.rustcord_pids
    ));
    report.push_str(&format!("wiresock_sdk: {} | driver={}\n", ws_ver, ws_drv));
    report.push_str(&format!(
        "wiresock_externo: active={} owned={} desc={}\n",
        s.external_ws.active,
        s.external_ws.owned,
        s.external_ws.description.as_deref().unwrap_or("-")
    ));
    report.push_str(&format!("gateway_dns: {}\n", s.last_gateway_dns_summary));
    report.push_str(&format!("rota_selecionada: {}\n", selected));
    report.push_str(&format!(
        "anti_colisao: preferir_exclusiva={} evitadas=[{}] cooldown=[{}]\n",
        s.settings.prefer_exclusive_route,
        s.settings.avoided_key_hashes.join(", "),
        s.cooldown_route_ids.join(", ")
    ));
    report.push_str(&format!(
        "opcoes: auto_failover={} ipv6={} mtu={} keep_gateway_direct={} reiniciar_rustcord={} economia={:?} delay={}s timer_fixo={}s\n",
        s.settings.auto_failover_on_instability,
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
        "rustcord_log_telemetria: existe={} path={} gateway={} gw_last_disc={} voz={}({}) udp_ping={udp_ping_str} (max={max_udp_ping_str}) voz_discs={} last_disc={} voz_rx={} ocultados={}({}%) gaps={} worst_tick={}ms stream={:?}(tx={} waiting_peer={}) {} {} {}fps {}kbps drop={} kf={} stall={}\n",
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
        s.telemetry.last_video_stall_detail.as_deref().unwrap_or("-"),
    ));

    report.push_str("--- Tabela de Rotas ---\n");
    for r in &s.routes {
        let ping = r
            .ping_ms
            .map(|m| format!("{m}ms/{}%loss", r.last_loss_pct.unwrap_or(0)))
            .unwrap_or_else(|| if r.ping_tested { "OFFLINE".into() } else { "untested".into() });
        let wg = match r.wg_probe_ok {
            Some(true) => format!("WG=OK({}ms)", r.wg_probe_rtt_ms.unwrap_or(0)),
            Some(false) => "WG=FAIL".into(),
            None => "WG=-".into(),
        };
        let flags = format!(
            "{}{}{}",
            if r.is_avoided(&s.settings.avoided_key_hashes) { " [EVITADA]" } else { "" },
            if s.cooldown_route_ids.iter().any(|c| c == &r.id) { " [COOLDOWN]" } else { "" },
            if r.fallback_only { " [FALLBACK]" } else { "" },
        );
        report.push_str(&format!(
            "  - [{}|{}]{flags} {} ({}) ping={ping} {wg}\n",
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

    let initial = SharedSnapshot {
        status: TunnelStatus::Inactive,
        busy: false,
        busy_message: None,
        rustcord: None,
        rustcord_pids: Vec::new(),
        wiresock: None,
        external_ws: ExternalWireSockState {
            active: false,
            owned: false,
            description: None,
        },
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
        probing_wg: false,
        failover_count: 0,
        data_dir_display: data_dir.to_string_lossy().to_string(),
        generated_allowed_apps: "rustcord.exe".to_string(),
        last_gateway_dns_summary: "não verificado".to_string(),
        app_started_at: Instant::now(),
    };

    let state = Arc::new(Mutex::new(initial));
    let (tx, rx) = mpsc::channel::<ControllerCmd>();
    let state_clone = Arc::clone(&state);
    let tx_clone = tx.clone();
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
            shutdown_done_worker,
        );
    });

    ControllerHandle {
        tx,
        state,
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
    shutdown_done: Arc<(Mutex<bool>, Condvar)>,
) {
    let mut active_handle: Option<ActiveTunnelHandle> = None;
    let mut active_route_id: Option<String> = None;
    let mut active_route_key_hash: Option<String> = None;
    let mut active_route_key_label: Option<String> = None;
    let mut active_route_is_shared = false;
    let mut tailer = RustCordLogTailer::new();
    let mut ws_tailer = WireSockLogTailer::new(runtime_log_path(&data_dir));
    let mut last_env_check = Instant::now() - Duration::from_secs(60);
    let mut auto_triggered_for_stream: Option<String> = None;
    let mut ping_result_rx: Option<Receiver<(usize, Option<u32>, u32)>> = None;
    let mut ping_remaining: usize = 0;
    let mut wg_probe_rx: Option<Receiver<(String, WgProbeResult)>> = None;
    let mut route_cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut failover_timestamps: Vec<Instant> = Vec::new();
    let mut last_tray_sig: Option<(IconTone, &'static str, bool)> = None;
    let mut last_pushed_elapsed: Option<u64> = None;
    let mut last_pushed_countdown: Option<u64> = None;
    let mut last_pushed_hold: Option<String> = None;
    let mut last_pushed_alert: Option<String> = None;

    let refresh_logs = |state: &Arc<Mutex<SharedSnapshot>>, logger: &AppLogger| {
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

    let _ = self_tx.send(ControllerCmd::RefreshEnvironment);

    loop {
        // Adaptive sleep: zero wasted wakeups when hidden in tray!
        let timeout = {
            let s = state.lock().unwrap();
            if active_handle.is_some() || s.busy || s.pinging || s.probing_wg {
                Duration::from_millis(500)
            } else if window_visible.load(Ordering::Relaxed) {
                Duration::from_millis(1000)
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
                ControllerCmd::ClearNotice => {
                    if let Ok(mut s) = state.lock() {
                        s.last_notice = None;
                    }
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::OpenDataDir => {
                    open_folder(&data_dir);
                }
                ControllerCmd::OpenRoutesDir => {
                    open_folder(&custom_routes_dir(&data_dir));
                }
                ControllerCmd::CopyFullLog => {
                    // Flush latest log lines from both RustCord and WireSock before building report
                    let _ = tailer.poll();
                    let _ = ws_tailer.poll();
                    let report = {
                        let mut s = state.lock().unwrap();
                        s.telemetry = tailer.telemetry.clone();
                        s.ws_runtime_logs = ws_tailer.recent_lines.iter().cloned().collect();
                        s.logs = logger.recent();
                        build_diagnostic_report_from_snapshot(&s)
                    };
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
                ControllerCmd::UpdateSettings(new_settings) => {
                    let prev_manual = state.lock().unwrap().settings.manual_rustcord_path.clone();
                    if let Err(e) = save_settings(&data_dir, &new_settings) {
                        logger.error("config", e);
                    }
                    if let Ok(mut s) = state.lock() {
                        s.settings = new_settings.clone();
                    }
                    if prev_manual != new_settings.manual_rustcord_path {
                        last_env_check = Instant::now() - Duration::from_secs(60);
                    }
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ReloadRoutes => {
                    let routes = load_all_routes(&data_dir);
                    logger.info("rotas", format!("{} rota(s) carregada(s).", routes.len()));
                    if let Ok(mut s) = state.lock() {
                        s.routes = routes;
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::ImportConf(src) => {
                    match import_custom_conf(&data_dir, &src) {
                        Ok(new_id) => {
                            let routes = load_all_routes(&data_dir);
                            logger.info("rotas", format!("Perfil .conf importado: {new_id}"));
                            if let Ok(mut s) = state.lock() {
                                s.routes = routes;
                                s.settings.selected_route_id = new_id;
                                let _ = save_settings(&data_dir, &s.settings);
                                s.last_notice = Some((
                                    "Arquivo .conf importado e selecionado com sucesso!".into(),
                                    false,
                                ));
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
                    let manual = state.lock().unwrap().settings.manual_rustcord_path.clone();
                    let rc = discover_rustcord(manual.as_deref());
                    let pids = running_rustcord_pids();
                    let ws = detect_wiresock_sdk();
                    let cfg = wiresock_config_path(&data_dir);
                    let known_pid = active_handle.as_ref().map(|h| h.wiresock_pid);
                    let ext = inspect_wiresock_ownership(&cfg, known_pid);
                    let allowed = format_allowed_apps(&rustcord_allowed_apps(
                        rc.as_ref().map(|r| r.exe_path.as_path()),
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());

                    if let Ok(mut s) = state.lock() {
                        if s.rustcord.as_ref().map(|r| &r.exe_path) != rc.as_ref().map(|r| &r.exe_path) {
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
                        s.generated_allowed_apps = allowed;
                        s.settings.start_with_windows = autostart::is_enabled();

                        if active_handle.is_none() {
                            if ext.active && !ext.owned {
                                let desc = ext
                                    .description
                                    .unwrap_or_else(|| "instância externa".into());
                                s.status = TunnelStatus::ExternalActive { description: desc };
                            } else if matches!(s.status, TunnelStatus::ExternalActive { .. }) {
                                s.status = TunnelStatus::Inactive;
                            }
                        }
                    }
                    last_env_check = Instant::now();
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);
                }
                ControllerCmd::PingAllRoutes => {
                    let routes_snap = state.lock().unwrap().routes.clone();
                    if routes_snap.is_empty() || ping_result_rx.is_some() {
                        continue;
                    }
                    logger.info(
                        "ping",
                        format!("Testando latência ICMP nativa de {} rotas…", routes_snap.len()),
                    );
                    let (ptx, prx) = mpsc::channel();
                    ping_remaining = routes_snap.len();
                    ping_result_rx = Some(prx);
                    if let Ok(mut s) = state.lock() {
                        s.pinging = true;
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);

                    for (idx, r) in routes_snap.into_iter().enumerate() {
                        let tx_i = ptx.clone();
                        let host = r.endpoint_host;
                        thread::spawn(move || {
                            let res = ping_host(&host, 2);
                            let _ = tx_i.send((idx, res.avg_ms, res.loss_pct));
                        });
                    }
                }
                ControllerCmd::ProbeSelectedRouteWg => {
                    if wg_probe_rx.is_some() {
                        continue;
                    }
                    let (settings_snap, routes_snap, cooldowns_snap) = {
                        let s = state.lock().unwrap();
                        (s.settings.clone(), s.routes.clone(), s.cooldown_route_ids.clone())
                    };
                    let Some(route) =
                        resolve_selected_route_with_cooldown(&routes_snap, &settings_snap, &cooldowns_snap)
                            .cloned()
                    else {
                        continue;
                    };
                    logger.info(
                        "wg-probe",
                        format!("Testando handshake WireGuard real em '{}' ({})…", route.name, route.endpoint_display()),
                    );
                    let (wtx, wrx) = mpsc::channel();
                    wg_probe_rx = Some(wrx);
                    if let Ok(mut s) = state.lock() {
                        s.probing_wg = true;
                    }
                    refresh_logs(&state, &logger);
                    notify(&state, &mut last_tray_sig);

                    let rid = route.id.clone();
                    let raw = route.raw_config.clone();
                    thread::spawn(move || {
                        let res = probe_wireguard_config(&raw, Duration::from_secs(4));
                        let _ = wtx.send((rid, res));
                    });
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
                            let msg = "RustCord não encontrado. Use 'Procurar .exe…'.";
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
                    if active_handle.is_some() {
                        let _ = self_tx.send(ControllerCmd::DeactivateTunnel {
                            economy_reason: None,
                        });
                    } else {
                        let _ = self_tx.send(ControllerCmd::ActivateTunnel);
                    }
                }
                ControllerCmd::ActivateTunnel => {
                    if active_handle.is_some() {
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

                    let (settings, routes, cooldowns) = {
                        let s = state.lock().unwrap();
                        (s.settings.clone(), s.routes.clone(), s.cooldown_route_ids.clone())
                    };
                    // Reset WireSock runtime log cursor BEFORE starting so startup lines are captured from byte 0
                    ws_tailer.reset_for_new_session();
                    let result = activate_flow(&data_dir, &settings, &routes, &cooldowns, &logger, &state);

                    match result {
                        Ok(act) => {
                            tailer.reset_stream_timers();
                            auto_triggered_for_stream = None;
                            active_route_id = Some(act.route_id.clone());
                            active_route_key_hash = Some(act.key_hash.clone());
                            active_route_key_label = Some(act.key_label.clone());
                            active_route_is_shared = act.is_shared_key;
                            active_handle = Some(act.handle);
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
                                s.rustcord = Some(act.rc_info);
                                s.rustcord_pids = running_rustcord_pids();
                                s.status = TunnelStatus::Active {
                                    route_name: act.route_name.clone(),
                                    endpoint: act.endpoint,
                                    key_hash: act.key_hash,
                                    key_label: act.key_label.clone(),
                                    is_shared_key: act.is_shared_key,
                                };
                                s.last_notice = Some((
                                    format!(
                                        "Túnel ativo para RustCord: {} ({}).",
                                        act.route_name, act.key_label
                                    ),
                                    false,
                                ));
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

                    if auto_reason.is_some() {
                        if let Some(ref rid) = active_route_id {
                            route_cooldowns.insert(rid.clone(), Instant::now());
                        }
                        failover_timestamps.push(Instant::now());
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

                    // Active tunnel: prefer ZERO-UAC hot reload through our Rust supervisor!
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some(format!(
                            "{} → {} (sem UAC)…",
                            auto_reason.as_deref().unwrap_or("Trocando rota"),
                            next_route.name
                        ));
                        s.status = TunnelStatus::Connecting;
                        s.block_alert = None;
                    }
                    notify(&state, &mut last_tray_sig);

                    let rc_opt = state.lock().unwrap().rustcord.clone();
                    let allowed = format_allowed_apps(&rustcord_allowed_apps(
                        rc_opt.as_ref().map(|r| r.exe_path.as_path()),
                    ))
                    .unwrap_or_else(|_| "rustcord.exe".into());
                    let dns_res = resolve_discord_disallowed_ips_detailed(
                        settings_now.tunnel_ipv6,
                        settings_now.keep_gateway_direct,
                    );
                    let sanitized_res = sanitize_wireguard_config(
                        &next_route.raw_config,
                        &allowed,
                        &SanitizeOptions {
                            tunnel_ipv6: settings_now.tunnel_ipv6,
                            mtu: Some(settings_now.mtu),
                            keepalive: Some(10),
                            disallowed_ips: dns_res.cidr_list,
                        },
                    );
                    let mut reload_ok = false;
                    if let (Ok(sanitized), Some(ref mut handle)) = (sanitized_res, active_handle.as_mut()) {
                        let cfg_path = wiresock_config_path(&data_dir);
                        if fs::write(&cfg_path, sanitized.as_bytes()).is_ok() {
                            // Capture reload startup lines from byte 0
                            ws_tailer.reset_for_new_session();
                            match handle.reload_config(&logger) {
                                Ok(_) => {
                                    reload_ok = true;
                                }
                                Err(e) => {
                                    logger.warn(
                                        "failover",
                                        format!("Reload sem UAC falhou ({e}); tentando reinício completo."),
                                    );
                                }
                            }
                        }
                    }

                    if reload_ok {
                        tailer.reset_stream_timers();
                        active_route_id = Some(next_route.id.clone());
                        active_route_key_hash = Some(next_route.key_hash.clone());
                        active_route_key_label = Some(next_route.key_badge().to_string());
                        active_route_is_shared = next_route.is_shared_key;
                        let notice = if let Some(r) = auto_reason {
                            format!("{r} → agora em {} ({}) [sem UAC]", next_route.name, next_route.key_badge())
                        } else if avoid_current {
                            format!("{current_key_label} evitada → {} ({}) [sem UAC]", next_route.name, next_route.key_badge())
                        } else {
                            format!("Trocado para {} ({}) [sem UAC]", next_route.name, next_route.key_badge())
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
                        match activate_flow(&data_dir, &restart_settings, &routes_now, &[], &logger, &state) {
                            Ok(act) => {
                                tailer.reset_stream_timers();
                                active_route_id = Some(act.route_id);
                                active_route_key_hash = Some(act.key_hash.clone());
                                active_route_key_label = Some(act.key_label.clone());
                                active_route_is_shared = act.is_shared_key;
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
                    let is_active_key = active_handle.is_some()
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
                ControllerCmd::DeactivateTunnel { economy_reason } => {
                    if let Some(handle) = active_handle.take() {
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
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
                    if let Some(h) = active_handle.take() {
                        active_route_id = None;
                        active_route_key_hash = None;
                        active_route_key_label = None;
                        active_route_is_shared = false;
                        let _ = h.stop(&logger);
                    }
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some("Restaurando rede do Windows…".into());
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
                    if let Ok(mut s) = state.lock() {
                        s.busy = true;
                        s.busy_message = Some("Baixando e instalando WireSock SDK 3.8.2.1…".into());
                    }
                    notify(&state, &mut last_tray_sig);

                    match download_and_install_wiresock(&logger) {
                        Ok(msg) => {
                            logger.info("wiresock", msg.clone());
                            if let Ok(mut s) = state.lock() {
                                s.busy = false;
                                s.busy_message = None;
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

        // Drain ICMP ping results
        let mut need_notify = false;
        if let Some(ref prx) = ping_result_rx {
            while let Ok((idx, avg_ms, loss_pct)) = prx.try_recv() {
                if let Ok(mut s) = state.lock() {
                    if let Some(r) = s.routes.get_mut(idx) {
                        r.ping_ms = avg_ms;
                        r.last_loss_pct = Some(loss_pct);
                        r.ping_tested = true;
                    }
                }
                ping_remaining = ping_remaining.saturating_sub(1);
                need_notify = true;
            }
            if ping_remaining == 0 {
                ping_result_rx = None;
                if let Ok(mut s) = state.lock() {
                    s.pinging = false;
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
                refresh_logs(&state, &logger);
                need_notify = true;
            }
        }

        // Drain WG handshake probe result
        if let Some(ref wrx) = wg_probe_rx {
            if let Ok((rid, res)) = wrx.try_recv() {
                wg_probe_rx = None;
                logger.info("wg-probe", format!("Resultado [{rid}]: {}", res.detail));
                if let Ok(mut s) = state.lock() {
                    s.probing_wg = false;
                    if let Some(r) = s.routes.iter_mut().find(|r| r.id == rid) {
                        r.wg_probe_ok = Some(res.handshake_ok && res.tunnel_data_ok);
                        r.wg_probe_rtt_ms = res.tunnel_rtt_ms.or(res.handshake_ms);
                        r.wg_probe_detail = Some(res.detail.clone());
                    }
                    s.last_notice = Some((
                        res.detail,
                        !(res.handshake_ok && res.tunnel_data_ok),
                    ));
                }
                refresh_logs(&state, &logger);
                need_notify = true;
            }
        }

        // Tail rustcord.log & wiresock-runtime.log
        let (new_events, is_backfill) = tailer.poll();
        let ws_changed = if active_handle.is_some() {
            ws_tailer.poll()
        } else {
            false
        };
        if !new_events.is_empty() || ws_changed {
            need_notify = true;
        }
        if !is_backfill {
            for ev in &new_events {
                match ev {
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
                    ParsedLogEvent::GoLiveWaitingForPeer => {
                        logger.info("rustcord-log", "Sua Go Live está pronta — aguardando 1º espectador.");
                    }
                    ParsedLogEvent::GoLiveLive => {
                        logger.info("rustcord-log", "Sua Go Live entrou no ar no RustCord.");
                    }
                    ParsedLogEvent::GoLiveVideoStalled { detail } => {
                        logger.warn("rustcord-log", format!("Vídeo Go Live travado (10s): {detail}"));
                    }
                    ParsedLogEvent::WatchConnected => {
                        logger.info("rustcord-log", "Stream conectada no RustCord.");
                    }
                    ParsedLogEvent::GoLiveStats {
                        resolution,
                        fps,
                        kbps,
                        waiting_for_peer: false,
                        ..
                    } if *kbps > 0 || *fps > 0 => {
                        logger.info("rustcord-log", format!("Go Live fluindo: {resolution} {fps}fps {kbps}kbps."));
                    }
                    ParsedLogEvent::WatchStats {
                        resolution,
                        fps,
                        kbps,
                        ..
                    } if *kbps > 0 || *fps > 0 => {
                        logger.info("rustcord-log", format!("Vídeo fluindo: {resolution} {fps}fps {kbps}kbps."));
                    }
                    _ => {}
                }
            }
            if need_notify {
                refresh_logs(&state, &logger);
            }
        }

        // Verify WireSock process is still alive (2-microsecond Win32 call!)
        if let Some(ref handle) = active_handle {
            if !handle.is_alive() {
                logger.warn("wiresock", "O processo WireSock encerrou inesperadamente.");
                active_handle = None;
                active_route_id = None;
                active_route_key_hash = None;
                active_route_key_label = None;
                active_route_is_shared = false;
                if let Ok(mut s) = state.lock() {
                    s.status = TunnelStatus::Inactive;
                    s.active_elapsed_secs = None;
                    s.economy_countdown_secs = None;
                    s.economy_hold_note = None;
                    s.last_notice = Some(("O túnel WireSock foi encerrado externamente.".into(), true));
                }
                refresh_logs(&state, &logger);
                need_notify = true;
            }
        }

        let settings_now = state.lock().unwrap().settings.clone();
        let mut economy_trigger: Option<String> = None;
        let mut economy_countdown = None;
        let mut economy_hold_note = None;
        let mut active_elapsed = None;
        let mut auto_failover_trigger: Option<String> = None;
        let mut emergency_release_trigger: Option<String> = None;

        if let Some(ref handle) = active_handle {
            let elapsed = handle.started_at.elapsed().as_secs();
            active_elapsed = Some(elapsed);

            // Economy Mode evaluation (respects RustCord 0.4.60 WaitingForPeer!)
            let econ = evaluate_economy_release(
                now,
                elapsed,
                settings_now.economy_mode,
                settings_now.economy_delay_secs,
                settings_now.fixed_timer_secs,
                &tailer.telemetry,
            );
            economy_trigger = econ.release_reason;
            economy_countdown = econ.countdown_secs;
            economy_hold_note = econ.hold_note;

            // Instability / 5000ms ping watchdog
            if economy_trigger.is_none() {
                let stab = evaluate_tunnel_stability(&StabilityInput {
                    now,
                    tunnel_uptime_secs: elapsed,
                    telemetry: &tailer.telemetry,
                    wiresock_handshake_failed: ws_tailer.handshake_failed,
                    wiresock_error_detail: ws_tailer.last_error.as_deref(),
                    auto_failover_enabled: settings_now.auto_failover_on_instability,
                    failover_timestamps: &failover_timestamps,
                    economy_mode: settings_now.economy_mode,
                });
                match stab {
                    StabilityAction::Healthy => {}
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

        // User-facing alert banners
        let rustcord_alive = !state.lock().unwrap().rustcord_pids.is_empty();
        let voice_degraded_recently = tailer
            .telemetry
            .voice_health_at
            .map(|t| t.elapsed() < Duration::from_secs(45))
            .unwrap_or(false)
            && tailer.telemetry.voice_packets_rx > 0
            && (tailer.telemetry.voice_packets_concealed >= 12
                || tailer.telemetry.voice_loss_pct >= 3);
        let mut block_alert = None;
        if active_handle.is_some() && rustcord_alive && tailer.telemetry.voice_timed_out {
            let key_lbl = active_route_key_label.as_deref().unwrap_or("atual");
            block_alert = Some(if settings_now.tunnel_ipv6 {
                "RTC travado (servidor de voz não respondeu). Desmarque 'Tunelar IPv6 (::/0)', solte e ative novamente!".into()
            } else if active_route_is_shared {
                format!("RTC travado na {key_lbl} (chave compartilhada). Clique em 'Evitar & trocar'!")
            } else {
                "RTC travado (servidor de voz não respondeu). Clique em 'Trocar rota' ou desligue o túnel.".into()
            });
        } else if active_handle.is_some() && rustcord_alive && tailer.telemetry.watch_phase == WatchPhase::StuckZeroKbps {
            block_alert = Some("Stream travada em 0 kbps com o túnel ativo. Clique em 'Trocar rota'.".into());
        } else if active_handle.is_some() && rustcord_alive && voice_degraded_recently {
            let pct = tailer.telemetry.voice_loss_pct;
            let conc = tailer.telemetry.voice_packets_concealed;
            block_alert = Some(if settings_now.economy_mode == EconomyMode::Off {
                format!("Voz degradada na VPN ({conc} ocultados / ~{pct}%). Ative o Modo Economia 'Ao receber vídeo (5s)' ou solte a VPN!")
            } else {
                format!("Perda de pacotes na rota atual ({conc} ocultados / ~{pct}%).")
            });
        } else if active_handle.is_none()
            && rustcord_alive
            && tailer.telemetry.watch_phase == WatchPhase::StuckZeroKbps
        {
            block_alert = Some(
                "Stream travada em 0x0 / 0fps / 0kbps (provável bloqueio da operadora). Clique em 'Ativar para RustCord' ou pressione Ctrl+Shift+G.".into(),
            );
            if settings_now.auto_activate_on_block {
                let wiresock_installed = state.lock().ok().is_some_and(|s| s.wiresock.is_some());
                if wiresock_installed {
                    let sk = tailer
                        .telemetry
                        .last_stream_key
                        .clone()
                        .unwrap_or_else(|| "default".into());
                    if auto_triggered_for_stream.as_deref() != Some(sk.as_str()) {
                        auto_triggered_for_stream = Some(sk);
                        logger.warn("deteccao", "Stream travada detectada — auto-ativando túnel!");
                        let _ = self_tx.send(ControllerCmd::ActivateTunnel);
                    }
                }
            }
        } else if matches!(tailer.telemetry.watch_phase, WatchPhase::Idle | WatchPhase::Flowing) {
            auto_triggered_for_stream = None;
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
            s.telemetry = tailer.telemetry.clone();
            s.ws_runtime_logs = ws_tailer.recent_lines.iter().cloned().collect();
            s.cooldown_route_ids = route_cooldowns.keys().cloned().collect();
            s.active_elapsed_secs = active_elapsed;
            s.economy_countdown_secs = economy_countdown;
            s.economy_hold_note = economy_hold_note;
            s.block_alert = block_alert;
        }

        if let Some(reason) = economy_trigger.or(emergency_release_trigger) {
            let _ = self_tx.send(ControllerCmd::DeactivateTunnel {
                economy_reason: Some(reason),
            });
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
}

fn activate_flow(
    data_dir: &PathBuf,
    settings: &AppSettings,
    routes: &[RouteProfile],
    cooldown_ids: &[String],
    logger: &AppLogger,
    state: &Arc<Mutex<SharedSnapshot>>,
) -> Result<ActivatedTunnel, String> {
    let rc = discover_rustcord(settings.manual_rustcord_path.as_deref()).ok_or_else(|| {
        "RustCord não encontrado! Clique em 'Procurar .exe…' e tente novamente.".to_string()
    })?;

    let ws = detect_wiresock_sdk().ok_or_else(|| {
        "WireSock SDK não encontrado em C:\\Program Files\\WireSock Secure Connect. Clique em 'Instalar 3.8.2.1'.".to_string()
    })?;
    if !ws.is_usable() {
        return Err(format!(
            "Versão WireSock incompatível ({}). Clique em 'Instalar 3.8.2.1'.",
            ws.version_string()
        ));
    }
    if !ws.is_recommended() {
        logger.warn(
            "wiresock",
            format!(
                "Usando WireSock {} (recomendado 3.8.2.1 para corrigir fragmentos IPv4).",
                ws.version_string()
            ),
        );
    }

    let route = resolve_selected_route_with_cooldown(routes, settings, cooldown_ids)
        .ok_or_else(|| "Nenhuma rota WireGuard disponível.".to_string())?;

    let allowed_apps =
        format_allowed_apps(&rustcord_allowed_apps(Some(rc.exe_path.as_path())))?;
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

    let sanitized = sanitize_wireguard_config(
        &route.raw_config,
        &allowed_apps,
        &SanitizeOptions {
            tunnel_ipv6: settings.tunnel_ipv6,
            mtu: Some(settings.mtu),
            keepalive: Some(10),
            disallowed_ips: dns_res.cidr_list,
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
    logger.info(
        "config",
        format!(
            "Perfil preparado: rota='{}' ({}) chave='{}' compartilhada={} mtu={} ipv6={} gateway_direto={} dns=({}) hash={} AllowedApps='{}'",
            route.name,
            route.endpoint_display(),
            route.key_badge(),
            route.is_shared_key,
            settings.mtu,
            settings.tunnel_ipv6,
            settings.keep_gateway_direct,
            dns_summary,
            config_fingerprint(&sanitized),
            allowed_display
        ),
    );

    let had_rustcord_running = !running_rustcord_pids().is_empty();
    if settings.restart_rustcord_on_activate && had_rustcord_running {
        if let Ok(mut s) = state.lock() {
            s.busy_message = Some("Fechando RustCord (sem afetar o Discord)…".into());
        }
        logger.info("rustcord", "Encerrando apenas rustcord.exe para entrar no túnel limpo…");
        kill_rustcord_only()?;
    }

    if let Ok(mut s) = state.lock() {
        s.busy_message = Some("Aguardando UAC e subindo túnel…".into());
    }
    let handle = start_wiresock_supervised(
        &ws.executable,
        &cfg_path,
        &stop_flag_path(data_dir),
        &cmd_flag_path(data_dir),
        &runtime_log_path(data_dir),
        logger,
    )?;

    logger.info("wiresock", "Aguardando estabilização do túnel (2s)…");
    thread::sleep(Duration::from_millis(2000));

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

    Ok(ActivatedTunnel {
        handle,
        route_id: route.id.clone(),
        route_name: route.name.clone(),
        endpoint: route.endpoint_display(),
        key_hash: route.key_hash.clone(),
        key_label: route.key_badge().to_string(),
        is_shared_key: route.is_shared_key,
        rc_info: rc,
    })
}

fn open_folder(path: &PathBuf) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}
