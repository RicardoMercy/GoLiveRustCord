#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod autostart;
mod config;
mod controller;
mod discovery;
mod hotkey;
mod icon;
mod ipc;
mod logger;
mod ping;
mod rustcord_log;
mod stability;
mod tray_host;
mod ui_render;
mod updater;
mod wg_sanitize;
mod win32;
mod wiresock;

use config::{app_data_dir, load_all_routes, load_settings, resolve_selected_route, wiresock_config_path};
use discovery::{discover_rustcord, running_rustcord_pids};
use logger::redact_secrets;
use ping::ping_host;
use rustcord_log::RustCordLogTailer;
use std::time::Duration;
use wg_sanitize::{
    format_allowed_apps, resolve_discord_disallowed_ips_detailed, rustcord_allowed_apps,
    sanitize_wireguard_config, SanitizeOptions,
};
use wiresock::{
    detect_wiresock_sdk, inspect_wiresock_ownership, run_install_service_mode,
    run_restore_network_mode, run_service_mode, run_supervisor_mode, run_uninstall_service_mode,
};

pub const APP_WINDOW_TITLE: &str = "GoLive RustCord — Zero Conta";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Pure-Rust elevated helper modes (no GUI, no PowerShell supervisor!)
    if args.iter().any(|a| a == "--service") {
        run_service_mode();
        return;
    }
    if args.iter().any(|a| a == "--install-service") {
        let code = run_install_service_mode(&args);
        std::process::exit(code);
    }
    if args.iter().any(|a| a == "--uninstall-service") {
        let code = run_uninstall_service_mode();
        std::process::exit(code);
    }
    if args.iter().any(|a| a == "--supervisor") {
        run_supervisor_mode(&args);
        return;
    }
    if args.iter().any(|a| a == "--restore-network") {
        run_restore_network_mode(&args);
        return;
    }
    if args.iter().any(|a| a == "--quit") {
        quit_existing_instance();
        return;
    }

    let post_update = args.iter().any(|a| a == "--post-update");
    updater::cleanup_old_binaries();
    if post_update {
        updater::sync_helper_service_if_outdated();
    }

    // On-demand thin GUI client spawned by tray_host
    if args.iter().any(|a| a == "--gui") {
        app::run_gui_process();
        return;
    }

    if let Some(idx) = args.iter().position(|a| a == "--render-preview") {
        let out_path = args
            .get(idx + 1)
            .cloned()
            .unwrap_or_else(|| "preview.bmp".to_string());
        let view_name = args
            .get(idx + 2)
            .map(String::as_str)
            .unwrap_or("home");
        if let Err(e) = app::render_preview_bmp(&out_path, view_name) {
            attach_parent_console();
            eprintln!("Erro ao gerar preview: {e}");
            std::process::exit(1);
        }
        return;
    }

    if args.iter().any(|a| a == "--check-update") {
        attach_parent_console();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        println!(
            "=== GoLive RustCord v{} — Verificação de Atualização ===",
            updater::CURRENT_VERSION
        );
        println!("Feed: {}", updater::UPDATE_FEED_URL);
        match updater::check_for_update(&cancel) {
            Ok((Some(avail), latest)) => {
                println!(
                    "UPDATE AVAILABLE: v{} (atual: v{}, {} bytes, sha256={})",
                    latest,
                    updater::CURRENT_VERSION,
                    avail.manifest.bytes,
                    avail.manifest.sha256
                );
            }
            Ok((None, latest)) => {
                println!(
                    "UP TO DATE: v{} (latest no GitHub: v{})",
                    updater::CURRENT_VERSION,
                    latest
                );
            }
            Err(e) => {
                eprintln!("ERRO: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if args
        .iter()
        .any(|a| a == "--status" || a == "--diagnose" || a == "--preview-config" || a == "--probe-routes")
    {
        attach_parent_console();
        run_cli_mode(&args);
        return;
    }

    // Default / --start-minimized: pure-Win32 tray host (ZERO OpenGL/WGL/VRAM!)
    // If `--post-update`, wait up to 3s for the outgoing instance to drop the mutex.
    let single_instance = if post_update {
        let mut guard = None;
        for _ in 0..30 {
            if let Some(g) = acquire_single_instance_guard() {
                guard = Some(g);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        guard
    } else {
        acquire_single_instance_guard()
    };

    let Some(single_instance) = single_instance else {
        focus_existing_window();
        return;
    };

    let start_minimized = if post_update {
        false
    } else {
        autostart::started_minimized()
    };
    let should_restart = tray_host::run_tray_host(start_minimized, post_update);
    // Explicitly drop mutex BEFORE launching the newly swapped binary so it acquires immediately.
    drop(single_instance);
    if should_restart {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).arg("--post-update").spawn();
        }
    }
}

#[cfg(windows)]
struct SingleInstanceGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(not(windows))]
struct SingleInstanceGuard;

fn acquire_single_instance_guard() -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name = win32::wide("Local\\GoLiveRustCord_SingleInstance");
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Some(SingleInstanceGuard(std::ptr::null_mut()));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
    #[cfg(not(windows))]
    {
        Some(SingleInstanceGuard)
    }
}

fn quit_existing_instance() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowExW, FindWindowW, PostMessageW, HWND_MESSAGE,
        };
        let ipc_cls = win32::wide(tray_host::IPC_CLASS_NAME);
        let find_ipc = || unsafe {
            let top = FindWindowW(ipc_cls.as_ptr(), std::ptr::null());
            if !top.is_null() {
                top
            } else {
                FindWindowExW(HWND_MESSAGE, std::ptr::null_mut(), ipc_cls.as_ptr(), std::ptr::null())
            }
        };
        let ipc = find_ipc();
        if ipc.is_null() {
            return;
        }
        unsafe {
            let _ = PostMessageW(ipc, tray_host::WM_QUIT_APP, 0, 0);
        }
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(100));
            if find_ipc().is_null() {
                break;
            }
        }
    }
}

fn focus_existing_window() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            FindWindowExW, FindWindowW, IsIconic, PostMessageW, SetForegroundWindow, ShowWindow,
            HWND_MESSAGE, SW_RESTORE, SW_SHOW,
        };
        let ipc_cls = win32::wide(tray_host::IPC_CLASS_NAME);
        let ipc = unsafe {
            let top = FindWindowW(ipc_cls.as_ptr(), std::ptr::null());
            if !top.is_null() {
                top
            } else {
                FindWindowExW(HWND_MESSAGE, std::ptr::null_mut(), ipc_cls.as_ptr(), std::ptr::null())
            }
        };
        if !ipc.is_null() {
            unsafe {
                let _ = PostMessageW(ipc, tray_host::WM_SHOW_MAIN_WINDOW, 0, 0);
            }
            return;
        }
        let title = win32::wide(APP_WINDOW_TITLE);
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                } else {
                    ShowWindow(hwnd, SW_SHOW);
                }
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }
}

fn attach_parent_console() {
    #[cfg(windows)]
    unsafe {
        let _ = windows_sys::Win32::System::Console::AttachConsole(
            windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
        );
        win32::set_console_utf8();
    }
}

fn run_cli_mode(args: &[String]) {
    let data_dir = app_data_dir();
    let settings = load_settings(&data_dir);
    let routes = load_all_routes(&data_dir);
    let rc = discover_rustcord(settings.manual_rustcord_path.as_deref());
    let pids = running_rustcord_pids();
    let ws = detect_wiresock_sdk();
    let cfg_path = wiresock_config_path(&data_dir);
    let ext = inspect_wiresock_ownership(&cfg_path, None);

    let mut tailer = RustCordLogTailer::new();
    let _ = tailer.poll();

    if args.iter().any(|a| a == "--preview-config") {
        let route = resolve_selected_route(&routes, &settings).expect("nenhuma rota disponivel");
        let allowed =
            format_allowed_apps(&rustcord_allowed_apps(rc.as_ref().map(|r| r.exe_path.as_path())))
                .unwrap();
        let dns_res = resolve_discord_disallowed_ips_detailed(
            settings.tunnel_ipv6,
            settings.keep_gateway_direct,
        );
        let sanitized = sanitize_wireguard_config(
            &route.raw_config,
            &allowed,
            &SanitizeOptions {
                tunnel_ipv6: settings.tunnel_ipv6,
                mtu: Some(settings.mtu),
                keepalive: Some(10),
                disallowed_ips: dns_res.cidr_list,
            },
        )
        .unwrap();
        println!("=== PREVIEW wiresock-rustcord.conf (chaves ocultadas) ===");
        println!("Rota: {} ({})", route.name, route.endpoint_display());
        println!(
            "DNS Gateway: ok={} falhas={:?}",
            dns_res.resolved_count, dns_res.failed_hosts
        );
        println!("{}", redact_secrets(&sanitized));
        return;
    }

    if args.iter().any(|a| a == "--probe-routes") {
        println!(
            "=== GoLive RustCord v{} — Teste de latência ICMP ===",
            env!("CARGO_PKG_VERSION")
        );
        let mut unique_hosts: Vec<String> = Vec::new();
        for r in &routes {
            if !unique_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&r.endpoint_host))
            {
                unique_hosts.push(r.endpoint_host.clone());
            }
        }
        let handles: Vec<_> = unique_hosts
            .into_iter()
            .map(|h| {
                std::thread::spawn(move || {
                    let res = ping_host(&h, 2);
                    (h, res)
                })
            })
            .collect();
        let mut results: std::collections::HashMap<String, ping::PingResult> =
            std::collections::HashMap::new();
        for h in handles {
            if let Ok((host, res)) = h.join() {
                results.insert(host.to_ascii_lowercase(), res);
            }
        }
        for r in &routes {
            let icmp = results
                .get(&r.endpoint_host.to_ascii_lowercase())
                .cloned()
                .unwrap_or(ping::PingResult {
                    avg_ms: None,
                    loss_pct: 100,
                });
            println!(
                "  - [{}|{}] {} ({}) | ICMP={}ms/{}%loss",
                r.source.badge(),
                r.key_badge(),
                r.name,
                r.endpoint_display(),
                icmp.avg_ms.map(|m| m.to_string()).unwrap_or_else(|| "-".into()),
                icmp.loss_pct
            );
        }
        return;
    }

    if args.iter().any(|a| a == "--diagnose") {
        let disk_logs = logger::read_recent_entries_from_disk(&data_dir, 120);
        let ws_runtime_logs: Vec<String> = std::fs::read_to_string(config::runtime_log_path(&data_dir))
            .map(|raw| {
                let lines: Vec<String> = raw
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(redact_secrets)
                    .collect();
                let start = lines.len().saturating_sub(60);
                lines[start..].to_vec()
            })
            .unwrap_or_default();
        let dns_res = resolve_discord_disallowed_ips_detailed(
            settings.tunnel_ipv6,
            settings.keep_gateway_direct,
        );
        let allowed_apps = format_allowed_apps(&rustcord_allowed_apps(
            rc.as_ref().map(|r| r.exe_path.as_path()),
        ))
        .unwrap_or_else(|_| "rustcord.exe".into());
        let snap = controller::SharedSnapshot {
            status: controller::TunnelStatus::Inactive,
            busy: false,
            busy_message: None,
            rustcord: rc,
            rustcord_pids: pids,
            wiresock: ws,
            external_ws: ext,
            routes,
            cooldown_route_ids: Vec::new(),
            settings,
            telemetry: tailer.telemetry,
            logs: disk_logs,
            ws_runtime_logs,
            active_elapsed_secs: None,
            economy_countdown_secs: None,
            economy_hold_note: None,
            block_alert: None,
            last_notice: None,
            pinging: false,
            failover_count: 0,
            generated_allowed_apps: allowed_apps,
            data_dir_display: data_dir.to_string_lossy().to_string(),
            last_gateway_dns_summary: format!(
                "ok={} falhas=[{}]",
                dns_res.resolved_count,
                dns_res.failed_hosts.join(", ")
            ),
            voice_direct_ips: Vec::new(),
            hotkey_paused: false,
            app_started_at: std::time::Instant::now(),
        };
        println!("{}", controller::build_diagnostic_report_from_snapshot(&snap));
        return;
    }

    println!("=== GoLive RustCord v{} ===", env!("CARGO_PKG_VERSION"));
    println!("OS: {}", win32::os_version_string());
    println!("Data dir: {}", data_dir.display());
    println!("Autostart: {}", autostart::is_enabled());
    println!(
        "RAM atual: {}",
        win32::process_working_set_kb()
            .map(|kb| format!("{:.1} MB", kb as f64 / 1024.0))
            .unwrap_or_else(|| "?".into())
    );
    println!(
        "RustCord: {} (rodando: {:?})",
        rc.as_ref()
            .map(|r| format!(
                "{} v{} [{}]",
                r.exe_path.display(),
                r.version.as_deref().unwrap_or("?"),
                r.detected_by
            ))
            .unwrap_or_else(|| "NAO ENCONTRADO".into()),
        pids
    );
    println!(
        "WireSock: {}",
        ws.as_ref()
            .map(|w| format!(
                "{} v{} (recomendada={}, driver={} running={})",
                w.executable.display(),
                w.version_string(),
                w.is_recommended(),
                w.driver_name.as_deref().unwrap_or("?"),
                w.driver_running
            ))
            .unwrap_or_else(|| "NAO ENCONTRADO".into())
    );
    println!(
        "WireSock ativo agora: active={} owned={} desc={}",
        ext.active,
        ext.owned,
        ext.description.as_deref().unwrap_or("-")
    );
    println!("Rotas disponiveis: {}", routes.len());
    for r in &routes {
        let avoided_txt = if r.is_avoided(&settings.avoided_key_hashes) {
            " [EVITADA]"
        } else {
            ""
        };
        println!(
            "  - [{} | {}]{avoided_txt} {} ({})",
            r.source.badge(),
            r.key_badge(),
            r.name,
            r.endpoint_display()
        );
    }
    let udp_ping_str = tailer
        .telemetry
        .last_udp_ping_ms
        .map(|m| format!("{m}ms"))
        .unwrap_or_else(|| "-".into());
    println!(
        "Telemetria rustcord.log: existe={} ver={} gateway={} voz={}({}) udp_ping={} fase={:?} waiting_peer={} ({})",
        tailer.telemetry.log_exists,
        tailer.telemetry.detected_version.as_deref().unwrap_or("?"),
        tailer.telemetry.gateway_connected,
        tailer.telemetry.voice_connected,
        tailer.telemetry.voice_server.as_deref().unwrap_or("-"),
        udp_ping_str,
        tailer.telemetry.watch_phase,
        tailer.telemetry.waiting_for_peer,
        tailer.telemetry.last_event_summary
    );
}
