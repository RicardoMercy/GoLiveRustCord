//! Ultra-lightweight pure-Win32 + `tiny-skia` + ClearType GDI GUI client (`--gui`).
//! Zero OpenGL, zero WGL, zero DirectX, zero DXGI swapchain -> 0% G-Sync/VRR flicker!
//! Runs as an on-demand child process of `tray_host`; closing it frees 100% of GUI memory.

use crate::config::{app_data_dir, load_all_routes, load_settings, EconomyMode};
use crate::controller::TunnelStatus;
use crate::ipc::{IpcClient, UiCommand, UiRouteView, UiSnapshot};
use crate::ui_render::*;
use crate::updater::{
    self, format_bytes, UpdatePhase, UpdateTask, CURRENT_VERSION, GITHUB_PAGES_URL,
};
use crate::win32;
use chrono::Utc;
use std::cell::RefCell;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tiny_skia::Pixmap;

const LOGICAL_W: f32 = 468.0;
const LOGICAL_H: f32 = 604.0;
const HEADER_H: f32 = 54.0;
const SIDE_PAD: f32 = 24.0;
const CONTENT_W: f32 = LOGICAL_W - SIDE_PAD * 2.0; // 420.0

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Home,
    Routes,
    Diagnostics,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsTab {
    General,
    Updates,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HitAction {
    WinMinimize,
    WinClose,
    OpenHome,
    OpenDiagnostics,
    OpenSettings,
    OpenUpdates,
    ToggleTunnel,
    OpenRoutes,
    CycleEconomyQuick,
    CopyLog,
    InstallWireSock,
    // Routes view
    PingAll,
    ProbeWg,
    ImportConf,
    OpenRoutesDir,
    SelectRoute(String),
    ToggleAvoidKey { key_hash: String, label: String },
    SwitchNextRoute,
    ClearAvoided,
    // Diagnostics view
    LaunchRustCord,
    RestoreNetwork,
    OpenDataDir,
    // Settings tabs
    SetTab(SettingsTab),
    SetEconomy(EconomyMode),
    EconomyDelayDelta(i32),
    SetMtu(u16),
    ToggleAutoFailover,
    ToggleGatewayDirect,
    TogglePreferExclusive,
    ToggleIpv6,
    ToggleRestartRc,
    ToggleAutoBlock,
    ToggleHotkey,
    ToggleMinimizeToTray,
    ToggleStartWithWindows,
    BrowseRustCord,
    // Updates tab
    UpdatePrimary,
    ToggleAutoCheckUpdates,
    OpenGithubPages,
}

#[derive(Clone)]
struct HitRect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    action: HitAction,
    is_circle: bool,
}

impl HitRect {
    fn contains(&self, px: f32, py: f32) -> bool {
        if self.is_circle {
            let cx = self.x + self.w * 0.5;
            let cy = self.y + self.h * 0.5;
            let r = self.w.min(self.h) * 0.5;
            (px - cx).powi(2) + (py - cy).powi(2) <= r * r
        } else {
            px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
        }
    }
}

#[derive(Clone, Copy)]
struct TextCmd {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    color: [u8; 4],
    size_pt: f32,
    weight: i32,
    align: TextAlign,
    mono: bool,
    ellipsis: bool,
    text_idx: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextAlign {
    Left,
    Center,
    Right,
}

struct DrawList {
    texts: Vec<String>,
    cmds: Vec<TextCmd>,
    hits: Vec<HitRect>,
}

impl DrawList {
    fn new() -> Self {
        Self {
            texts: Vec::new(),
            cmds: Vec::new(),
            hits: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn text(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        s: impl Into<String>,
        color: [u8; 4],
        size_pt: f32,
        weight: i32,
        align: TextAlign,
        mono: bool,
        ellipsis: bool,
    ) {
        let idx = self.texts.len();
        self.texts.push(s.into());
        self.cmds.push(TextCmd {
            x,
            y,
            w,
            h,
            color,
            size_pt,
            weight,
            align,
            mono,
            ellipsis,
            text_idx: idx,
        });
    }

    fn hit(&mut self, x: f32, y: f32, w: f32, h: f32, action: HitAction) {
        self.hits.push(HitRect {
            x,
            y,
            w,
            h,
            action,
            is_circle: false,
        });
    }

    fn hit_circle(&mut self, cx: f32, cy: f32, r: f32, action: HitAction) {
        self.hits.push(HitRect {
            x: cx - r,
            y: cy - r,
            w: r * 2.0,
            h: r * 2.0,
            action,
            is_circle: true,
        });
    }
}

struct AppState {
    view: View,
    settings_tab: SettingsTab,
    snap: Option<UiSnapshot>,
    ipc: Option<Arc<IpcClient>>,
    updater: UpdateTask,
    scroll_routes: f32,
    scroll_logs: f32,
    scroll_settings: f32,
    hover_action: Option<HitAction>,
    pressed_action: Option<HitAction>,
    copied_until: Option<Instant>,
    started_at: Instant,
    hits: Vec<HitRect>,
    hwnd: isize,
    dpi: u32,
    tracking_leave: bool,
    auto_update_checked_once: bool,
    anim_timer_active: bool,
    last_routes_max_scroll: f32,
    last_logs_max_scroll: f32,
    last_settings_max_scroll: f32,
    shutting_down: bool,
}

impl AppState {
    fn new(ipc: Option<Arc<IpcClient>>, post_update: bool) -> Self {
        let mut upd = UpdateTask::default();
        if post_update {
            upd.mark_just_updated();
        }
        Self {
            view: if post_update { View::Settings } else { View::Home },
            settings_tab: if post_update {
                SettingsTab::Updates
            } else {
                SettingsTab::General
            },
            snap: ipc.as_ref().and_then(|c| c.latest()),
            ipc,
            updater: upd,
            scroll_routes: 0.0,
            scroll_logs: 0.0,
            scroll_settings: 0.0,
            hover_action: None,
            pressed_action: None,
            copied_until: None,
            started_at: Instant::now(),
            hits: Vec::new(),
            hwnd: 0,
            dpi: 96,
            tracking_leave: false,
            auto_update_checked_once: post_update,
            anim_timer_active: false,
            last_routes_max_scroll: 0.0,
            last_logs_max_scroll: 0.0,
            last_settings_max_scroll: 0.0,
            shutting_down: false,
        }
    }

    fn scale(&self) -> f32 {
        (self.dpi as f32 / 96.0).max(1.0)
    }

    fn send(&self, cmd: UiCommand) {
        if let Some(ref ipc) = self.ipc {
            ipc.send_cmd(&cmd);
        }
    }

    fn is_copied_flash(&self) -> bool {
        self.copied_until.is_some_and(|t| Instant::now() < t)
    }

    fn orb_state(&self) -> OrbVisualState {
        let Some(ref s) = self.snap else {
            return OrbVisualState::Idle;
        };
        if s.busy && matches!(s.status, TunnelStatus::Connecting | TunnelStatus::Inactive) {
            return OrbVisualState::Connecting;
        }
        match s.status {
            TunnelStatus::Active { .. } => OrbVisualState::Active,
            TunnelStatus::Connecting => OrbVisualState::Connecting,
            TunnelStatus::EconomyReleased { .. } => OrbVisualState::Economy,
            TunnelStatus::Error(_) => OrbVisualState::Error,
            TunnelStatus::ExternalActive { .. } => OrbVisualState::Error,
            TunnelStatus::Inactive => OrbVisualState::Idle,
        }
    }

    fn needs_anim_timer(&self) -> bool {
        if self.updater.busy() {
            return true;
        }
        if self.updater.check_anim_start.is_some_and(|t| t.elapsed().as_secs_f32() < CHECK_ANIM_SECS + 0.05) {
            return true;
        }
        if self.copied_until.is_some() {
            return true;
        }
        if matches!(self.orb_state(), OrbVisualState::Connecting) && self.view == View::Home {
            return true;
        }
        false
    }

    fn active_route<'a>(&self, s: &'a UiSnapshot) -> Option<&'a UiRouteView> {
        if s.settings.selected_route_id != "auto" {
            if let Some(r) = s.routes.iter().find(|r| r.id == s.settings.selected_route_id) {
                return Some(r);
            }
        }
        if let Some(ref rid) = s.resolved_auto_route_id {
            if let Some(r) = s.routes.iter().find(|r| &r.id == rid) {
                return Some(r);
            }
        }
        s.routes.first()
    }

    fn is_hovered(&self, act: &HitAction) -> bool {
        self.hover_action.as_ref() == Some(act)
    }

    fn is_pressed(&self, act: &HitAction) -> bool {
        self.pressed_action.as_ref() == Some(act)
    }

    fn handle_action(&mut self, action: HitAction) {
        match action {
            HitAction::WinMinimize => {
                #[cfg(windows)]
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(
                        self.hwnd as _,
                        windows_sys::Win32::UI::WindowsAndMessaging::SW_MINIMIZE,
                    );
                }
            }
            HitAction::WinClose => {
                let min_to_tray = self
                    .snap
                    .as_ref()
                    .map(|s| s.settings.minimize_to_tray_on_close)
                    .unwrap_or(true);
                if !min_to_tray {
                    self.send(UiCommand::Shutdown);
                }
                #[cfg(windows)]
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::DestroyWindow(self.hwnd as _);
                }
            }
            HitAction::OpenHome => {
                self.view = View::Home;
            }
            HitAction::OpenDiagnostics => {
                self.view = View::Diagnostics;
                self.scroll_logs = self.last_logs_max_scroll;
            }
            HitAction::OpenSettings => {
                self.view = View::Settings;
            }
            HitAction::OpenUpdates => {
                self.view = View::Settings;
                self.settings_tab = SettingsTab::Updates;
                if !self.updater.busy() && self.updater.available.is_none() && !self.updater.up_to_date {
                    self.updater.start_check(false);
                }
            }
            HitAction::ToggleTunnel => self.send(UiCommand::ToggleTunnel),
            HitAction::OpenRoutes => self.view = View::Routes,
            HitAction::CycleEconomyQuick => {
                if let Some(ref s) = self.snap {
                    let mut cfg = s.settings.clone();
                    cfg.economy_mode = if cfg.economy_mode == EconomyMode::Off {
                        EconomyMode::OnVideoFlow
                    } else {
                        EconomyMode::Off
                    };
                    self.send(UiCommand::UpdateSettings(cfg));
                }
            }
            HitAction::CopyLog => {
                self.send(UiCommand::CopyFullLog);
                self.copied_until = Some(Instant::now() + Duration::from_secs(2) + Duration::from_millis(400));
            }
            HitAction::InstallWireSock => self.send(UiCommand::InstallWireSock),
            HitAction::PingAll => self.send(UiCommand::PingAllRoutes),
            HitAction::ProbeWg => self.send(UiCommand::ProbeSelectedRouteWg),
            HitAction::ImportConf => {
                if let Some(path) = win32::pick_file_dialog(
                    self.hwnd,
                    "Importar configuração WireGuard (.conf)",
                    &[("Configuração WireGuard (*.conf)", "*.conf"), ("Todos os arquivos", "*.*")],
                ) {
                    self.send(UiCommand::ImportConf(path.to_string_lossy().to_string()));
                }
            }
            HitAction::OpenRoutesDir => self.send(UiCommand::OpenRoutesDir),
            HitAction::SelectRoute(id) => {
                if let Some(ref s) = self.snap {
                    let mut cfg = s.settings.clone();
                    cfg.selected_route_id = id;
                    self.send(UiCommand::UpdateSettings(cfg));
                    self.view = View::Home;
                }
            }
            HitAction::ToggleAvoidKey { key_hash, label } => {
                self.send(UiCommand::ToggleAvoidKey {
                    key_hash,
                    label,
                    switch_if_active: true,
                });
            }
            HitAction::SwitchNextRoute => self.send(UiCommand::SwitchToNextRoute { avoid_current: true }),
            HitAction::ClearAvoided => self.send(UiCommand::ClearAvoidedKeys),
            HitAction::LaunchRustCord => self.send(UiCommand::LaunchRustCord),
            HitAction::RestoreNetwork => self.send(UiCommand::RestoreNetwork),
            HitAction::OpenDataDir => self.send(UiCommand::OpenDataDir),
            HitAction::SetTab(tab) => self.settings_tab = tab,
            HitAction::SetEconomy(mode) => {
                if let Some(ref s) = self.snap {
                    let mut cfg = s.settings.clone();
                    cfg.economy_mode = mode;
                    self.send(UiCommand::UpdateSettings(cfg));
                }
            }
            HitAction::EconomyDelayDelta(delta) => {
                if let Some(ref s) = self.snap {
                    let mut cfg = s.settings.clone();
                    cfg.economy_delay_secs = (cfg.economy_delay_secs as i32 + delta).clamp(2, 15) as u32;
                    self.send(UiCommand::UpdateSettings(cfg));
                }
            }
            HitAction::SetMtu(mtu) => {
                if let Some(ref s) = self.snap {
                    let mut cfg = s.settings.clone();
                    cfg.mtu = mtu;
                    self.send(UiCommand::UpdateSettings(cfg));
                }
            }
            HitAction::ToggleAutoFailover => self.mutate_settings(|c| c.auto_failover_on_instability = !c.auto_failover_on_instability),
            HitAction::ToggleGatewayDirect => self.mutate_settings(|c| c.keep_gateway_direct = !c.keep_gateway_direct),
            HitAction::TogglePreferExclusive => self.mutate_settings(|c| c.prefer_exclusive_route = !c.prefer_exclusive_route),
            HitAction::ToggleIpv6 => self.mutate_settings(|c| c.tunnel_ipv6 = !c.tunnel_ipv6),
            HitAction::ToggleRestartRc => self.mutate_settings(|c| c.restart_rustcord_on_activate = !c.restart_rustcord_on_activate),
            HitAction::ToggleAutoBlock => self.mutate_settings(|c| c.auto_activate_on_block = !c.auto_activate_on_block),
            HitAction::ToggleHotkey => self.mutate_settings(|c| c.hotkey_enabled = !c.hotkey_enabled),
            HitAction::ToggleMinimizeToTray => self.mutate_settings(|c| c.minimize_to_tray_on_close = !c.minimize_to_tray_on_close),
            HitAction::ToggleStartWithWindows => {
                if let Some(ref s) = self.snap {
                    let next = !s.settings.start_with_windows;
                    self.send(UiCommand::ToggleStartWithWindows(next));
                }
            }
            HitAction::BrowseRustCord => {
                if let Some(path) = win32::pick_file_dialog(
                    self.hwnd,
                    "Selecionar rustcord.exe",
                    &[("Executável (*.exe)", "*.exe"), ("Todos os arquivos", "*.*")],
                ) {
                    if let Some(ref s) = self.snap {
                        let mut cfg = s.settings.clone();
                        cfg.manual_rustcord_path = Some(path.to_string_lossy().to_string());
                        self.send(UiCommand::UpdateSettings(cfg));
                        self.send(UiCommand::RefreshEnvironment);
                    }
                }
            }
            HitAction::UpdatePrimary => {
                if self.updater.busy() {
                    if matches!(self.updater.phase(), UpdatePhase::Checking | UpdatePhase::Downloading) {
                        self.updater.cancel();
                    }
                } else if self.updater.available.is_some() {
                    self.updater.start_download_and_apply();
                } else {
                    self.updater.start_check(false);
                }
            }
            HitAction::ToggleAutoCheckUpdates => self.mutate_settings(|c| c.auto_check_updates = !c.auto_check_updates),
            HitAction::OpenGithubPages => win32::open_url(GITHUB_PAGES_URL),
        }
    }

    fn mutate_settings(&self, f: impl FnOnce(&mut crate::config::AppSettings)) {
        if let Some(ref s) = self.snap {
            let mut cfg = s.settings.clone();
            f(&mut cfg);
            self.send(UiCommand::UpdateSettings(cfg));
        }
    }

    fn maybe_auto_check_update(&mut self) {
        if self.auto_update_checked_once || self.updater.busy() {
            return;
        }
        let Some(ref s) = self.snap else {
            return;
        };
        self.auto_update_checked_once = true;
        if !s.settings.auto_check_updates {
            return;
        }
        let now = Utc::now();
        if updater::auto_check_due(s.settings.last_update_check_utc.as_deref(), now) {
            let mut cfg = s.settings.clone();
            cfg.last_update_check_utc = Some(now.to_rfc3339());
            self.send(UiCommand::UpdateSettings(cfg));
            self.updater.start_check(true);
        }
    }

    fn render(&mut self, px_w: u32, px_h: u32) -> Option<(Pixmap, DrawList)> {
        let mut pm = Pixmap::new(px_w.max(1), px_h.max(1))?;
        let mut dl = DrawList::new();
        let s = self.scale();
        let orb_state = self.orb_state();
        let orb_cy = 186.0 * s;

        // Ambient cosmic background
        draw_cosmic_background(
            &mut pm,
            px_w as f32,
            px_h as f32,
            LOGICAL_W * 0.5 * s,
            if self.view == View::Home { orb_cy } else { 40.0 * s },
            if self.view == View::Home {
                orb_state
            } else {
                OrbVisualState::Idle
            },
        );

        // Top Header Bar (shared on all views)
        self.render_header(&mut pm, &mut dl, s);

        match self.view {
            View::Home => self.render_home(&mut pm, &mut dl, s, orb_state),
            View::Routes => self.render_routes(&mut pm, &mut dl, s),
            View::Diagnostics => self.render_diagnostics(&mut pm, &mut dl, s),
            View::Settings => self.render_settings(&mut pm, &mut dl, s),
        }

        // Crisp 1px outer frame hairline for frameless perfection
        stroke_round_rect(
            &mut pm,
            0.5,
            0.5,
            px_w as f32 - 1.0,
            px_h as f32 - 1.0,
            10.0 * s,
            1.0,
            rgba_a(54, 46, 86, 200),
        );

        self.hits = dl.hits.clone();
        Some((pm, dl))
    }

    fn render_header(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        let logo_x = 18.0 * s;
        let logo_y = 17.0 * s;
        draw_brand_logo(pm, logo_x, logo_y, 20.0 * s);
        dl.hit(logo_x - 4.0 * s, logo_y - 4.0 * s, 160.0 * s, 28.0 * s, HitAction::OpenHome);

        dl.text(
            44.0 * s,
            15.0 * s,
            68.0 * s,
            24.0 * s,
            "GoLive",
            [255, 255, 255, 255],
            12.8,
            700,
            TextAlign::Left,
            false,
            false,
        );
        dl.text(
            107.0 * s,
            15.0 * s,
            10.0 * s,
            24.0 * s,
            "|",
            [74, 66, 108, 255],
            12.0,
            400,
            TextAlign::Center,
            false,
            false,
        );
        dl.text(
            119.0 * s,
            15.0 * s,
            82.0 * s,
            24.0 * s,
            "RustCord",
            [188, 182, 216, 255],
            12.2,
            400,
            TextAlign::Left,
            false,
            false,
        );

        // Right cluster anchored from right edge so nothing ever clips or overlaps
        let rw = LOGICAL_W * s;
        let cls_x = rw - 36.0 * s;
        let min_x = rw - 63.0 * s;
        let gear_x = rw - 96.0 * s;
        let diag_x = rw - 125.0 * s;
        let div_x = rw - 131.0 * s;
        let status_txt_x = rw - 228.0 * s;
        let dot_x = rw - 237.0 * s;
        let dot_y = 27.0 * s;

        let rc_running = self.snap.as_ref().is_some_and(|sn| !sn.rustcord_pids.is_empty());
        let dot_col = if rc_running { rgba(EMERALD) } else { rgba_a(118, 112, 146, 255) };
        if rc_running {
            fill_circle(pm, dot_x, dot_y, 6.2 * s, rgba_a(34, 211, 132, 48));
        }
        fill_circle(pm, dot_x, dot_y, 3.2 * s, dot_col);
        dl.text(
            status_txt_x,
            15.0 * s,
            94.0 * s,
            24.0 * s,
            if rc_running { "RustCord ativo" } else { "RustCord parado" },
            if rc_running {
                [214, 212, 232, 255]
            } else {
                [140, 134, 168, 255]
            },
            9.6,
            400,
            TextAlign::Left,
            false,
            true,
        );

        // Divider before icons
        draw_line(pm, div_x, 18.0 * s, div_x, 36.0 * s, 1.0 * s, rgba_a(54, 48, 82, 190));

        // Pulse icon (Diagnostics & Logs)
        let diag_hov = self.is_hovered(&HitAction::OpenDiagnostics) || self.view == View::Diagnostics;
        if diag_hov {
            fill_round_rect(pm, diag_x, 14.0 * s, 26.0 * s, 26.0 * s, 7.0 * s, rgba(BTN_SUBTLE_HOV));
        }
        draw_pulse_icon(
            pm,
            diag_x + 13.0 * s,
            27.0 * s,
            15.5 * s,
            if self.view == View::Diagnostics {
                rgba(ACCENT_LIGHT)
            } else if diag_hov {
                rgba_a(255, 255, 255, 255)
            } else {
                rgba_a(210, 206, 232, 235)
            },
        );
        dl.hit(diag_x, 14.0 * s, 26.0 * s, 26.0 * s, HitAction::OpenDiagnostics);

        // Gear icon (Settings & Updates)
        let gear_hov = self.is_hovered(&HitAction::OpenSettings) || self.view == View::Settings;
        if gear_hov {
            fill_round_rect(pm, gear_x, 14.0 * s, 26.0 * s, 26.0 * s, 7.0 * s, rgba(BTN_SUBTLE_HOV));
        }
        draw_gear_icon(
            pm,
            gear_x + 13.0 * s,
            27.0 * s,
            15.0 * s,
            if self.view == View::Settings {
                rgba(ACCENT_LIGHT)
            } else if gear_hov {
                rgba_a(255, 255, 255, 255)
            } else {
                rgba_a(210, 206, 232, 235)
            },
        );
        if self.updater.available.is_some() {
            fill_circle(pm, gear_x + 21.0 * s, 18.0 * s, 4.2 * s, rgba(EMERALD));
            stroke_circle(pm, gear_x + 21.0 * s, 18.0 * s, 4.2 * s, 1.2 * s, rgba(BG_BASE));
        }
        dl.hit(gear_x, 14.0 * s, 26.0 * s, 26.0 * s, HitAction::OpenSettings);

        // Subtle Minimize button
        let min_hov = self.is_hovered(&HitAction::WinMinimize);
        if min_hov {
            fill_round_rect(pm, min_x, 14.0 * s, 24.0 * s, 26.0 * s, 6.0 * s, rgba(BTN_SUBTLE_HOV));
        }
        draw_line(
            pm,
            min_x + 7.0 * s,
            28.0 * s,
            min_x + 17.0 * s,
            28.0 * s,
            1.4 * s,
            rgba_a(178, 172, 208, if min_hov { 255 } else { 190 }),
        );
        dl.hit(min_x, 14.0 * s, 24.0 * s, 26.0 * s, HitAction::WinMinimize);

        // Subtle Close button (minimizes to tray)
        let cls_hov = self.is_hovered(&HitAction::WinClose);
        if cls_hov {
            fill_round_rect(pm, cls_x, 14.0 * s, 24.0 * s, 26.0 * s, 6.0 * s, rgba_a(220, 62, 78, 210));
        }
        let cc = rgba_a(if cls_hov { 255 } else { 184 }, if cls_hov { 255 } else { 178 }, if cls_hov { 255 } else { 212 }, 230);
        draw_line(pm, cls_x + 8.0 * s, 23.0 * s, cls_x + 16.0 * s, 31.0 * s, 1.4 * s, cc);
        draw_line(pm, cls_x + 16.0 * s, 23.0 * s, cls_x + 8.0 * s, 31.0 * s, 1.4 * s, cc);
        dl.hit(cls_x, 14.0 * s, 24.0 * s, 26.0 * s, HitAction::WinClose);
    }

    fn render_home(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32, state: OrbVisualState) {
        let cx = LOGICAL_W * 0.5 * s;
        let orb_cy = 186.0 * s;
        let orb_r = 76.0 * s;
        let pulse = if state == OrbVisualState::Connecting {
            self.started_at.elapsed().as_secs_f32() * 1.1
        } else {
            0.0
        };

        // 1. Flowing silky wave ribbons sweeping behind the orb
        draw_wave_ribbons(pm, LOGICAL_W * s, orb_cy, s, state, pulse * 0.5);

        // 2. Hero circular power orb with 60 ticks and glossy neon ring
        let hov = self.is_hovered(&HitAction::ToggleTunnel);
        let prs = self.is_pressed(&HitAction::ToggleTunnel);
        draw_hero_orb(pm, cx, orb_cy, orb_r, s, state, hov, prs, pulse);
        dl.hit_circle(cx, orb_cy, orb_r + 12.0 * s, HitAction::ToggleTunnel);

        // 3. Large centered status heading + subtitle
        let heading = state.heading();
        let heading_col = match state {
            OrbVisualState::Active => [236, 255, 246, 255],
            OrbVisualState::Connecting => [255, 232, 180, 255],
            OrbVisualState::Error => [255, 192, 192, 255],
            _ => [255, 255, 255, 255],
        };
        dl.text(
            20.0 * s,
            290.0 * s,
            (LOGICAL_W - 40.0) * s,
            38.0 * s,
            heading,
            heading_col,
            27.5,
            700,
            TextAlign::Center,
            false,
            false,
        );

        let subtitle = self.home_subtitle(state);
        dl.text(
            24.0 * s,
            330.0 * s,
            (LOGICAL_W - 48.0) * s,
            22.0 * s,
            subtitle,
            [168, 162, 196, 255],
            12.8,
            400,
            TextAlign::Center,
            false,
            true,
        );

        // 4. Optional compact inline pill (WireSock missing OR update available)
        let missing_ws = self.snap.as_ref().is_some_and(|sn| sn.wiresock.is_none());
        if missing_ws {
            let py = 358.0 * s;
            let pw = 292.0 * s;
            let px = cx - pw * 0.5;
            let hov_ws = self.is_hovered(&HitAction::InstallWireSock);
            fill_round_rect(
                pm,
                px,
                py,
                pw,
                22.0 * s,
                11.0 * s,
                rgba_a(if hov_ws { 58 } else { 42 }, 30, 38, 230),
            );
            stroke_round_rect(pm, px, py, pw, 22.0 * s, 11.0 * s, 1.0 * s, rgba_a(239, 102, 102, 150));
            dl.text(
                px,
                py,
                pw,
                22.0 * s,
                "WireSock não instalado  ·  Instalar 3.8.2.1",
                [255, 186, 186, 255],
                10.0,
                600,
                TextAlign::Center,
                false,
                false,
            );
            dl.hit(px, py, pw, 22.0 * s, HitAction::InstallWireSock);
        } else if let Some(ref avail) = self.updater.available {
            let py = 358.0 * s;
            let pw = 266.0 * s;
            let px = cx - pw * 0.5;
            let hov_u = self.is_hovered(&HitAction::OpenUpdates);
            fill_round_rect(
                pm,
                px,
                py,
                pw,
                22.0 * s,
                11.0 * s,
                rgba_a(22, if hov_u { 68 } else { 52 }, 48, 230),
            );
            stroke_round_rect(pm, px, py, pw, 22.0 * s, 11.0 * s, 1.0 * s, rgba_a(34, 211, 132, 160));
            dl.text(
                px,
                py,
                pw,
                22.0 * s,
                format!("Nova versão v{}  ·  Atualizar agora", avail.manifest.version),
                [162, 248, 206, 255],
                10.0,
                600,
                TextAlign::Center,
                false,
                false,
            );
            dl.hit(px, py, pw, 22.0 * s, HitAction::OpenUpdates);
        }

        // 5. Main Rounded Glass Card (2 rows: Route + Economy Mode)
        let card_x = SIDE_PAD * s;
        let card_y = 388.0 * s;
        let card_w = CONTENT_W * s;
        let card_h = 126.0 * s;
        let row_h = 63.0 * s;

        fill_round_rect(pm, card_x, card_y, card_w, card_h, 16.0 * s, rgba(CARD_BG));
        stroke_round_rect(pm, card_x, card_y, card_w, card_h, 16.0 * s, 1.0 * s, rgba(CARD_BORDER));

        // Subtle row hover highlight
        if self.is_hovered(&HitAction::OpenRoutes) {
            fill_round_rect(
                pm,
                card_x + 2.0 * s,
                card_y + 2.0 * s,
                card_w - 4.0 * s,
                row_h - 3.0 * s,
                14.0 * s,
                rgba_a(139, 115, 255, 18),
            );
        }
        if self.is_hovered(&HitAction::CycleEconomyQuick) {
            fill_round_rect(
                pm,
                card_x + 2.0 * s,
                card_y + row_h + 1.0 * s,
                card_w - 4.0 * s,
                row_h - 3.0 * s,
                14.0 * s,
                rgba_a(139, 115, 255, 18),
            );
        }

        // Row divider
        draw_line(
            pm,
            card_x + 18.0 * s,
            card_y + row_h,
            card_x + card_w - 18.0 * s,
            card_y + row_h,
            1.0 * s,
            rgba(DIVIDER),
        );

        // Row 1: Selected route with circular flag + signal bars + ping + chevron
        let (route_title, route_sub, flag_kind, ping_ms) = if let Some(ref sn) = self.snap {
            let is_auto = sn.settings.selected_route_id == "auto";
            if let Some(r) = self.active_route(sn) {
                let (title, svr) = friendly_route_label(&r.name);
                let sub = if is_auto {
                    "Rota automática".to_string()
                } else {
                    format!("{svr} · {}", r.key_badge())
                };
                let ms = r.ping_ms.or(r.wg_probe_rtt_ms);
                (title, sub, classify_flag(&r.name, &r.endpoint_host), ms)
            } else {
                ("Sem rotas".into(), "Clique para configurar".into(), FlagKind::Globe, None)
            }
        } else {
            ("Nova York, EUA".into(), "Rota automática".into(), FlagKind::Us, None)
        };

        draw_flag_circle(pm, card_x + 36.0 * s, card_y + row_h * 0.5, 16.0 * s, flag_kind);
        dl.text(
            card_x + 66.0 * s,
            card_y + 13.0 * s,
            210.0 * s,
            21.0 * s,
            route_title,
            [255, 255, 255, 255],
            13.2,
            600,
            TextAlign::Left,
            false,
            true,
        );
        dl.text(
            card_x + 66.0 * s,
            card_y + 34.0 * s,
            200.0 * s,
            18.0 * s,
            route_sub,
            [154, 148, 184, 255],
            11.0,
            400,
            TextAlign::Left,
            false,
            true,
        );

        let ping_label = ping_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "auto".into());
        let ping_col = match ping_ms {
            Some(ms) if ms <= 125 => [235, 232, 250, 255],
            Some(ms) if ms <= 185 => [245, 200, 110, 255],
            Some(_) => [255, 160, 160, 255],
            None => [156, 150, 186, 255],
        };
        draw_signal_bars(pm, card_x + card_w - 102.0 * s, card_y + row_h * 0.5 + 6.0 * s, s, ping_ms);
        dl.text(
            card_x + card_w - 82.0 * s,
            card_y + row_h * 0.5 - 10.0 * s,
            52.0 * s,
            20.0 * s,
            ping_label,
            ping_col,
            11.2,
            500,
            TextAlign::Right,
            false,
            false,
        );
        draw_chevron_right(pm, card_x + card_w - 20.0 * s, card_y + row_h * 0.5, 13.0 * s, rgba_a(166, 160, 196, 210));
        dl.hit(card_x, card_y, card_w, row_h, HitAction::OpenRoutes);

        // Row 2: Economy Mode with leaf badge + pill toggle switch
        let r2_y = card_y + row_h;
        let eco_on = self
            .snap
            .as_ref()
            .is_some_and(|sn| sn.settings.economy_mode != EconomyMode::Off);
        let eco_sub = match self.snap.as_ref().map(|sn| sn.settings.economy_mode) {
            Some(EconomyMode::OnVideoFlow) => "Ao receber vídeo",
            Some(EconomyMode::OnWatchConnected) => "Ao conectar na stream",
            Some(EconomyMode::FixedTimer) => "Timer fixo automático",
            Some(EconomyMode::Off) | None => "Desativado (túnel contínuo)",
        };
        fill_circle(pm, card_x + 36.0 * s, r2_y + row_h * 0.5, 16.0 * s, rgba_a(36, 32, 62, 255));
        draw_leaf_icon(
            pm,
            card_x + 36.0 * s,
            r2_y + row_h * 0.5,
            16.5 * s,
            if eco_on { rgba(ACCENT_LIGHT) } else { rgba_a(140, 134, 170, 255) },
        );
        dl.text(
            card_x + 66.0 * s,
            r2_y + 13.0 * s,
            230.0 * s,
            21.0 * s,
            "Modo economia",
            [255, 255, 255, 255],
            13.2,
            600,
            TextAlign::Left,
            false,
            false,
        );
        dl.text(
            card_x + 66.0 * s,
            r2_y + 34.0 * s,
            230.0 * s,
            18.0 * s,
            eco_sub,
            [154, 148, 184, 255],
            11.0,
            400,
            TextAlign::Left,
            false,
            true,
        );
        draw_toggle_switch(
            pm,
            card_x + card_w - 60.0 * s,
            r2_y + row_h * 0.5 - 12.0 * s,
            44.0 * s,
            24.0 * s,
            eco_on,
            self.is_hovered(&HitAction::CycleEconomyQuick),
        );
        dl.hit(card_x, r2_y, card_w, row_h, HitAction::CycleEconomyQuick);

        // 6. Bottom Glowing Action Pill (1-click Copy Diagnostic Log + Hotkey Badge)
        let pill_x = SIDE_PAD * s;
        let pill_y = 530.0 * s;
        let pill_w = CONTENT_W * s;
        let pill_h = 44.0 * s;
        let copied = self.is_copied_flash();
        let pill_hov = self.is_hovered(&HitAction::CopyLog);
        fill_round_rect(
            pm,
            pill_x,
            pill_y,
            pill_w,
            pill_h,
            12.0 * s,
            if copied {
                rgba_a(16, 48, 36, 240)
            } else if pill_hov {
                rgba_a(26, 22, 48, 255)
            } else {
                rgba(PILL_BG)
            },
        );
        stroke_round_rect(
            pm,
            pill_x,
            pill_y,
            pill_w,
            pill_h,
            12.0 * s,
            1.15 * s,
            if copied {
                rgba(EMERALD)
            } else if pill_hov {
                rgba(ACCENT_PURPLE)
            } else {
                rgba(PILL_BORDER)
            },
        );

        if copied {
            draw_animated_checkmark(
                pm,
                pill_x + 24.0 * s,
                pill_y + pill_h * 0.5,
                16.0 * s,
                self.copied_until.map(|t| (Duration::from_millis(2400).saturating_sub(t.saturating_duration_since(Instant::now()))).as_secs_f32()),
                rgba(EMERALD),
            );
            dl.text(
                pill_x + 42.0 * s,
                pill_y + 11.0 * s,
                260.0 * s,
                22.0 * s,
                "Log copiado com sucesso!",
                [162, 248, 206, 255],
                12.0,
                600,
                TextAlign::Left,
                false,
                false,
            );
        } else {
            draw_sparkle_icon(pm, pill_x + 24.0 * s, pill_y + pill_h * 0.5, 16.0 * s, rgba(ACCENT_LIGHT));
            dl.text(
                pill_x + 42.0 * s,
                pill_y + 11.0 * s,
                245.0 * s,
                22.0 * s,
                "Copiar log de diagnóstico…",
                [214, 210, 238, 255],
                12.0,
                400,
                TextAlign::Left,
                false,
                false,
            );
        }

        // Right keycap badge `Ctrl+Shift+G`
        let kb_w = 82.0 * s;
        let kb_h = 22.0 * s;
        let kb_x = pill_x + pill_w - kb_w - 11.0 * s;
        let kb_y = pill_y + (pill_h - kb_h) * 0.5;
        fill_round_rect(pm, kb_x, kb_y, kb_w, kb_h, 6.0 * s, rgba_a(28, 25, 46, 255));
        stroke_round_rect(pm, kb_x, kb_y, kb_w, kb_h, 6.0 * s, 1.0 * s, rgba_a(66, 58, 98, 220));
        dl.text(
            kb_x,
            kb_y,
            kb_w,
            kb_h,
            "Ctrl+Shift+G",
            [196, 190, 222, 255],
            9.5,
            500,
            TextAlign::Center,
            false,
            false,
        );
        dl.hit(pill_x, pill_y, pill_w, pill_h, HitAction::CopyLog);
    }

    fn home_subtitle(&self, _state: OrbVisualState) -> String {
        let Some(ref sn) = self.snap else {
            return "Clique para proteger o RustCord".into();
        };
        if let Some(ref bmsg) = sn.busy_message {
            if sn.busy {
                return bmsg.clone();
            }
        }
        match &sn.status {
            TunnelStatus::Inactive => "Clique para proteger o RustCord".into(),
            TunnelStatus::Connecting => "Estabelecendo túnel WireSock…".into(),
            TunnelStatus::Active { route_name, .. } => {
                let (loc, _) = friendly_route_label(route_name);
                let mut parts = vec![loc];
                if let Some(secs) = sn.active_elapsed_secs {
                    parts.push(format!("{:02}:{:02}", secs / 60, secs % 60));
                }
                if let Some(vp) = sn.telemetry.last_udp_ping_ms {
                    parts.push(format!("Voz {vp} ms"));
                }
                if let Some(cd) = sn.economy_countdown_secs {
                    parts.push(format!("Eco em {cd}s"));
                }
                parts.join("  ·  ")
            }
            TunnelStatus::EconomyReleased { reason } => format!("Rede direta · {reason}"),
            TunnelStatus::ExternalActive { .. } => "Outro WireSock está ativo no PC".into(),
            TunnelStatus::Error(err) => err.clone(),
        }
    }

    fn render_sub_header(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32, title: &str) {
        let y = HEADER_H * s + 4.0 * s;
        let back_hov = self.is_hovered(&HitAction::OpenHome);
        if back_hov {
            fill_round_rect(pm, 20.0 * s, y, 76.0 * s, 28.0 * s, 8.0 * s, rgba(BTN_SUBTLE_HOV));
        }
        draw_back_arrow(pm, 34.0 * s, y + 14.0 * s, 12.0 * s, rgba(ACCENT_LIGHT));
        dl.text(
            45.0 * s,
            y + 3.0 * s,
            50.0 * s,
            22.0 * s,
            "Voltar",
            [208, 202, 236, 255],
            11.8,
            500,
            TextAlign::Left,
            false,
            false,
        );
        dl.hit(20.0 * s, y, 76.0 * s, 28.0 * s, HitAction::OpenHome);

        dl.text(
            106.0 * s,
            y + 1.0 * s,
            306.0 * s,
            26.0 * s,
            title,
            [255, 255, 255, 255],
            15.0,
            700,
            TextAlign::Left,
            false,
            false,
        );
        draw_line(pm, SIDE_PAD * s, y + 36.0 * s, (LOGICAL_W - SIDE_PAD) * s, y + 36.0 * s, 1.0 * s, rgba(DIVIDER));
    }

    fn render_pill_btn(
        &self,
        pm: &mut Pixmap,
        dl: &mut DrawList,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        s: f32,
        label: &str,
        action: HitAction,
        accent: bool,
    ) {
        let hov = self.is_hovered(&action);
        let fill = if accent {
            if hov {
                rgba_a(152, 130, 255, 255)
            } else {
                rgba_a(124, 98, 246, 255)
            }
        } else if hov {
            rgba(BTN_SUBTLE_HOV)
        } else {
            rgba(BTN_SUBTLE)
        };
        let border = if accent {
            rgba_a(184, 168, 255, 200)
        } else {
            rgba_a(66, 58, 102, 200)
        };
        fill_round_rect(pm, x, y, w, h, 8.0 * s, fill);
        stroke_round_rect(pm, x, y, w, h, 8.0 * s, 1.0 * s, border);
        dl.text(
            x,
            y,
            w,
            h,
            label,
            if accent { [255, 255, 255, 255] } else { [226, 222, 246, 255] },
            10.8,
            if accent { 600 } else { 500 },
            TextAlign::Center,
            false,
            true,
        );
        dl.hit(x, y, w, h, action);
    }

    fn render_routes(&mut self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        self.render_sub_header(pm, dl, s, "Rotas WireGuard");

        // Top action pills row
        let bar_y = 104.0 * s;
        let is_pinging = self.snap.as_ref().is_some_and(|sn| sn.pinging);
        let is_probing = self.snap.as_ref().is_some_and(|sn| sn.probing_wg);
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s,
            bar_y,
            102.0 * s,
            28.0 * s,
            s,
            if is_pinging { "Testando…" } else { "Testar pings" },
            HitAction::PingAll,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 109.0) * s,
            bar_y,
            92.0 * s,
            28.0 * s,
            s,
            if is_probing { "Testando…" } else { "Testar WG" },
            HitAction::ProbeWg,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 208.0) * s,
            bar_y,
            118.0 * s,
            28.0 * s,
            s,
            "Importar .conf",
            HitAction::ImportConf,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 333.0) * s,
            bar_y,
            87.0 * s,
            28.0 * s,
            s,
            "Pasta",
            HitAction::OpenRoutesDir,
            false,
        );

        let list_top = 144.0 * s;
        let list_bottom = 528.0 * s;
        let list_h = list_bottom - list_top;
        let row_h = 56.0 * s;
        let gap = 7.0 * s;

        let snap_clone = self.snap.clone();
        let total_items = 1 + snap_clone.as_ref().map(|sn| sn.routes.len()).unwrap_or(0);
        let total_h = total_items as f32 * (row_h + gap);
        self.last_routes_max_scroll = (total_h - list_h).max(0.0);
        self.scroll_routes = self.scroll_routes.clamp(0.0, self.last_routes_max_scroll);

        if let Some(sn) = snap_clone {
            // Item 0: Automático
            let mut idx = 0usize;
            let draw_row = |this: &Self,
                            pm: &mut Pixmap,
                            dl: &mut DrawList,
                            y: f32,
                            flag: FlagKind,
                            title: &str,
                            sub: &str,
                            ms: Option<u32>,
                            selected: bool,
                            avoided: bool,
                            act: HitAction,
                            avoid_btn: Option<(String, String)>| {
                // Strict vertical bounds check so scrolled text never bleeds over header/footer
                if y < list_top - 1.0 || y + row_h > list_bottom + 1.0 {
                    return;
                }
                let x = SIDE_PAD * s;
                let w = CONTENT_W * s - if this.last_routes_max_scroll > 0.0 { 10.0 * s } else { 0.0 };
                let hov = this.is_hovered(&act);
                fill_round_rect(
                    pm,
                    x,
                    y,
                    w,
                    row_h,
                    12.0 * s,
                    if selected {
                        rgba_a(38, 30, 72, 240)
                    } else if hov {
                        rgba_a(26, 22, 48, 240)
                    } else {
                        rgba(CARD_BG)
                    },
                );
                stroke_round_rect(
                    pm,
                    x,
                    y,
                    w,
                    row_h,
                    12.0 * s,
                    1.0 * s,
                    if selected {
                        rgba(ACCENT_PURPLE)
                    } else if avoided {
                        rgba_a(180, 78, 78, 160)
                    } else {
                        rgba(CARD_BORDER)
                    },
                );
                draw_flag_circle(pm, x + 26.0 * s, y + row_h * 0.5, 13.5 * s, flag);
                dl.text(
                    x + 50.0 * s,
                    y + 9.0 * s,
                    205.0 * s,
                    20.0 * s,
                    title,
                    if avoided { [214, 152, 152, 255] } else { [255, 255, 255, 255] },
                    12.0,
                    600,
                    TextAlign::Left,
                    false,
                    true,
                );
                dl.text(
                    x + 50.0 * s,
                    y + 29.0 * s,
                    215.0 * s,
                    18.0 * s,
                    sub,
                    [152, 146, 182, 255],
                    9.8,
                    400,
                    TextAlign::Left,
                    false,
                    true,
                );

                // Signal bars + ms
                draw_signal_bars(pm, x + w - 120.0 * s, y + row_h * 0.5 + 5.0 * s, s * 0.9, ms);
                dl.text(
                    x + w - 98.0 * s,
                    y + row_h * 0.5 - 9.0 * s,
                    46.0 * s,
                    18.0 * s,
                    ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "--".into()),
                    [200, 196, 224, 255],
                    10.0,
                    500,
                    TextAlign::Right,
                    false,
                    false,
                );

                let click_w = if let Some((kh, kl)) = avoid_btn {
                    let av_act = HitAction::ToggleAvoidKey { key_hash: kh, label: kl };
                    let bx = x + w - 46.0 * s;
                    let by = y + 17.0 * s;
                    let av_hov = this.is_hovered(&av_act);
                    fill_round_rect(
                        pm,
                        bx,
                        by,
                        38.0 * s,
                        22.0 * s,
                        6.0 * s,
                        if avoided {
                            rgba_a(128, 44, 52, 220)
                        } else if av_hov {
                            rgba(BTN_SUBTLE_HOV)
                        } else {
                            rgba_a(28, 24, 46, 220)
                        },
                    );
                    dl.text(
                        bx,
                        by,
                        38.0 * s,
                        22.0 * s,
                        if avoided { "Voltar" } else { "Evitar" },
                        if avoided { [255, 210, 210, 255] } else { [178, 172, 204, 255] },
                        8.8,
                        500,
                        TextAlign::Center,
                        false,
                        false,
                    );
                    dl.hit(bx, by, 38.0 * s, 22.0 * s, av_act);
                    w - 50.0 * s
                } else {
                    if selected {
                        draw_animated_checkmark(pm, x + w - 24.0 * s, y + row_h * 0.5, 16.0 * s, None, rgba(EMERALD));
                    }
                    w
                };
                dl.hit(x, y, click_w, row_h, act);
            };

            let y0 = list_top - self.scroll_routes + idx as f32 * (row_h + gap);
            draw_row(
                self,
                pm,
                dl,
                y0,
                FlagKind::Globe,
                "Automático",
                "Escolhe a rota mais rápida e estável",
                self.active_route(&sn).and_then(|r| r.ping_ms.or(r.wg_probe_rtt_ms)),
                sn.settings.selected_route_id == "auto",
                false,
                HitAction::SelectRoute("auto".into()),
                None,
            );
            idx += 1;

            for r in &sn.routes {
                let ry = list_top - self.scroll_routes + idx as f32 * (row_h + gap);
                let (title, svr) = friendly_route_label(&r.name);
                let avoided = r.is_avoided(&sn.settings.avoided_key_hashes);
                let wg_txt = match r.wg_probe_ok {
                    Some(true) => " · WG OK",
                    Some(false) => " · WG falhou",
                    None => "",
                };
                let cool_txt = if sn.cooldown_route_ids.contains(&r.id) {
                    " · cooldown"
                } else {
                    ""
                };
                let sub = format!("{svr} · {}{wg_txt}{cool_txt}", r.key_badge());
                let avoid_pair = if !r.key_hash.is_empty() {
                    Some((r.key_hash.clone(), r.key_label.clone()))
                } else {
                    None
                };
                draw_row(
                    self,
                    pm,
                    dl,
                    ry,
                    classify_flag(&r.name, &r.endpoint_host),
                    &title,
                    &sub,
                    r.ping_ms.or(r.wg_probe_rtt_ms),
                    sn.settings.selected_route_id == r.id,
                    avoided,
                    HitAction::SelectRoute(r.id.clone()),
                    avoid_pair,
                );
                idx += 1;
            }
        }

        // Subtle scrollbar indicator
        if self.last_routes_max_scroll > 0.0 {
            let track_x = (LOGICAL_W - SIDE_PAD - 4.0) * s;
            let track_h = list_h;
            let ratio = (list_h / total_h).clamp(0.12, 1.0);
            let thumb_h = track_h * ratio;
            let thumb_y = list_top + (self.scroll_routes / self.last_routes_max_scroll) * (track_h - thumb_h);
            fill_round_rect(pm, track_x, list_top, 3.5 * s, track_h, 2.0 * s, rgba_a(40, 34, 68, 120));
            fill_round_rect(pm, track_x, thumb_y, 3.5 * s, thumb_h, 2.0 * s, rgba_a(139, 115, 255, 190));
        }

        // Mask bottom footer background cleanly
        fill_round_rect(pm, 0.0, list_bottom + 2.0 * s, LOGICAL_W * s, (LOGICAL_H - 530.0) * s, 0.0, rgba(BG_BASE));
        draw_line(pm, SIDE_PAD * s, list_bottom + 8.0 * s, (LOGICAL_W - SIDE_PAD) * s, list_bottom + 8.0 * s, 1.0 * s, rgba(DIVIDER));

        let foot_y = 550.0 * s;
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s,
            foot_y,
            202.0 * s,
            34.0 * s,
            s,
            "Trocar para próxima rota",
            HitAction::SwitchNextRoute,
            true,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 214.0) * s,
            foot_y,
            206.0 * s,
            34.0 * s,
            s,
            "Limpar chaves evitadas",
            HitAction::ClearAvoided,
            false,
        );
    }

    fn render_diagnostics(&mut self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        self.render_sub_header(pm, dl, s, "Diagnóstico e Logs");

        let card_x = SIDE_PAD * s;
        let card_y = 104.0 * s;
        let card_w = CONTENT_W * s;
        let card_h = 124.0 * s;
        fill_round_rect(pm, card_x, card_y, card_w, card_h, 14.0 * s, rgba(CARD_BG));
        stroke_round_rect(pm, card_x, card_y, card_w, card_h, 14.0 * s, 1.0 * s, rgba(CARD_BORDER));

        if let Some(ref sn) = self.snap {
            let rc_line = match &sn.rustcord {
                Some(rc) => format!(
                    "RustCord v{}  ·  {}",
                    rc.version.as_deref().unwrap_or("?"),
                    if sn.rustcord_pids.is_empty() {
                        "fechado".into()
                    } else {
                        format!("PID {}", sn.rustcord_pids[0])
                    }
                ),
                None => "RustCord não encontrado".into(),
            };
            dl.text(card_x + 14.0 * s, card_y + 11.0 * s, 280.0 * s, 20.0 * s, rc_line, [236, 232, 255, 255], 11.0, 600, TextAlign::Left, false, true);
            self.render_pill_btn(pm, dl, card_x + card_w - 86.0 * s, card_y + 9.0 * s, 74.0 * s, 24.0 * s, s, "Abrir RC", HitAction::LaunchRustCord, false);

            let ws_line = match &sn.wiresock {
                Some(ws) => format!("WireSock SDK v{}  ·  driver {}", ws.version_string(), if ws.driver_running { "ativo" } else { "parado" }),
                None => "WireSock SDK não instalado".into(),
            };
            let ws_col = if sn.wiresock.is_some() { [152, 238, 198, 255] } else { [255, 166, 166, 255] };
            dl.text(card_x + 14.0 * s, card_y + 39.0 * s, 270.0 * s, 20.0 * s, ws_line, ws_col, 10.6, 500, TextAlign::Left, false, true);
            if sn.wiresock.is_none() {
                self.render_pill_btn(pm, dl, card_x + card_w - 94.0 * s, card_y + 37.0 * s, 82.0 * s, 24.0 * s, s, "Instalar", HitAction::InstallWireSock, true);
            }

            let udp_str = sn
                .telemetry
                .last_udp_ping_ms
                .map(|m| format!("{m} ms"))
                .unwrap_or_else(|| "—".into());
            let tel_line = format!(
                "Voz: {}  ·  Ping UDP: {}  ·  Perda: {}%  ·  Failovers: {}",
                if sn.telemetry.voice_connected { "OK" } else { "—" },
                udp_str,
                sn.telemetry.voice_loss_pct,
                sn.failover_count
            );
            dl.text(card_x + 14.0 * s, card_y + 68.0 * s, card_w - 28.0 * s, 20.0 * s, tel_line, [176, 170, 204, 255], 10.3, 400, TextAlign::Left, false, true);

            let app_line = format!("AllowedApps: {}", sn.generated_allowed_apps);
            dl.text(card_x + 14.0 * s, card_y + 94.0 * s, card_w - 28.0 * s, 18.0 * s, app_line, [126, 120, 158, 255], 9.2, 400, TextAlign::Left, true, true);
        } else {
            dl.text(card_x + 14.0 * s, card_y + 50.0 * s, card_w - 28.0 * s, 22.0 * s, "Aguardando dados do serviço…", [170, 164, 198, 255], 11.2, 400, TextAlign::Center, false, false);
        }

        // Scrollable console log box
        let box_x = SIDE_PAD * s;
        let box_y = 240.0 * s;
        let box_w = CONTENT_W * s;
        let box_h = 294.0 * s;
        fill_round_rect(pm, box_x, box_y, box_w, box_h, 12.0 * s, rgba_a(9, 8, 18, 255));
        stroke_round_rect(pm, box_x, box_y, box_w, box_h, 12.0 * s, 1.0 * s, rgba(CARD_BORDER));

        let line_h = 16.0 * s;
        let inner_h = box_h - 14.0 * s;
        let logs_count = self.snap.as_ref().map(|sn| sn.logs.len()).unwrap_or(0);
        let total_h = logs_count as f32 * line_h;
        self.last_logs_max_scroll = (total_h - inner_h).max(0.0);
        self.scroll_logs = self.scroll_logs.clamp(0.0, self.last_logs_max_scroll);

        if let Some(ref sn) = self.snap {
            let start_idx = (self.scroll_logs / line_h).floor() as usize;
            let visible = (inner_h / line_h).ceil() as usize + 1;
            for (offset, line) in sn.logs.iter().skip(start_idx).take(visible).enumerate() {
                let ly = box_y + 7.0 * s + offset as f32 * line_h;
                if ly + line_h > box_y + box_h - 4.0 * s {
                    break;
                }
                let col = match line.level.as_str() {
                    "ERROR" => [255, 130, 130, 255],
                    "WARN" => [250, 200, 108, 255],
                    _ => [186, 182, 212, 255],
                };
                dl.text(
                    box_x + 10.0 * s,
                    ly,
                    box_w - 20.0 * s,
                    line_h,
                    line.compact_text.clone(),
                    col,
                    8.5,
                    400,
                    TextAlign::Left,
                    true,
                    true,
                );
            }
        }

        // Bottom actions
        let foot_y = 548.0 * s;
        let copied = self.is_copied_flash();
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s,
            foot_y,
            162.0 * s,
            36.0 * s,
            s,
            if copied { "✓ Log copiado!" } else { "Copiar Log" },
            HitAction::CopyLog,
            true,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 174.0) * s,
            foot_y,
            132.0 * s,
            36.0 * s,
            s,
            "Restaurar Rede",
            HitAction::RestoreNetwork,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 318.0) * s,
            foot_y,
            102.0 * s,
            36.0 * s,
            s,
            "Pasta dados",
            HitAction::OpenDataDir,
            false,
        );
    }

    fn render_settings(&mut self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        self.render_sub_header(pm, dl, s, "Configurações");

        // Segmented tab control: Geral | Atualizações
        let tab_x = SIDE_PAD * s;
        let tab_y = 104.0 * s;
        let tab_w = CONTENT_W * s;
        let tab_h = 34.0 * s;
        fill_round_rect(pm, tab_x, tab_y, tab_w, tab_h, 10.0 * s, rgba(CARD_BG));
        stroke_round_rect(pm, tab_x, tab_y, tab_w, tab_h, 10.0 * s, 1.0 * s, rgba(CARD_BORDER));

        let half = (tab_w - 6.0 * s) * 0.5;
        let is_gen = self.settings_tab == SettingsTab::General;
        let is_upd = self.settings_tab == SettingsTab::Updates;
        if is_gen {
            fill_round_rect(pm, tab_x + 3.0 * s, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, rgba_a(124, 98, 246, 215));
        } else if is_upd {
            fill_round_rect(pm, tab_x + 3.0 * s + half, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, rgba_a(124, 98, 246, 215));
        }
        dl.text(
            tab_x + 3.0 * s,
            tab_y + 3.0 * s,
            half,
            tab_h - 6.0 * s,
            "Geral",
            if is_gen { [255, 255, 255, 255] } else { [172, 166, 202, 255] },
            11.4,
            if is_gen { 600 } else { 500 },
            TextAlign::Center,
            false,
            false,
        );
        dl.text(
            tab_x + 3.0 * s + half,
            tab_y + 3.0 * s,
            half,
            tab_h - 6.0 * s,
            "Atualizações",
            if is_upd { [255, 255, 255, 255] } else { [172, 166, 202, 255] },
            11.4,
            if is_upd { 600 } else { 500 },
            TextAlign::Center,
            false,
            false,
        );
        if self.updater.available.is_some() {
            fill_circle(pm, tab_x + tab_w - 22.0 * s, tab_y + tab_h * 0.5, 4.0 * s, rgba(EMERALD));
        }
        dl.hit(tab_x, tab_y, half + 3.0 * s, tab_h, HitAction::SetTab(SettingsTab::General));
        dl.hit(tab_x + half + 3.0 * s, tab_y, half + 3.0 * s, tab_h, HitAction::SetTab(SettingsTab::Updates));

        match self.settings_tab {
            SettingsTab::General => self.render_settings_general(pm, dl, s),
            SettingsTab::Updates => self.render_settings_updates(pm, dl, s),
        }
    }

    fn render_settings_general(&mut self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        let top = 152.0 * s;
        let bottom = 578.0 * s;
        let view_h = bottom - top;
        let total_content_h = 568.0 * s;
        self.last_settings_max_scroll = (total_content_h - view_h).max(0.0);
        self.scroll_settings = self.scroll_settings.clamp(0.0, self.last_settings_max_scroll);

        let Some(sn) = self.snap.clone() else {
            return;
        };
        let cfg = &sn.settings;
        let x = SIDE_PAD * s;
        let w = CONTENT_W * s - if self.last_settings_max_scroll > 0.0 { 10.0 * s } else { 0.0 };
        let mut y = top - self.scroll_settings;

        // Economy Mode selector card
        let eco_card_h = 112.0 * s;
        if y >= top - 1.0 && y + eco_card_h <= bottom + 1.0 {
            fill_round_rect(pm, x, y, w, eco_card_h, 14.0 * s, rgba(CARD_BG));
            stroke_round_rect(pm, x, y, w, eco_card_h, 14.0 * s, 1.0 * s, rgba(CARD_BORDER));
            dl.text(x + 14.0 * s, y + 10.0 * s, 200.0 * s, 18.0 * s, "Modo economia", [255, 255, 255, 255], 11.4, 600, TextAlign::Left, false, false);
            dl.text(x + w - 150.0 * s, y + 10.0 * s, 72.0 * s, 18.0 * s, "Espera:", [154, 148, 184, 255], 10.0, 400, TextAlign::Right, false, false);
            self.render_pill_btn(pm, dl, x + w - 74.0 * s, y + 8.0 * s, 22.0 * s, 22.0 * s, s, "-", HitAction::EconomyDelayDelta(-1), false);
            dl.text(x + w - 52.0 * s, y + 8.0 * s, 26.0 * s, 22.0 * s, format!("{}s", cfg.economy_delay_secs), [232, 228, 255, 255], 10.0, 600, TextAlign::Center, false, false);
            self.render_pill_btn(pm, dl, x + w - 26.0 * s, y + 8.0 * s, 20.0 * s, 22.0 * s, s, "+", HitAction::EconomyDelayDelta(1), false);

            let modes = [
                (EconomyMode::OnVideoFlow, "Ao receber vídeo"),
                (EconomyMode::OnWatchConnected, "Ao conectar stream"),
                (EconomyMode::FixedTimer, "Timer fixo"),
                (EconomyMode::Off, "Desligado"),
            ];
            let btn_w = (w - 32.0 * s) * 0.5;
            for (i, (m, label)) in modes.iter().enumerate() {
                let col_i = (i % 2) as f32;
                let row_i = (i / 2) as f32;
                let bx = x + 12.0 * s + col_i * (btn_w + 8.0 * s);
                let by = y + 38.0 * s + row_i * 34.0 * s;
                self.render_pill_btn(pm, dl, bx, by, btn_w, 28.0 * s, s, label, HitAction::SetEconomy(*m), cfg.economy_mode == *m);
            }
        }
        y += eco_card_h + 10.0 * s;

        // MTU selector card
        let mtu_h = 68.0 * s;
        if y >= top - 1.0 && y + mtu_h <= bottom + 1.0 {
            fill_round_rect(pm, x, y, w, mtu_h, 14.0 * s, rgba(CARD_BG));
            stroke_round_rect(pm, x, y, w, mtu_h, 14.0 * s, 1.0 * s, rgba(CARD_BORDER));
            dl.text(x + 14.0 * s, y + 8.0 * s, w - 28.0 * s, 18.0 * s, "MTU do túnel (1380 recomendado)", [255, 255, 255, 255], 11.2, 600, TextAlign::Left, false, false);
            let mbw = (w - 42.0 * s) * 0.25;
            for (i, mtu) in [1280u16, 1360, 1380, 1420].iter().enumerate() {
                let bx = x + 12.0 * s + i as f32 * (mbw + 6.0 * s);
                self.render_pill_btn(pm, dl, bx, y + 32.0 * s, mbw, 26.0 * s, s, &mtu.to_string(), HitAction::SetMtu(*mtu), cfg.mtu == *mtu);
            }
        }
        y += mtu_h + 10.0 * s;

        // Clean toggle rows card
        let toggles: [(&str, bool, HitAction); 9] = [
            ("Auto-failover se ping alto (sem UAC)", cfg.auto_failover_on_instability, HitAction::ToggleAutoFailover),
            ("Manter Gateway do Discord direto", cfg.keep_gateway_direct, HitAction::ToggleGatewayDirect),
            ("Priorizar chave exclusiva no Automático", cfg.prefer_exclusive_route, HitAction::TogglePreferExclusive),
            ("Tunelar IPv6 (::/0)", cfg.tunnel_ipv6, HitAction::ToggleIpv6),
            ("Reiniciar RustCord ao ativar", cfg.restart_rustcord_on_activate, HitAction::ToggleRestartRc),
            ("Auto-ativar em stream 0 kbps (UAC)", cfg.auto_activate_on_block, HitAction::ToggleAutoBlock),
            ("Atalho global Ctrl+Shift+G", cfg.hotkey_enabled, HitAction::ToggleHotkey),
            ("Fechar minimiza na bandeja", cfg.minimize_to_tray_on_close, HitAction::ToggleMinimizeToTray),
            ("Iniciar com o Windows", cfg.start_with_windows, HitAction::ToggleStartWithWindows),
        ];
        let row_h = 35.0 * s;
        let tcard_h = toggles.len() as f32 * row_h + 8.0 * s;
        if y + tcard_h > top && y < bottom {
            let cy0 = y.max(top);
            let cy1 = (y + tcard_h).min(bottom);
            fill_round_rect(pm, x, cy0, w, cy1 - cy0, 14.0 * s, rgba(CARD_BG));
            stroke_round_rect(pm, x, cy0, w, cy1 - cy0, 14.0 * s, 1.0 * s, rgba(CARD_BORDER));
            let mut drawn_first = false;
            for (label, on, act) in toggles.iter() {
                let ry = y + 4.0 * s + {
                    // compute index cleanly via pointer offset
                    let idx = toggles.iter().position(|t| t.2 == *act).unwrap_or(0);
                    idx as f32 * row_h
                };
                if ry < top - 1.0 || ry + row_h > bottom + 1.0 {
                    continue;
                }
                if drawn_first {
                    draw_line(pm, x + 14.0 * s, ry, x + w - 14.0 * s, ry, 1.0 * s, rgba(DIVIDER));
                }
                drawn_first = true;
                dl.text(x + 14.0 * s, ry + 7.0 * s, w - 76.0 * s, 21.0 * s, *label, [226, 222, 246, 255], 10.6, 400, TextAlign::Left, false, true);
                draw_toggle_switch(pm, x + w - 52.0 * s, ry + 7.5 * s, 38.0 * s, 20.0 * s, *on, self.is_hovered(act));
                dl.hit(x, ry, w, row_h, act.clone());
            }
        }
        y += tcard_h + 10.0 * s;

        if y >= top - 1.0 && y + 32.0 * s <= bottom + 1.0 {
            self.render_pill_btn(pm, dl, x, y, w, 32.0 * s, s, "Procurar rustcord.exe manualmente…", HitAction::BrowseRustCord, false);
        }

        // Subtle scrollbar indicator so users see extra options below
        if self.last_settings_max_scroll > 0.0 {
            let track_x = (LOGICAL_W - SIDE_PAD - 4.0) * s;
            let ratio = (view_h / total_content_h).clamp(0.14, 1.0);
            let thumb_h = view_h * ratio;
            let thumb_y = top + (self.scroll_settings / self.last_settings_max_scroll) * (view_h - thumb_h);
            fill_round_rect(pm, track_x, top, 3.5 * s, view_h, 2.0 * s, rgba_a(40, 34, 68, 120));
            fill_round_rect(pm, track_x, thumb_y, 3.5 * s, thumb_h, 2.0 * s, rgba_a(139, 115, 255, 190));
        }
    }

    /// DownLow-inspired instant in-app Updates tab with animated green checkmark & capsule progress bar.
    fn render_settings_updates(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        let x = SIDE_PAD * s;
        let y = 158.0 * s;
        let w = CONTENT_W * s;
        let (done, total, phase) = self.updater.progress.snapshot();
        let show_bar = matches!(phase, UpdatePhase::Downloading | UpdatePhase::Applying | UpdatePhase::Done) && total > 0;
        let card_h = if show_bar { 256.0 * s } else { 226.0 * s };

        fill_round_rect(pm, x, y, w, card_h, 16.0 * s, rgba(CARD_BG));
        stroke_round_rect(pm, x, y, w, card_h, 16.0 * s, 1.0 * s, rgba(CARD_BORDER));

        // Top row: Card title + installed version badge
        dl.text(x + 18.0 * s, y + 18.0 * s, 160.0 * s, 22.0 * s, "Atualizações", [255, 255, 255, 255], 14.0, 700, TextAlign::Left, false, false);
        dl.text(
            x + 180.0 * s,
            y + 20.0 * s,
            w - 198.0 * s,
            20.0 * s,
            format!("Versão instalada v{CURRENT_VERSION}"),
            [154, 148, 184, 255],
            10.6,
            400,
            TextAlign::Right,
            false,
            false,
        );

        // Center badge area: Animated green checkmark (1:1 DownLow feel!) when up-to-date / just updated
        let mid_cx = x + w * 0.5;
        let mid_cy = y + 84.0 * s;
        if self.updater.up_to_date && !self.updater.busy() && self.updater.available.is_none() {
            fill_circle(pm, mid_cx, mid_cy, 27.0 * s, rgba_a(34, 211, 132, 34));
            stroke_circle(pm, mid_cx, mid_cy, 27.0 * s, 1.2 * s, rgba_a(34, 211, 132, 120));
            let elapsed = self.updater.check_anim_start.map(|t| t.elapsed().as_secs_f32());
            draw_animated_checkmark(pm, mid_cx, mid_cy, 38.0 * s, elapsed, rgba(EMERALD));
        } else if self.updater.available.is_some() {
            fill_circle(pm, mid_cx, mid_cy, 27.0 * s, rgba_a(139, 115, 255, 42));
            stroke_circle(pm, mid_cx, mid_cy, 27.0 * s, 1.2 * s, rgba(ACCENT_PURPLE));
            draw_sparkle_icon(pm, mid_cx, mid_cy, 28.0 * s, rgba(ACCENT_LIGHT));
        } else {
            fill_circle(pm, mid_cx, mid_cy, 27.0 * s, rgba_a(36, 32, 62, 220));
            draw_brand_logo(pm, mid_cx - 12.0 * s, mid_cy - 12.0 * s, 24.0 * s);
        }

        // Status text
        let status_text = match phase {
            UpdatePhase::Downloading if total > 0 => {
                let pct = ((done as f64 / total as f64) * 100.0).min(100.0);
                format!(
                    "Baixando atualização… {:.0}%  ({} / {})",
                    pct,
                    format_bytes(done),
                    format_bytes(total)
                )
            }
            UpdatePhase::Applying => "Aplicando atualização instantânea…".into(),
            _ if !self.updater.status.is_empty() => self.updater.status.clone(),
            _ => "Clique para verificar se há uma nova versão.".into(),
        };
        let status_col = if self.updater.is_error {
            [255, 146, 146, 255]
        } else if self.updater.up_to_date {
            [156, 244, 200, 255]
        } else {
            [216, 212, 240, 255]
        };
        dl.text(
            x + 18.0 * s,
            y + 122.0 * s,
            w - 36.0 * s,
            24.0 * s,
            status_text,
            status_col,
            11.4,
            500,
            TextAlign::Center,
            false,
            true,
        );

        // Smooth inline capsule progress bar (DownLow style)
        let mut next_y = y + 156.0 * s;
        if show_bar {
            let ratio = if matches!(phase, UpdatePhase::Applying | UpdatePhase::Done) {
                1.0
            } else {
                (done as f32 / total.max(1) as f32).clamp(0.0, 1.0)
            };
            draw_capsule_progress(
                pm,
                x + 20.0 * s,
                next_y,
                w - 40.0 * s,
                8.5 * s,
                ratio,
                rgba(ACCENT_PURPLE),
                rgba(EMERALD),
            );
            next_y += 22.0 * s;
        }

        // Primary action button
        let btn_label = if matches!(phase, UpdatePhase::Applying) {
            "Aplicando…"
        } else if self.updater.busy() {
            "Cancelar"
        } else if self.updater.available.is_some() {
            "Atualizar agora"
        } else {
            "Verificar atualizações"
        };
        let accent = self.updater.available.is_some() || !self.updater.busy();
        self.render_pill_btn(
            pm,
            dl,
            x + 92.0 * s,
            next_y,
            w - 184.0 * s,
            38.0 * s,
            s,
            btn_label,
            HitAction::UpdatePrimary,
            accent && !self.updater.busy(),
        );

        // Auto-check toggle card below
        let opt_y = y + card_h + 14.0 * s;
        fill_round_rect(pm, x, opt_y, w, 52.0 * s, 14.0 * s, rgba(CARD_BG));
        stroke_round_rect(pm, x, opt_y, w, 52.0 * s, 14.0 * s, 1.0 * s, rgba(CARD_BORDER));
        let auto_on = self.snap.as_ref().is_none_or(|sn| sn.settings.auto_check_updates);
        dl.text(
            x + 16.0 * s,
            opt_y + 15.0 * s,
            w - 82.0 * s,
            22.0 * s,
            "Verificar atualizações ao abrir",
            [226, 222, 246, 255],
            11.4,
            400,
            TextAlign::Left,
            false,
            false,
        );
        draw_toggle_switch(
            pm,
            x + w - 54.0 * s,
            opt_y + 15.0 * s,
            40.0 * s,
            22.0 * s,
            auto_on,
            self.is_hovered(&HitAction::ToggleAutoCheckUpdates),
        );
        dl.hit(x, opt_y, w, 52.0 * s, HitAction::ToggleAutoCheckUpdates);

        // GitHub Pages link pill
        let link_y = opt_y + 66.0 * s;
        self.render_pill_btn(
            pm,
            dl,
            x,
            link_y,
            w,
            34.0 * s,
            s,
            "Abrir página do projeto no GitHub Pages",
            HitAction::OpenGithubPages,
            false,
        );
    }
}

/// Renders an offscreen BMP preview of any view (`home`, `routes`, `diagnostics`, `settings`, `updates`)
/// for automated visual inspection (no window required).
pub fn render_preview_bmp(out_path: &str, view_name: &str) -> Result<(), String> {
    let data_dir = app_data_dir();
    let settings = load_settings(&data_dir);
    let routes = load_all_routes(&data_dir);
    let mut state = AppState::new(None, false);
    state.dpi = 96;
    let route_views: Vec<UiRouteView> = routes
        .into_iter()
        .enumerate()
        .map(|(i, r)| UiRouteView {
            id: r.id,
            name: r.name,
            endpoint_host: r.endpoint_host,
            endpoint_port: r.endpoint_port,
            source: r.source,
            key_hash: r.key_hash,
            key_label: r.key_label,
            is_shared_key: r.is_shared_key,
            fallback_only: r.fallback_only,
            ping_ms: Some(28 + (i as u32 * 14)),
            ping_tested: true,
            last_loss_pct: Some(0),
            wg_probe_ok: Some(true),
            wg_probe_rtt_ms: Some(32 + (i as u32 * 12)),
        })
        .collect();
    state.snap = Some(UiSnapshot {
        status: TunnelStatus::Inactive,
        busy: false,
        busy_message: None,
        rustcord: None,
        rustcord_pids: vec![8840],
        wiresock: None,
        external_ws: crate::wiresock::ExternalWireSockState {
            active: false,
            owned: false,
            description: None,
        },
        routes: route_views,
        resolved_auto_route_id: None,
        cooldown_route_ids: vec![],
        settings,
        telemetry: crate::ipc::UiTelemetryView {
            log_exists: true,
            detected_version: Some("0.4.60".into()),
            gateway_connected: true,
            voice_server: None,
            voice_connected: true,
            voice_timed_out: false,
            voice_disconnect_count: 0,
            last_udp_ping_ms: Some(31),
            voice_packets_rx: 250,
            voice_packets_concealed: 0,
            voice_loss_pct: 0,
            watch_phase: crate::rustcord_log::WatchPhase::Idle,
            is_broadcasting: false,
            waiting_for_peer: false,
            last_event_summary: "Gateway conectado".into(),
        },
        logs: vec![
            crate::ipc::UiLogLine {
                level: "INFO".into(),
                compact_text: "03:00:01 [INFO] GoLive RustCord iniciado (pure-Win32 CPU UI)".into(),
            },
            crate::ipc::UiLogLine {
                level: "INFO".into(),
                compact_text: "03:00:02 [INFO] RustCord v0.4.60 detectado (PID 8840)".into(),
            },
            crate::ipc::UiLogLine {
                level: "WARN".into(),
                compact_text: "03:00:02 [WARN] WireSock SDK nao encontrado neste PC".into(),
            },
        ],
        active_elapsed_secs: None,
        economy_countdown_secs: None,
        economy_hold_note: None,
        block_alert: None,
        last_notice: None,
        pinging: false,
        probing_wg: false,
        failover_count: 0,
        generated_allowed_apps: "rustcord.exe".into(),
        data_dir_display: data_dir.to_string_lossy().to_string(),
    });
    // Hide the missing-WireSock pill on home preview so we verify 1:1 clean reference layout
    match view_name {
        "routes" => state.view = View::Routes,
        "diagnostics" => state.view = View::Diagnostics,
        "settings" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::General;
        }
        "updates" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
            state.updater.up_to_date = true;
            state.updater.status = format!("Você está na versão mais recente (v{CURRENT_VERSION}).");
        }
        _ => {
            state.view = View::Home;
            if let Some(ref mut sn) = state.snap {
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wiresock-booster.dll").to_path_buf(),
                    exe_version: (3, 8, 2, 1),
                    booster_version: (3, 8, 2, 1),
                    driver_running: true,
                    driver_name: Some("ndisrd".into()),
                });
            }
        }
    }

    #[cfg(windows)]
    {
        render_state_to_bmp(&mut state, LOGICAL_W as u32, LOGICAL_H as u32, out_path)
    }
    #[cfg(not(windows))]
    {
        let _ = (out_path, state);
        Err("Preview available on Windows only.".into())
    }
}

#[cfg(windows)]
thread_local! {
    static APP_STATE: RefCell<Option<AppState>> = const { RefCell::new(None) };
}

#[cfg(windows)]
const WM_APP_SNAPSHOT: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 20;
#[cfg(windows)]
const TIMER_ANIM: usize = 1;
#[cfg(windows)]
const WM_MOUSELEAVE: u32 = 0x02A3;

#[cfg(windows)]
fn draw_texts_gdi(hdc: windows_sys::Win32::Graphics::Gdi::HDC, dl: &DrawList, s: f32) {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{
        CreateFontW, DeleteObject, DrawTextW, SelectObject, SetBkMode, SetTextColor,
        CLEARTYPE_QUALITY, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT,
        DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, FF_DONTCARE, OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS, TRANSPARENT,
    };

    unsafe {
        SetBkMode(hdc, TRANSPARENT as i32);
    }

    for cmd in &dl.cmds {
        let text = &dl.texts[cmd.text_idx];
        let wide = win32::wide(text);
        let px_h = -((cmd.size_pt * s * 96.0 / 72.0).round() as i32);
        let face = if cmd.mono {
            win32::wide("Consolas")
        } else {
            win32::wide("Segoe UI")
        };
        let font = unsafe {
            CreateFontW(
                px_h,
                0,
                0,
                0,
                cmd.weight,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                OUT_DEFAULT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                CLEARTYPE_QUALITY as u32,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
                face.as_ptr(),
            )
        };
        if font.is_null() {
            continue;
        }
        let colorref = (cmd.color[0] as u32)
            | ((cmd.color[1] as u32) << 8)
            | ((cmd.color[2] as u32) << 16);
        let mut rect = RECT {
            left: cmd.x.round() as i32,
            top: cmd.y.round() as i32,
            right: (cmd.x + cmd.w).round() as i32,
            bottom: (cmd.y + cmd.h).round() as i32,
        };
        let mut flags = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX;
        flags |= match cmd.align {
            TextAlign::Left => DT_LEFT,
            TextAlign::Center => DT_CENTER,
            TextAlign::Right => DT_RIGHT,
        };
        if cmd.ellipsis {
            flags |= DT_END_ELLIPSIS;
        }
        unsafe {
            let old = SelectObject(hdc, font as _);
            SetTextColor(hdc, colorref);
            DrawTextW(hdc, wide.as_ptr(), -1, &mut rect, flags);
            SelectObject(hdc, old);
            DeleteObject(font as _);
        }
    }
}

#[cfg(windows)]
fn render_into_dib(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    state: &mut AppState,
    px_w: u32,
    px_h: u32,
) -> Option<(*mut u8, windows_sys::Win32::Graphics::Gdi::HBITMAP, windows_sys::Win32::Graphics::Gdi::HDC)> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };

    let (pm, dl) = state.render(px_w, px_h)?;
    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = px_w as i32;
    bmi.bmiHeader.biHeight = -(px_h as i32); // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    let mut bits: *mut std::ffi::c_void = null_mut();
    let mem_dc = unsafe { CreateCompatibleDC(hdc) };
    let hbm = unsafe { CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
    if hbm.is_null() || bits.is_null() {
        unsafe {
            if !hbm.is_null() {
                DeleteObject(hbm as _);
            }
            DeleteDC(mem_dc);
        }
        return None;
    }
    let old = unsafe { SelectObject(mem_dc, hbm as _) };
    let _ = old;
    let slice = unsafe { std::slice::from_raw_parts_mut(bits as *mut u8, (px_w * px_h * 4) as usize) };
    blit_rgba_to_bgra(pm.data(), slice);
    draw_texts_gdi(mem_dc, &dl, state.scale());
    Some((bits as *mut u8, hbm, mem_dc))
}

#[cfg(windows)]
fn render_state_to_bmp(state: &mut AppState, px_w: u32, px_h: u32, out_path: &str) -> Result<(), String> {
    use windows_sys::Win32::Graphics::Gdi::{DeleteDC, DeleteObject, GetDC, ReleaseDC};
    let screen_dc = unsafe { GetDC(std::ptr::null_mut()) };
    let Some((bits, hbm, mem_dc)) = render_into_dib(screen_dc, state, px_w, px_h) else {
        unsafe { ReleaseDC(std::ptr::null_mut(), screen_dc) };
        return Err("Falha ao criar DIBSection".into());
    };
    let pixels = unsafe { std::slice::from_raw_parts(bits, (px_w * px_h * 4) as usize) };

    // Write standard top-down 32-bit uncompressed BMP
    let data_len = pixels.len() as u32;
    let file_size = 54 + data_len;
    let mut bmp = Vec::with_capacity(file_size as usize);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(px_w as i32).to_le_bytes());
    bmp.extend_from_slice(&(-(px_h as i32)).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&32u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&data_len.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(pixels);

    let res = std::fs::write(out_path, bmp).map_err(|e| format!("Falha ao gravar BMP: {e}"));
    unsafe {
        DeleteObject(hbm as _);
        DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), screen_dc);
    }
    res
}

#[cfg(windows)]
fn sync_anim_timer(state: &mut AppState) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};
    let need = state.needs_anim_timer();
    if need && !state.anim_timer_active {
        unsafe {
            SetTimer(state.hwnd as _, TIMER_ANIM, 16, None);
        }
        state.anim_timer_active = true;
    } else if !need && state.anim_timer_active {
        unsafe {
            KillTimer(state.hwnd as _, TIMER_ANIM);
        }
        state.anim_timer_active = false;
    }
}

#[cfg(windows)]
pub fn run_gui_process() {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Graphics::Dwm::{DwmExtendFrameIntoClientArea, DwmSetWindowAttribute};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Controls::MARGINS;
    use windows_sys::Win32::UI::HiDpi::{
        GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
    win32::set_low_priority(true);

    let post_update = std::env::var(crate::tray_host::POST_UPDATE_ENV).as_deref() == Ok("1");

    let cls = win32::wide("GoLiveRustCord_MainWin");
    let title = win32::wide(crate::APP_WINDOW_TITLE);
    let hinst = unsafe { GetModuleHandleW(null()) };

    // Load embedded multi-size GoLive icon (resource ID 1 from app.rc)
    let icon_big = unsafe { LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR) };
    let icon_sm = unsafe { LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR) };

    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(main_wnd_proc),
        hInstance: hinst,
        hIcon: icon_big as _,
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        lpszClassName: cls.as_ptr(),
        ..unsafe { std::mem::zeroed() }
    };
    unsafe {
        RegisterClassW(&wc);
    }

    let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let init_w = LOGICAL_W as i32;
    let init_h = LOGICAL_H as i32;
    let init_x = (screen_w - init_w) / 2;
    let init_y = (screen_h - init_h) / 2;

    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW,
            cls.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
            init_x,
            init_y,
            init_w,
            init_h,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        )
    };
    if hwnd.is_null() {
        return;
    }

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let s = dpi as f32 / 96.0;
    let win_w = (LOGICAL_W * s).round() as i32;
    let win_h = (LOGICAL_H * s).round() as i32;
    unsafe {
        SetWindowPos(
            hwnd,
            null_mut(),
            (screen_w - win_w) / 2,
            (screen_h - win_h) / 2,
            win_w,
            win_h,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        if !icon_big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon_big as isize);
        }
        if !icon_sm.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon_sm as isize);
        }
        // Windows 11 rounded corners + subtle dark violet border + native drop shadow
        let corner_pref: u32 = 2; // DWMWCP_ROUND
        let _ = DwmSetWindowAttribute(
            hwnd,
            33, // DWMWA_WINDOW_CORNER_PREFERENCE
            (&corner_pref as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let border_color: u32 = 0x0048262C; // BGR for #2C2648
        let _ = DwmSetWindowAttribute(
            hwnd,
            34, // DWMWA_BORDER_COLOR
            (&border_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let margins = MARGINS {
            cxLeftWidth: 0,
            cxRightWidth: 0,
            cyTopHeight: 1,
            cyBottomHeight: 0,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
    }

    let hwnd_isize = hwnd as isize;
    let on_snapshot: Arc<dyn Fn() + Send + Sync> = Arc::new(move || unsafe {
        PostMessageW(hwnd_isize as _, WM_APP_SNAPSHOT, 0, 0);
    });
    let ipc = IpcClient::connect_from_env(on_snapshot).ok().map(Arc::new);

    let mut state = AppState::new(ipc, post_update);
    state.hwnd = hwnd_isize;
    state.dpi = dpi;
    state.maybe_auto_check_update();
    sync_anim_timer(&mut state);

    APP_STATE.with(|slot| *slot.borrow_mut() = Some(state));

    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        windows_sys::Win32::Graphics::Gdi::UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    APP_STATE.with(|slot| {
        slot.borrow_mut().take();
    });
}

#[cfg(not(windows))]
pub fn run_gui_process() {}

#[cfg(windows)]
unsafe extern "system" fn main_wnd_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, BitBlt, DeleteDC, DeleteObject, EndPaint, InvalidateRect, ScreenToClient,
        PAINTSTRUCT, SRCCOPY,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            let mut rc: RECT = unsafe { std::mem::zeroed() };
            unsafe { GetClientRect(hwnd, &mut rc) };
            let px_w = (rc.right - rc.left).max(1) as u32;
            let px_h = (rc.bottom - rc.top).max(1) as u32;

            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if let Some((_bits, hbm, mem_dc)) = render_into_dib(hdc, state, px_w, px_h) {
                        unsafe {
                            BitBlt(hdc, 0, 0, px_w as i32, px_h as i32, mem_dc, 0, 0, SRCCOPY);
                            DeleteObject(hbm as _);
                            DeleteDC(mem_dc);
                        }
                    }
                }
            });
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_NCHITTEST => {
            let sx = (lparam & 0xFFFF) as i16 as i32;
            let sy = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut pt = POINT { x: sx, y: sy };
            unsafe { ScreenToClient(hwnd, &mut pt) };
            let is_caption = APP_STATE.with(|slot| {
                if let Some(ref state) = *slot.borrow() {
                    let s = state.scale();
                    let fy = pt.y as f32;
                    let fx = pt.x as f32;
                    if fy >= 0.0 && fy <= HEADER_H * s {
                        return !state.hits.iter().any(|h| h.contains(fx, fy));
                    }
                }
                false
            });
            if is_caption {
                HTCAPTION as isize
            } else {
                HTCLIENT as isize
            }
        }
        WM_MOUSEMOVE => {
            let x = (lparam & 0xFFFF) as i16 as f32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as f32;
            let mut need_repaint = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if !state.tracking_leave {
                        let mut tme = TRACKMOUSEEVENT {
                            cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                            dwFlags: TME_LEAVE,
                            hwndTrack: hwnd,
                            dwHoverTime: 0,
                        };
                        unsafe { TrackMouseEvent(&mut tme) };
                        state.tracking_leave = true;
                    }
                    let next = state
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.contains(x, y))
                        .map(|h| h.action.clone());
                    if next != state.hover_action {
                        state.hover_action = next;
                        need_repaint = true;
                    }
                }
            });
            if need_repaint {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_MOUSELEAVE => {
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    state.tracking_leave = false;
                    state.hover_action = None;
                    state.pressed_action = None;
                }
            });
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as f32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as f32;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    state.pressed_action = state
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.contains(x, y))
                        .map(|h| h.action.clone());
                }
            });
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as f32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as f32;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    let hit = state
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.contains(x, y))
                        .map(|h| h.action.clone());
                    let pressed = state.pressed_action.take();
                    if let Some(act) = hit {
                        if pressed.as_ref() == Some(&act) {
                            state.handle_action(act);
                            sync_anim_timer(state);
                        }
                    }
                }
            });
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam >> 16) & 0xFFFF) as i16 as f32 / 120.0;
            let mut changed = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    let step = -delta * 42.0 * state.scale();
                    match state.view {
                        View::Routes => {
                            let next = (state.scroll_routes + step).clamp(0.0, state.last_routes_max_scroll);
                            if (next - state.scroll_routes).abs() > 0.1 {
                                state.scroll_routes = next;
                                changed = true;
                            }
                        }
                        View::Diagnostics => {
                            let next = (state.scroll_logs + step).clamp(0.0, state.last_logs_max_scroll);
                            if (next - state.scroll_logs).abs() > 0.1 {
                                state.scroll_logs = next;
                                changed = true;
                            }
                        }
                        View::Settings if state.settings_tab == SettingsTab::General => {
                            let next = (state.scroll_settings + step).clamp(0.0, state.last_settings_max_scroll);
                            if (next - state.scroll_settings).abs() > 0.1 {
                                state.scroll_settings = next;
                                changed = true;
                            }
                        }
                        _ => {}
                    }
                }
            });
            if changed {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_SETCURSOR => {
            let over_btn = APP_STATE.with(|slot| {
                slot.borrow().as_ref().is_some_and(|st| st.hover_action.is_some())
            });
            let cur = if over_btn { IDC_HAND } else { IDC_ARROW };
            unsafe {
                SetCursor(LoadCursorW(std::ptr::null_mut(), cur));
            }
            1
        }
        WM_APP_SNAPSHOT => {
            let mut should_close = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if let Some(ref ipc) = state.ipc {
                        if ipc.host_disconnected.load(std::sync::atomic::Ordering::SeqCst) {
                            should_close = true;
                        } else {
                            state.snap = ipc.latest();
                            state.maybe_auto_check_update();
                            sync_anim_timer(state);
                        }
                    }
                }
            });
            if should_close {
                unsafe { DestroyWindow(hwnd) };
            } else {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_TIMER if wparam == TIMER_ANIM => {
            let mut restart = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    let (upd_changed, need_restart) = state.updater.poll();
                    let _ = upd_changed;
                    if need_restart {
                        restart = true;
                        state.shutting_down = true;
                        state.send(UiCommand::UpdateRestart);
                    }
                    if state.copied_until.is_some_and(|t| Instant::now() >= t) {
                        state.copied_until = None;
                    }
                    sync_anim_timer(state);
                }
            });
            if restart {
                unsafe { DestroyWindow(hwnd) };
            } else {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam & 0xFFFF) as u32;
            let suggested = lparam as *const RECT;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    state.dpi = new_dpi.max(96);
                }
            });
            if !suggested.is_null() {
                let r = unsafe { *suggested };
                unsafe {
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_DESTROY => {
            unsafe {
                KillTimer(hwnd, TIMER_ANIM);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
