//! Ultra-lightweight pure-Win32 + `tiny-skia` + ClearType GDI GUI client (`--gui`).
//! Zero OpenGL, zero WGL, zero DirectX, zero DXGI swapchain -> 0% G-Sync/VRR flicker!
//! Runs as an on-demand child process of `tray_host`; closing it frees 100% of GUI memory.

use crate::config::{app_data_dir, load_all_routes, load_settings, EconomyMode};
use crate::controller::TunnelStatus;
use crate::ipc::{IpcClient, UiCommand, UiRouteView, UiSnapshot};
use crate::ui_render::*;
use crate::updater::{self, format_bytes, UpdatePhase, UpdateTask, CURRENT_VERSION};
use crate::win32;
use chrono::Utc;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tiny_skia::Pixmap;

const LOGICAL_W: f32 = 486.0;
const LOGICAL_H: f32 = 604.0;
const HEADER_H: f32 = 46.0;
const SIDE_PAD: f32 = 24.0;
const CONTENT_W: f32 = LOGICAL_W - SIDE_PAD * 2.0; // 438.0
const HOME_ORB_CY: f32 = 204.0;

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
    CopyLog,
    ClearNotice,
    InstallWireSock,
    // Routes view
    PingAll,
    ImportConf,
    OpenRoutesDir,
    SelectRoute(String),
    ToggleAvoidKey { key_hash: String, label: String },
    ClearAvoided,
    // Diagnostics view
    LaunchRustCord,
    RestoreNetwork,
    OpenDataDir,
    // Settings tabs
    SetTab(SettingsTab),
    ToggleAutoFailover,
    ToggleForceContinuous,
    TogglePreferExclusive,
    ToggleAutoBlock,
    ToggleHotkey,
    StartRecordHotkey,
    ToggleMinimizeToTray,
    ToggleStartWithWindows,
    BrowseRustCord,
    // Updates tab
    UpdatePrimary,
    ToggleAutoCheckUpdates,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScrollTarget {
    Routes,
    Logs,
    Settings,
}

#[derive(Clone, Copy, Debug)]
struct ScrollbarGeom {
    target: ScrollTarget,
    hit_x: f32,
    hit_w: f32,
    track_y: f32,
    track_h: f32,
    thumb_y: f32,
    thumb_h: f32,
    max_scroll: f32,
}

impl ScrollbarGeom {
    fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.hit_x
            && px <= self.hit_x + self.hit_w
            && py >= self.track_y
            && py <= self.track_y + self.track_h
    }
}

#[derive(Clone, Copy, Debug)]
enum DeferredUiEffect {
    None,
    Minimize(isize),
    Destroy(isize),
    PickImportConf(isize),
    PickRustCordExe(isize),
}

#[derive(Clone, Copy, Debug)]
struct ScrollDrag {
    target: ScrollTarget,
    grab_offset_y: f32,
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
    scrollbar: Option<ScrollbarGeom>,
    scroll_drag: Option<ScrollDrag>,
    scrollbar_hover: bool,
    recording_hotkey: bool,
    hotkey_hint: Option<String>,
    hover_action: Option<HitAction>,
    pressed_action: Option<HitAction>,
    copied_until: Option<Instant>,
    started_at: Instant,
    hits: Vec<HitRect>,
    hwnd: isize,
    dpi: u32,
    tracking_leave: bool,
    auto_update_checked_once: bool,
    anim_timer_interval_ms: u32,
    hover_t: f32,
    ui_hover_t: f32,
    last_orb_state: OrbVisualState,
    ripple_start: Option<Instant>,
    last_frame_at: Instant,
    is_minimized: bool,
    is_focused: bool,
    last_routes_max_scroll: f32,
    last_logs_max_scroll: f32,
    last_settings_max_scroll: f32,
    shutting_down: bool,
    updater_timer_active: bool,
    last_updater_sig: (u64, u8),
    copy_clear_timer_active: bool,
    copy_clear_reset_pending: bool,
    copied_anim_start: Option<Instant>,
    last_connect_click_at: Option<Instant>,
    #[cfg(windows)]
    render_cache: GdiRenderCache,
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
            scrollbar: None,
            scroll_drag: None,
            scrollbar_hover: false,
            recording_hotkey: false,
            hotkey_hint: None,
            hover_action: None,
            pressed_action: None,
            copied_until: None,
            started_at: Instant::now(),
            hits: Vec::new(),
            hwnd: 0,
            dpi: 96,
            tracking_leave: false,
            auto_update_checked_once: post_update,
            anim_timer_interval_ms: 0,
            hover_t: 0.0,
            ui_hover_t: 0.0,
            last_orb_state: OrbVisualState::Idle,
            ripple_start: None,
            last_frame_at: Instant::now(),
            is_minimized: false,
            is_focused: true,
            last_routes_max_scroll: 0.0,
            last_logs_max_scroll: 0.0,
            last_settings_max_scroll: 0.0,
            shutting_down: false,
            updater_timer_active: false,
            last_updater_sig: (0, 0),
            copy_clear_timer_active: false,
            copy_clear_reset_pending: false,
            copied_anim_start: None,
            last_connect_click_at: None,
            #[cfg(windows)]
            render_cache: GdiRenderCache::default(),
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

    fn wiresock_update_available(&self) -> Option<&crate::wiresock::WireSockReleaseInfo> {
        let installed = self
            .snap
            .as_ref()
            .and_then(|sn| sn.wiresock.as_ref())
            .map(|w| w.exe_version);
        self.updater.wiresock_update_available(installed)
    }

    fn has_any_update(&self) -> bool {
        self.updater.available.is_some() || self.wiresock_update_available().is_some()
    }

    fn orb_state(&self) -> OrbVisualState {
        let Some(ref s) = self.snap else {
            return OrbVisualState::Idle;
        };
        if s.busy_message
            .as_deref()
            .is_some_and(|m| m.starts_with("Cancelando"))
        {
            return OrbVisualState::Cancelling;
        }
        if matches!(s.status, TunnelStatus::Connecting) {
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

    fn desired_anim_interval_ms(&self) -> u32 {
        // 0 FPS (KillTimer -> 0.000% CPU!) whenever minimized or on a static sub-view
        if self.is_minimized || self.shutting_down {
            return 0;
        }
        let check_anim = self.view == View::Settings
            && self.settings_tab == SettingsTab::Updates
            && self
                .updater
                .check_anim_start
                .is_some_and(|t| t.elapsed().as_secs_f32() < CHECK_ANIM_SECS + 0.05);
        let upd_busy_anim = self.view == View::Settings
            && self.settings_tab == SettingsTab::Updates
            && self.updater.busy();
        let copy_anim = matches!(self.view, View::Home | View::Diagnostics)
            && self
                .copied_anim_start
                .is_some_and(|t| t.elapsed().as_secs_f32() < CHECK_ANIM_SECS + 0.05);

        if check_anim || upd_busy_anim || copy_anim {
            return 16;
        }

        if self.hover_action.is_some()
            && self.hover_action != Some(HitAction::ToggleTunnel)
            && (1.0 - self.ui_hover_t) > 0.008
        {
            return 16;
        }

        if self.view == View::Home {
            let orb_hovered = self.is_hovered(&HitAction::ToggleTunnel);
            let target = if orb_hovered { 1.0 } else { 0.0 };
            let hover_moving = (target - self.hover_t).abs() > 0.004;
            let ripple_active = self
                .ripple_start
                .is_some_and(|t| t.elapsed().as_secs_f32() < RIPPLE_ANIM_SECS);
            if hover_moving
                || ripple_active
                || matches!(
                    self.orb_state(),
                    OrbVisualState::Connecting | OrbVisualState::Cancelling
                )
            {
                return 16; // ~60 FPS during active transitions
            }
            if self.is_focused {
                return 33; // ~30 FPS calm silky idle animation while focused
            }
            return 0; // 0.000% CPU when unfocused behind a game
        }

        0
    }

    fn advance_animations(&mut self) {
        let now = Instant::now();
        let dt = now
            .saturating_duration_since(self.last_frame_at)
            .as_secs_f32()
            .clamp(0.0, 0.05);
        self.last_frame_at = now;

        let target = if self.view == View::Home && self.is_hovered(&HitAction::ToggleTunnel) {
            1.0
        } else {
            0.0
        };
        let speed = if target > self.hover_t { 15.0 } else { 11.0 };
        let k = 1.0 - (-speed * dt).exp();
        self.hover_t += (target - self.hover_t) * k;
        if (target - self.hover_t).abs() <= 0.004 {
            self.hover_t = target;
        }

        if self.hover_action.is_some() && self.hover_action != Some(HitAction::ToggleTunnel) {
            let k_ui = 1.0 - (-22.0 * dt).exp();
            self.ui_hover_t += (1.0 - self.ui_hover_t) * k_ui;
            if (1.0 - self.ui_hover_t) <= 0.008 {
                self.ui_hover_t = 1.0;
            }
        }

        if self
            .ripple_start
            .is_some_and(|t| t.elapsed().as_secs_f32() >= RIPPLE_ANIM_SECS)
        {
            self.ripple_start = None;
        }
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

    fn hover_strength(&self, act: &HitAction) -> f32 {
        if self.is_hovered(act) {
            self.ui_hover_t.clamp(0.35, 1.0)
        } else {
            0.0
        }
    }

    fn clear_scroll_state(&mut self) {
        self.scrollbar = None;
        self.scroll_drag = None;
        self.scrollbar_hover = false;
    }

    fn start_recording_hotkey(&mut self) {
        self.recording_hotkey = true;
        self.hotkey_hint = None;
        self.send(UiCommand::SetHotkeyPaused(true));
    }

    fn stop_recording_hotkey(&mut self) {
        if self.recording_hotkey {
            self.recording_hotkey = false;
            self.hotkey_hint = None;
            self.send(UiCommand::SetHotkeyPaused(false));
        }
    }

    fn apply_scroll_value(&mut self, target: ScrollTarget, next: f32) -> bool {
        match target {
            ScrollTarget::Routes => {
                let clamped = next.clamp(0.0, self.last_routes_max_scroll);
                if (clamped - self.scroll_routes).abs() > 0.1 {
                    self.scroll_routes = clamped;
                    return true;
                }
            }
            ScrollTarget::Logs => {
                let clamped = next.clamp(0.0, self.last_logs_max_scroll);
                if (clamped - self.scroll_logs).abs() > 0.1 {
                    self.scroll_logs = clamped;
                    return true;
                }
            }
            ScrollTarget::Settings => {
                let clamped = next.clamp(0.0, self.last_settings_max_scroll);
                if (clamped - self.scroll_settings).abs() > 0.1 {
                    self.scroll_settings = clamped;
                    return true;
                }
            }
        }
        false
    }

    fn apply_scroll_from_thumb_y(&mut self, sb: ScrollbarGeom, target: ScrollTarget, thumb_y: f32) -> bool {
        let travel = (sb.track_h - sb.thumb_h).max(1.0);
        let frac = ((thumb_y - sb.track_y) / travel).clamp(0.0, 1.0);
        self.apply_scroll_value(target, frac * sb.max_scroll)
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_scrollbar(
        &mut self,
        pm: &mut Pixmap,
        s: f32,
        target: ScrollTarget,
        track_right_x: f32,
        track_y: f32,
        track_h: f32,
        scroll: f32,
        max_scroll: f32,
        total_h: f32,
    ) {
        if max_scroll <= 0.0 || track_h <= 0.0 {
            return;
        }
        let ratio = (track_h / total_h.max(track_h)).clamp(0.12, 1.0);
        let thumb_h = (track_h * ratio).max(24.0 * s).min(track_h);
        let travel = (track_h - thumb_h).max(1.0);
        let thumb_y = track_y + (scroll / max_scroll).clamp(0.0, 1.0) * travel;

        let dragging = self.scroll_drag.is_some_and(|d| d.target == target);
        let active = dragging || self.scrollbar_hover;
        let vis_w = if active { 5.5 * s } else { 4.0 * s };
        let vis_x = track_right_x - vis_w;
        let radius = vis_w * 0.5;

        let track_col = if active {
            rgba_a(54, 46, 92, 165)
        } else {
            rgba_a(40, 34, 68, 120)
        };
        let thumb_col = if dragging {
            rgba_a(196, 178, 255, 255)
        } else if self.scrollbar_hover {
            rgba_a(168, 148, 255, 235)
        } else {
            rgba_a(139, 115, 255, 190)
        };

        fill_round_rect(pm, vis_x, track_y, vis_w, track_h, radius, track_col);
        fill_round_rect(pm, vis_x, thumb_y, vis_w, thumb_h, radius, thumb_col);

        self.scrollbar = Some(ScrollbarGeom {
            target,
            hit_x: track_right_x - 12.0 * s,
            hit_w: 16.0 * s,
            track_y,
            track_h,
            thumb_y,
            thumb_h,
            max_scroll,
        });
    }

    fn handle_action(&mut self, action: HitAction) -> DeferredUiEffect {
        match action {
            HitAction::WinMinimize => {
                return DeferredUiEffect::Minimize(self.hwnd);
            }
            HitAction::WinClose => {
                let min_to_tray = self
                    .snap
                    .as_ref()
                    .map(|s| s.settings.minimize_to_tray_on_close)
                    .unwrap_or(true);
                if !min_to_tray && !self.shutting_down {
                    self.shutting_down = true;
                    self.send(UiCommand::Shutdown);
                }
                return DeferredUiEffect::Destroy(self.hwnd);
            }
            HitAction::OpenHome => {
                self.stop_recording_hotkey();
                self.clear_scroll_state();
                self.view = View::Home;
            }
            HitAction::OpenDiagnostics => {
                self.stop_recording_hotkey();
                self.clear_scroll_state();
                if self.view == View::Diagnostics {
                    self.view = View::Home;
                } else {
                    self.view = View::Diagnostics;
                    self.scroll_logs = f32::MAX;
                }
            }
            HitAction::OpenSettings => {
                self.clear_scroll_state();
                if self.view == View::Settings {
                    self.stop_recording_hotkey();
                    self.view = View::Home;
                } else {
                    self.view = View::Settings;
                }
            }
            HitAction::OpenUpdates => {
                self.stop_recording_hotkey();
                self.clear_scroll_state();
                self.view = View::Settings;
                self.settings_tab = SettingsTab::Updates;
                if !self.updater.busy() && self.updater.available.is_none() && !self.updater.up_to_date {
                    self.updater.start_check(false);
                }
            }
            HitAction::ToggleTunnel => {
                // Ignore clicks while RestoreNetwork / InstallWireSock is running (status != Connecting).
                if let Some(ref sn) = self.snap
                    && sn.busy
                    && !matches!(sn.status, TunnelStatus::Connecting)
                {
                    return DeferredUiEffect::None;
                }
                let orb_state_now = self.orb_state();
                if orb_state_now == OrbVisualState::Connecting {
                    // Debounce accidental double-clicks on the Orb so they don't self-cancel immediately.
                    if self
                        .last_connect_click_at
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(350))
                    {
                        return DeferredUiEffect::None;
                    }
                    self.ripple_start = Some(Instant::now());
                    if let Some(ref mut sn) = self.snap {
                        sn.busy_message = Some("Cancelando…".into());
                    }
                    self.last_orb_state = OrbVisualState::Cancelling;
                } else {
                    self.last_connect_click_at = Some(Instant::now());
                    self.ripple_start = Some(Instant::now());
                }
                self.send(UiCommand::ToggleTunnel);
            }
            HitAction::OpenRoutes => {
                self.stop_recording_hotkey();
                self.clear_scroll_state();
                self.view = View::Routes;
            }
            HitAction::CopyLog => {
                self.send(UiCommand::CopyFullLog);
                let now = Instant::now();
                self.copied_until = Some(now + Duration::from_millis(2400));
                self.copied_anim_start = Some(now);
                self.copy_clear_reset_pending = true;
            }
            HitAction::ClearNotice => {
                if let Some(ref mut s) = self.snap {
                    s.last_notice = None;
                    s.block_alert = None;
                }
                self.send(UiCommand::ClearNotice);
            }
            HitAction::InstallWireSock => self.send(UiCommand::InstallWireSock),
            HitAction::PingAll => self.send(UiCommand::PingAllRoutes),
            HitAction::ImportConf => {
                return DeferredUiEffect::PickImportConf(self.hwnd);
            }
            HitAction::OpenRoutesDir => self.send(UiCommand::OpenRoutesDir),
            HitAction::SelectRoute(id) => {
                self.clear_scroll_state();
                self.mutate_settings(|cfg| cfg.selected_route_id = id);
                self.view = View::Home;
            }
            HitAction::ToggleAvoidKey { key_hash, label } => {
                self.send(UiCommand::ToggleAvoidKey {
                    key_hash,
                    label,
                    switch_if_active: true,
                });
            }
            HitAction::ClearAvoided => self.send(UiCommand::ClearAvoidedKeys),
            HitAction::LaunchRustCord => self.send(UiCommand::LaunchRustCord),
            HitAction::RestoreNetwork => self.send(UiCommand::RestoreNetwork),
            HitAction::OpenDataDir => self.send(UiCommand::OpenDataDir),
            HitAction::SetTab(tab) => {
                if tab != SettingsTab::General {
                    self.stop_recording_hotkey();
                }
                self.clear_scroll_state();
                self.settings_tab = tab;
            }
            HitAction::ToggleAutoFailover => self.mutate_settings(|c| c.auto_failover_on_instability = !c.auto_failover_on_instability),
            HitAction::ToggleForceContinuous => self.mutate_settings(|cfg| {
                cfg.economy_mode = if cfg.economy_mode == EconomyMode::Off {
                    EconomyMode::OnVideoFlow
                } else {
                    EconomyMode::Off
                };
            }),
            HitAction::TogglePreferExclusive => self.mutate_settings(|c| c.prefer_exclusive_route = !c.prefer_exclusive_route),
            HitAction::ToggleAutoBlock => self.mutate_settings(|c| c.auto_activate_on_block = !c.auto_activate_on_block),
            HitAction::ToggleHotkey => self.mutate_settings(|c| c.hotkey_enabled = !c.hotkey_enabled),
            HitAction::StartRecordHotkey => {
                if self.recording_hotkey {
                    self.stop_recording_hotkey();
                } else {
                    self.start_recording_hotkey();
                }
            }
            HitAction::ToggleMinimizeToTray => self.mutate_settings(|c| c.minimize_to_tray_on_close = !c.minimize_to_tray_on_close),
            HitAction::ToggleStartWithWindows => {
                let next_opt = self.snap.as_mut().map(|s| {
                    let next = !s.settings.start_with_windows;
                    s.settings.start_with_windows = next;
                    next
                });
                if let Some(next) = next_opt {
                    self.send(UiCommand::ToggleStartWithWindows(next));
                }
            }
            HitAction::BrowseRustCord => {
                return DeferredUiEffect::PickRustCordExe(self.hwnd);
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
        }
        DeferredUiEffect::None
    }

    fn mutate_settings(&mut self, f: impl FnOnce(&mut crate::config::AppSettings)) {
        // Optimistic instant local update for 0 ms toggle responsiveness before IPC echo arrives.
        let cfg_opt = self.snap.as_mut().map(|s| {
            f(&mut s.settings);
            s.settings.clone()
        });
        if let Some(cfg) = cfg_opt {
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
            self.updater.start_check(true);
        }
    }

    fn render_into(&mut self, pm: &mut Pixmap, px_w: u32, px_h: u32, cached_bg: Option<&[u8]>) -> DrawList {
        self.scrollbar = None;
        let mut dl = DrawList::new();
        let s = self.scale();
        let orb_state = self.orb_state();
        let orb_cy = HOME_ORB_CY * s;

        if let Some(bg_bytes) = cached_bg {
            if bg_bytes.len() == pm.data_mut().len() {
                pm.data_mut().copy_from_slice(bg_bytes);
            }
        } else {
            // Ambient cosmic background
            draw_cosmic_background(
                pm,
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
        }

        // Crisp 1px outer frame hairline drawn BEFORE flush Win11 corner buttons
        stroke_round_rect(
            pm,
            0.5,
            0.5,
            px_w as f32 - 1.0,
            px_h as f32 - 1.0,
            8.0 * s,
            1.0,
            rgba_a(54, 46, 86, 200),
        );

        // Top Header Bar (shared on all views)
        self.render_header(pm, &mut dl, s);

        match self.view {
            View::Home => self.render_home(pm, &mut dl, s, orb_state),
            View::Routes => self.render_routes(pm, &mut dl, s),
            View::Diagnostics => self.render_diagnostics(pm, &mut dl, s),
            View::Settings => self.render_settings(pm, &mut dl, s),
        }

        self.hits = std::mem::take(&mut dl.hits);
        dl
    }

    fn render_header(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        let logo_x = 16.0 * s;
        let logo_y = 10.0 * s;
        draw_brand_logo(pm, logo_x, logo_y, 20.0 * s);

        dl.text(
            42.0 * s,
            8.0 * s,
            56.0 * s,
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
            99.0 * s,
            8.0 * s,
            78.0 * s,
            24.0 * s,
            "RustCord",
            [204, 198, 232, 255],
            12.8,
            500,
            TextAlign::Left,
            false,
            false,
        );

        // Right cluster anchored from right edge with flush Windows 11 corner caption buttons
        let rw = LOGICAL_W * s;
        let cap_w = 46.0 * s;
        let cap_h = 34.0 * s;
        let cls_x = rw - cap_w;
        let min_x = rw - cap_w * 2.0;
        let gear_x = rw - 126.0 * s;
        let diag_x = rw - 155.0 * s;
        let div_x = rw - 161.0 * s;
        let status_txt_x = rw - 270.0 * s;
        let dot_x = rw - 279.0 * s;
        let dot_y = 20.0 * s;

        let rc_running = self.snap.as_ref().is_some_and(|sn| !sn.rustcord_pids.is_empty());
        let rc_found = rc_running || self.snap.as_ref().is_none_or(|sn| sn.rustcord.is_some());
        if !rc_found {
            let pw = 138.0 * s;
            let px = rw - 161.0 * s - pw - 6.0 * s;
            let py = 9.0 * s;
            let ph = 22.0 * s;
            let hov = self.is_hovered(&HitAction::BrowseRustCord);
            fill_round_rect(
                pm,
                px,
                py,
                pw,
                ph,
                11.0 * s,
                rgba_a(if hov { 64 } else { 44 }, 34, 30, 235),
            );
            stroke_round_rect(
                pm,
                px,
                py,
                pw,
                ph,
                11.0 * s,
                1.0 * s,
                rgba_a(245, 166, 86, if hov { 220 } else { 150 }),
            );
            fill_circle(pm, px + 10.5 * s, 20.0 * s, 2.8 * s, rgba(AMBER));
            dl.text(
                px + 15.0 * s,
                py,
                pw - 20.0 * s,
                ph,
                "Localizar RustCord",
                if hov {
                    [255, 234, 198, 255]
                } else {
                    [255, 214, 158, 255]
                },
                8.6,
                600,
                TextAlign::Center,
                false,
                false,
            );
            dl.hit(px, py - 2.0 * s, pw, ph + 4.0 * s, HitAction::BrowseRustCord);
        } else {
            let dot_col = if rc_running { rgba(EMERALD) } else { rgba_a(118, 112, 146, 255) };
            if rc_running {
                fill_circle(pm, dot_x, dot_y, 6.2 * s, rgba_a(34, 211, 132, 48));
            }
            fill_circle(pm, dot_x, dot_y, 3.2 * s, dot_col);
            dl.text(
                status_txt_x,
                8.0 * s,
                106.0 * s,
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
        }

        // Divider before icons
        draw_line(pm, div_x, 12.0 * s, div_x, 28.0 * s, 1.0 * s, rgba_a(54, 48, 82, 190));

        // Pulse icon (Diagnostics & Logs)
        let diag_hov = self.is_hovered(&HitAction::OpenDiagnostics) || self.view == View::Diagnostics;
        if diag_hov {
            fill_round_rect(pm, diag_x, 7.0 * s, 26.0 * s, 26.0 * s, 7.0 * s, rgba(BTN_SUBTLE_HOV));
        }
        draw_pulse_icon(
            pm,
            diag_x + 13.0 * s,
            20.0 * s,
            15.5 * s,
            if self.view == View::Diagnostics {
                rgba(ACCENT_LIGHT)
            } else if diag_hov {
                rgba_a(255, 255, 255, 255)
            } else {
                rgba_a(210, 206, 232, 235)
            },
        );
        dl.hit(diag_x - 1.0 * s, 4.0 * s, 28.0 * s, 32.0 * s, HitAction::OpenDiagnostics);

        // Gear icon (Settings & Updates)
        let gear_hov = self.is_hovered(&HitAction::OpenSettings) || self.view == View::Settings;
        if gear_hov {
            fill_round_rect(pm, gear_x, 7.0 * s, 26.0 * s, 26.0 * s, 7.0 * s, rgba(BTN_SUBTLE_HOV));
        }
        draw_gear_icon(
            pm,
            gear_x + 13.0 * s,
            20.0 * s,
            15.0 * s,
            if self.view == View::Settings {
                rgba(ACCENT_LIGHT)
            } else if gear_hov {
                rgba_a(255, 255, 255, 255)
            } else {
                rgba_a(210, 206, 232, 235)
            },
        );
        if self.has_any_update() {
            fill_circle(pm, gear_x + 21.0 * s, 11.0 * s, 4.2 * s, rgba(EMERALD));
            stroke_circle(pm, gear_x + 21.0 * s, 11.0 * s, 4.2 * s, 1.2 * s, rgba(BG_BASE));
        }
        dl.hit(gear_x - 1.0 * s, 4.0 * s, 28.0 * s, 32.0 * s, HitAction::OpenSettings);

        // Flush Windows 11 Minimize button (46x34, zero corner gap, square subtle highlight)
        let min_hov = self.is_hovered(&HitAction::WinMinimize);
        let min_prs = self.is_pressed(&HitAction::WinMinimize);
        if min_prs {
            fill_round_rect(pm, min_x, 0.0, cap_w, cap_h, 0.0, rgba_a(255, 255, 255, 14));
        } else if min_hov {
            fill_round_rect(pm, min_x, 0.0, cap_w, cap_h, 0.0, rgba_a(255, 255, 255, 22));
        }
        draw_line(
            pm,
            min_x + 18.0 * s,
            17.0 * s,
            min_x + 28.0 * s,
            17.0 * s,
            1.25 * s,
            rgba_a(if min_hov { 255 } else { 210 }, if min_hov { 255 } else { 206 }, if min_hov { 255 } else { 232 }, 235),
        );
        dl.hit(min_x, 0.0, cap_w, cap_h, HitAction::WinMinimize);

        // Flush Windows 11 Close button (46x34, sharp inner edges, rounded top-right matching Win11 DWM)
        let cls_hov = self.is_hovered(&HitAction::WinClose);
        let cls_prs = self.is_pressed(&HitAction::WinClose);
        if cls_prs {
            fill_top_right_round_rect(pm, cls_x, 0.0, cap_w, cap_h, 8.0 * s, rgba_a(184, 29, 43, 255));
        } else if cls_hov {
            fill_top_right_round_rect(pm, cls_x, 0.0, cap_w, cap_h, 8.0 * s, rgba_a(232, 17, 35, 255));
        }
        let cc = if cls_hov || cls_prs {
            rgba_a(255, 255, 255, 255)
        } else {
            rgba_a(210, 206, 232, 235)
        };
        draw_line(pm, cls_x + 18.0 * s, 12.0 * s, cls_x + 28.0 * s, 22.0 * s, 1.25 * s, cc);
        draw_line(pm, cls_x + 28.0 * s, 12.0 * s, cls_x + 18.0 * s, 22.0 * s, 1.25 * s, cc);
        dl.hit(cls_x, 0.0, cap_w, cap_h, HitAction::WinClose);
    }

    fn render_home(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32, state: OrbVisualState) {
        let cx = LOGICAL_W * 0.5 * s;
        let orb_cy = HOME_ORB_CY * s;
        let orb_r = 78.0 * s;
        let time_s = self.started_at.elapsed().as_secs_f32();
        let ripple_t = self.ripple_start.map(|t| t.elapsed().as_secs_f32());
        let surge = ripple_t
            .filter(|&t| t < RIPPLE_ANIM_SECS)
            .map(|t| 1.0 - (t / RIPPLE_ANIM_SECS))
            .unwrap_or(0.0);

        // 1. Live silky undulating wave ribbons drawn over the cached static cosmic gradient
        draw_wave_ribbons(pm, LOGICAL_W * s, orb_cy, s, state, time_s * 0.90, surge);

        // 2. Hero circular power orb with 60 shimmering ticks, breathing halo, hover lift & ripple
        let prs = self.is_pressed(&HitAction::ToggleTunnel);
        draw_hero_orb(
            pm,
            cx,
            orb_cy,
            orb_r,
            s,
            state,
            self.hover_t,
            prs,
            time_s,
            ripple_t,
        );
        dl.hit_circle(cx, orb_cy, orb_r + 12.0 * s, HitAction::ToggleTunnel);

        // 3. Large centered status heading + subtitle
        let heading = state.heading();
        let heading_col = match state {
            OrbVisualState::Active => [236, 255, 246, 255],
            OrbVisualState::Connecting => [255, 232, 180, 255],
            OrbVisualState::Cancelling | OrbVisualState::Error => [255, 192, 192, 255],
            OrbVisualState::Economy => [198, 224, 255, 255],
            _ => [255, 255, 255, 255],
        };
        dl.text(
            20.0 * s,
            308.0 * s,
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
            348.0 * s,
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

        // 4. Optional compact inline pill (priority: WireSock missing -> Error/Alert -> Update -> Notice)
        let ws_busy = self.snap.as_ref().is_some_and(|sn| {
            sn.busy && sn.busy_message.as_deref().is_some_and(|m| m.contains("WireSock"))
        });
        let missing_ws = self.snap.as_ref().is_some_and(|sn| sn.wiresock.is_none());
        let alert_or_err = self.snap.as_ref().and_then(|sn| {
            sn.block_alert
                .as_deref()
                .map(|m| (m, true))
                .or_else(|| sn.last_notice.as_ref().filter(|(_, e)| *e).map(|(m, _)| (m.as_str(), true)))
        });
        if missing_ws {
            let py = 378.0 * s;
            let pw = 292.0 * s;
            let px = cx - pw * 0.5;
            let hov_ws = !ws_busy && self.is_hovered(&HitAction::InstallWireSock);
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
                if ws_busy {
                    "Instalando WireSock SDK…"
                } else {
                    "WireSock não instalado  ·  Instalar"
                },
                [255, 186, 186, 255],
                10.0,
                600,
                TextAlign::Center,
                false,
                false,
            );
            if !ws_busy {
                dl.hit(px, py, pw, 22.0 * s, HitAction::InstallWireSock);
            }
        } else if let Some((msg, _)) = alert_or_err {
            let py = 378.0 * s;
            let pw = (CONTENT_W - 8.0) * s;
            let px = cx - pw * 0.5;
            let hov_n = self.is_hovered(&HitAction::ClearNotice);
            fill_round_rect(
                pm,
                px,
                py,
                pw,
                22.0 * s,
                11.0 * s,
                rgba_a(if hov_n { 62 } else { 46 }, 28, 36, 230),
            );
            stroke_round_rect(pm, px, py, pw, 22.0 * s, 11.0 * s, 1.0 * s, rgba_a(239, 102, 102, 145));
            dl.text(
                px + 12.0 * s,
                py,
                pw - 24.0 * s,
                22.0 * s,
                msg,
                [255, 188, 188, 255],
                9.6,
                500,
                TextAlign::Center,
                false,
                true,
            );
            dl.hit(px, py, pw, 22.0 * s, HitAction::ClearNotice);
        } else if let Some(ref avail) = self.updater.available {
            let py = 378.0 * s;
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
        } else if let Some((msg, _)) = self.snap.as_ref().and_then(|sn| {
            sn.last_notice.as_ref().map(|(m, e)| (m.as_str(), *e))
        }) {
            let py = 378.0 * s;
            let pw = (CONTENT_W - 8.0) * s;
            let px = cx - pw * 0.5;
            let hov_n = self.is_hovered(&HitAction::ClearNotice);
            fill_round_rect(
                pm,
                px,
                py,
                pw,
                22.0 * s,
                11.0 * s,
                rgba_a(26, if hov_n { 54 } else { 42 }, 68, 225),
            );
            stroke_round_rect(pm, px, py, pw, 22.0 * s, 11.0 * s, 1.0 * s, rgba_a(139, 115, 255, 140));
            dl.text(
                px + 12.0 * s,
                py,
                pw - 24.0 * s,
                22.0 * s,
                msg,
                [214, 206, 252, 255],
                9.6,
                500,
                TextAlign::Center,
                false,
                true,
            );
            dl.hit(px, py, pw, 22.0 * s, HitAction::ClearNotice);
        }

        // 5. Sleek Single-Row Route Glass Card (adaptive economy runs automatically!)
        let card_x = SIDE_PAD * s;
        let card_y = 414.0 * s;
        let card_w = CONTENT_W * s;
        let card_h = 74.0 * s;
        let route_ht = self.hover_strength(&HitAction::OpenRoutes);
        let route_prs = self.is_pressed(&HitAction::OpenRoutes);
        if route_ht > 0.0 && !route_prs {
            stroke_round_rect(
                pm,
                card_x - 1.0 * s,
                card_y - 1.0 * s,
                card_w + 2.0 * s,
                card_h + 2.0 * s,
                17.0 * s,
                2.2 * s,
                rgba_a(139, 115, 255, (60.0 * route_ht) as u8),
            );
        }
        fill_round_rect(
            pm,
            card_x,
            card_y,
            card_w,
            card_h,
            16.0 * s,
            if route_prs {
                rgba_a(20, 17, 38, 244)
            } else if route_ht > 0.0 {
                rgba_a(26, 22, 48, 244)
            } else {
                rgba(CARD_BG)
            },
        );
        stroke_round_rect(
            pm,
            card_x,
            card_y,
            card_w,
            card_h,
            16.0 * s,
            1.1 * s,
            if route_ht > 0.0 {
                rgba_a(148, 128, 240, (220.0 * route_ht) as u8)
            } else {
                rgba(CARD_BORDER)
            },
        );

        let (route_title, route_sub, flag_kind, ping_ms) = if let Some(ref sn) = self.snap {
            let is_auto = sn.settings.selected_route_id == "auto";
            if let Some(r) = self.active_route(sn) {
                let (title, svr) = friendly_route_label(&r.name);
                let sub = if is_auto {
                    "Rota automática".to_string()
                } else {
                    format!("{svr} · {}", r.key_badge())
                };
                let ms = r.ping_ms;
                (title, sub, classify_flag(&r.name, &r.endpoint_host), ms)
            } else {
                ("Sem rotas".into(), "Clique para configurar".into(), FlagKind::Globe, None)
            }
        } else {
            ("Nova York, EUA".into(), "Rota automática".into(), FlagKind::Us, None)
        };

        draw_flag_circle(pm, card_x + 38.0 * s, card_y + card_h * 0.5, 17.5 * s, flag_kind);
        dl.text(
            card_x + 70.0 * s,
            card_y + 17.0 * s,
            210.0 * s,
            22.0 * s,
            route_title,
            [255, 255, 255, 255],
            13.6,
            600,
            TextAlign::Left,
            false,
            true,
        );
        dl.text(
            card_x + 70.0 * s,
            card_y + 40.0 * s,
            200.0 * s,
            18.0 * s,
            route_sub,
            if route_ht > 0.0 { [186, 178, 218, 255] } else { [154, 148, 184, 255] },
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
        draw_signal_bars(pm, card_x + card_w - 104.0 * s, card_y + card_h * 0.5 + 6.0 * s, s, ping_ms);
        dl.text(
            card_x + card_w - 84.0 * s,
            card_y + card_h * 0.5 - 10.0 * s,
            52.0 * s,
            20.0 * s,
            ping_label,
            ping_col,
            11.4,
            500,
            TextAlign::Right,
            false,
            false,
        );
        draw_chevron_right(
            pm,
            card_x + card_w - 20.0 * s,
            card_y + card_h * 0.5,
            13.5 * s,
            if route_ht > 0.0 { rgba(ACCENT_LIGHT) } else { rgba_a(166, 160, 196, 210) },
        );
        dl.hit(card_x, card_y, card_w, card_h, HitAction::OpenRoutes);

        // 6. Bottom Glowing Action Pill (1-click Copy Diagnostic Log + Hotkey Badge)
        let pill_x = SIDE_PAD * s;
        let pill_y = 514.0 * s;
        let pill_w = CONTENT_W * s;
        let pill_h = 46.0 * s;
        let copied = self.is_copied_flash();
        let pill_ht = self.hover_strength(&HitAction::CopyLog);
        let pill_hov = pill_ht > 0.0;
        if pill_hov && !copied {
            stroke_round_rect(
                pm,
                pill_x - 1.0 * s,
                pill_y - 1.0 * s,
                pill_w + 2.0 * s,
                pill_h + 2.0 * s,
                13.0 * s,
                2.2 * s,
                rgba_a(139, 115, 255, (64.0 * pill_ht) as u8),
            );
        }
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
                rgba_a(28, 23, 52, 255)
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
                rgba(ACCENT_LIGHT)
            } else {
                rgba(PILL_BORDER)
            },
        );

        // Right keycap badge showing the configured global shortcut
        let hk_enabled = self
            .snap
            .as_ref()
            .map(|sn| sn.settings.hotkey_enabled)
            .unwrap_or(true);
        let hk_label = if hk_enabled {
            self.snap
                .as_ref()
                .map(|sn| sn.settings.hotkey_shortcut.as_str())
                .unwrap_or(crate::hotkey::DEFAULT_HOTKEY)
        } else {
            "Atalho off"
        };
        let kb_w = (hk_label.chars().count() as f32 * 6.3 + 20.0).clamp(64.0, 146.0) * s;
        let kb_h = 22.0 * s;
        let kb_x = pill_x + pill_w - kb_w - 11.0 * s;
        let kb_y = pill_y + (pill_h - kb_h) * 0.5;
        let max_pill_text_w = (kb_x - (pill_x + 42.0 * s) - 8.0 * s).max(120.0 * s);

        if copied {
            draw_animated_checkmark(
                pm,
                pill_x + 24.0 * s,
                pill_y + pill_h * 0.5,
                16.0 * s,
                self.copied_anim_start.map(|t| t.elapsed().as_secs_f32()),
                rgba(EMERALD),
            );
            dl.text(
                pill_x + 42.0 * s,
                pill_y + 11.0 * s,
                max_pill_text_w,
                22.0 * s,
                "Log copiado com sucesso!",
                [162, 248, 206, 255],
                12.0,
                600,
                TextAlign::Left,
                false,
                true,
            );
        } else {
            draw_sparkle_icon(pm, pill_x + 24.0 * s, pill_y + pill_h * 0.5, 16.0 * s, rgba(ACCENT_LIGHT));
            dl.text(
                pill_x + 42.0 * s,
                pill_y + 11.0 * s,
                max_pill_text_w,
                22.0 * s,
                "Copiar log de diagnóstico…",
                [214, 210, 238, 255],
                12.0,
                400,
                TextAlign::Left,
                false,
                true,
            );
        }

        fill_round_rect(pm, kb_x, kb_y, kb_w, kb_h, 6.0 * s, rgba_a(28, 25, 46, 255));
        stroke_round_rect(pm, kb_x, kb_y, kb_w, kb_h, 6.0 * s, 1.0 * s, rgba_a(66, 58, 98, 220));
        dl.text(
            kb_x,
            kb_y,
            kb_w,
            kb_h,
            hk_label,
            if hk_enabled { [196, 190, 222, 255] } else { [130, 124, 158, 255] },
            9.5,
            500,
            TextAlign::Center,
            false,
            true,
        );
        dl.hit(pill_x, pill_y, pill_w, pill_h, HitAction::CopyLog);
    }

    fn home_subtitle(&self, state: OrbVisualState) -> String {
        if state == OrbVisualState::Cancelling {
            return String::new();
        }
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
                if let Some(ref note) = sn.economy_hold_note {
                    return note.clone();
                }
                let (loc, _) = friendly_route_label(route_name);
                let mut parts = vec![loc];
                if let Some(secs) = sn.active_elapsed_secs {
                    parts.push(format!("{:02}:{:02}", secs / 60, secs % 60));
                }
                if let Some(vp) = sn.telemetry.last_udp_ping_ms {
                    parts.push(format!("Voz {vp} ms"));
                }
                if let Some(cd) = sn.economy_countdown_secs {
                    parts.push(format!("Rede direta em {cd}s"));
                }
                parts.join("  ·  ")
            }
            TunnelStatus::EconomyReleased { .. } => "Ping direto · religa sozinho na próxima live".into(),
            TunnelStatus::ExternalActive { .. } => "Outro WireSock está ativo no PC".into(),
            TunnelStatus::Error(err) => err.clone(),
        }
    }

    fn render_sub_header(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32, title: &str) {
        let y = HEADER_H * s + 4.0 * s;
        let ht = self.hover_strength(&HitAction::OpenHome);
        let prs = self.is_pressed(&HitAction::OpenHome);
        if ht > 0.0 {
            fill_round_rect(
                pm,
                20.0 * s,
                y,
                76.0 * s,
                28.0 * s,
                8.0 * s,
                rgba_a(139, 115, 255, ((if prs { 46.0 } else { 32.0 }) * ht) as u8),
            );
            stroke_round_rect(
                pm,
                20.0 * s,
                y,
                76.0 * s,
                28.0 * s,
                8.0 * s,
                1.0 * s,
                rgba_a(158, 138, 255, (115.0 * ht) as u8),
            );
        }
        draw_back_arrow(pm, 34.0 * s, y + 14.0 * s, 12.0 * s, rgba(ACCENT_LIGHT));
        dl.text(
            45.0 * s,
            y + 3.0 * s,
            50.0 * s,
            22.0 * s,
            "Voltar",
            if ht > 0.0 { [255, 255, 255, 255] } else { [208, 202, 236, 255] },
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
            (CONTENT_W - 86.0) * s,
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
        let ht = self.hover_strength(&action);
        let prs = self.is_pressed(&action);
        if ht > 0.0 && !prs {
            stroke_round_rect(
                pm,
                x - 1.0 * s,
                y - 1.0 * s,
                w + 2.0 * s,
                h + 2.0 * s,
                9.0 * s,
                2.0 * s,
                rgba_a(139, 115, 255, ((if accent { 92.0 } else { 58.0 }) * ht) as u8),
            );
        }
        let fill = if accent {
            if prs {
                rgba_a(104, 80, 222, 255)
            } else if ht > 0.0 {
                rgba_a(
                    (124.0 + 32.0 * ht) as u8,
                    (98.0 + 38.0 * ht) as u8,
                    (246.0 + 9.0 * ht) as u8,
                    255,
                )
            } else {
                rgba_a(124, 98, 246, 255)
            }
        } else if prs {
            rgba_a(22, 18, 42, 255)
        } else if ht > 0.0 {
            rgba_a(
                (30.0 + 16.0 * ht) as u8,
                (26.0 + 12.0 * ht) as u8,
                (52.0 + 32.0 * ht) as u8,
                255,
            )
        } else {
            rgba(BTN_SUBTLE)
        };
        let border = if accent {
            rgba_a(218, 206, 255, (195.0 + 50.0 * ht) as u8)
        } else {
            rgba_a(
                (66.0 + 96.0 * ht) as u8,
                (58.0 + 82.0 * ht) as u8,
                (102.0 + 153.0 * ht) as u8,
                (200.0 + 45.0 * ht) as u8,
            )
        };
        fill_round_rect(pm, x, y, w, h, 8.0 * s, fill);
        stroke_round_rect(pm, x, y, w, h, 8.0 * s, 1.0 * s, border);
        dl.text(
            x,
            y,
            w,
            h,
            label,
            if accent || ht > 0.0 { [255, 255, 255, 255] } else { [226, 222, 246, 255] },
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

        // Top action pills row (3 clear, evenly spaced buttons)
        let bar_y = 104.0 * s;
        let is_pinging = self.snap.as_ref().is_some_and(|sn| sn.pinging);
        let gap_b = 8.0 * s;
        let btn_w = ((CONTENT_W - 16.0) / 3.0) * s;
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s,
            bar_y,
            btn_w,
            28.0 * s,
            s,
            if is_pinging { "Testando…" } else { "Testar pings" },
            HitAction::PingAll,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s + btn_w + gap_b,
            bar_y,
            btn_w,
            28.0 * s,
            s,
            "Importar .conf",
            HitAction::ImportConf,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s + (btn_w + gap_b) * 2.0,
            bar_y,
            btn_w,
            28.0 * s,
            s,
            "Pasta de rotas",
            HitAction::OpenRoutesDir,
            false,
        );

        let has_avoided = self.snap.as_ref().is_some_and(|sn| {
            !sn.settings.avoided_key_hashes.is_empty() || !sn.cooldown_route_ids.is_empty()
        });
        let list_top = 144.0 * s;
        let list_bottom = if has_avoided { 528.0 * s } else { 580.0 * s };
        let list_h = list_bottom - list_top;
        let row_h = 56.0 * s;
        let gap = 7.0 * s;

        let snap_clone = self.snap.clone();
        let total_items = 1 + snap_clone.as_ref().map(|sn| sn.routes.len()).unwrap_or(0);
        let total_h = (total_items as f32 * (row_h + gap) - gap).max(0.0);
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
                let ht = this.hover_strength(&act);
                fill_round_rect(
                    pm,
                    x,
                    y,
                    w,
                    row_h,
                    12.0 * s,
                    if selected {
                        rgba_a(38, 30, 72, 240)
                    } else if ht > 0.0 {
                        rgba_a(
                            (17.0 + 14.0 * ht) as u8,
                            (15.0 + 11.0 * ht) as u8,
                            (30.0 + 24.0 * ht) as u8,
                            242,
                        )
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
                    } else if ht > 0.0 {
                        rgba_a(148, 128, 240, (190.0 * ht) as u8)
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
                self.active_route(&sn).and_then(|r| r.ping_ms),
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
                let cool_txt = if sn.cooldown_route_ids.contains(&r.id) {
                    " · em espera"
                } else {
                    ""
                };
                let sub = format!("{svr} · {}{cool_txt}", r.key_badge());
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
                    r.ping_ms,
                    sn.settings.selected_route_id == r.id,
                    avoided,
                    HitAction::SelectRoute(r.id.clone()),
                    avoid_pair,
                );
                idx += 1;
            }
        }

        // Interactive scrollbar
        self.draw_scrollbar(
            pm,
            s,
            ScrollTarget::Routes,
            (LOGICAL_W - SIDE_PAD) * s,
            list_top,
            list_h,
            self.scroll_routes,
            self.last_routes_max_scroll,
            total_h,
        );

        // Mask bottom footer background cleanly while preserving the 1px outer frame border
        fill_round_rect(
            pm,
            1.5,
            list_bottom + 2.0 * s,
            (LOGICAL_W * s - 3.0).max(0.0),
            (LOGICAL_H * s - list_bottom - 3.0 * s).max(0.0),
            0.0,
            rgba(BG_BASE),
        );
        if has_avoided {
            draw_line(pm, SIDE_PAD * s, list_bottom + 8.0 * s, (LOGICAL_W - SIDE_PAD) * s, list_bottom + 8.0 * s, 1.0 * s, rgba(DIVIDER));
            self.render_pill_btn(
                pm,
                dl,
                SIDE_PAD * s,
                550.0 * s,
                CONTENT_W * s,
                34.0 * s,
                s,
                "Limpar chaves evitadas",
                HitAction::ClearAvoided,
                false,
            );
        }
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
            dl.text(card_x + 14.0 * s, card_y + 11.0 * s, card_w - 144.0 * s, 20.0 * s, rc_line, [236, 232, 255, 255], 11.0, 600, TextAlign::Left, false, true);
            self.render_pill_btn(pm, dl, card_x + card_w - 120.0 * s, card_y + 9.0 * s, 108.0 * s, 24.0 * s, s, "Abrir RustCord", HitAction::LaunchRustCord, false);

            let ws_line = match &sn.wiresock {
                Some(ws) => format!("WireSock SDK v{}  ·  driver {}", ws.version_string(), if ws.driver_running { "ativo" } else { "parado" }),
                None => "WireSock SDK não instalado".into(),
            };
            let ws_col = if sn.wiresock.is_some() { [152, 238, 198, 255] } else { [255, 166, 166, 255] };
            dl.text(card_x + 14.0 * s, card_y + 39.0 * s, 270.0 * s, 20.0 * s, ws_line, ws_col, 10.6, 500, TextAlign::Left, false, true);
            if sn.wiresock.is_none() && !sn.busy {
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
        let was_at_bottom = self.scroll_logs >= self.last_logs_max_scroll - 2.0 * s;
        self.last_logs_max_scroll = (total_h - inner_h).max(0.0);
        if was_at_bottom {
            self.scroll_logs = self.last_logs_max_scroll;
        } else {
            self.scroll_logs = self.scroll_logs.clamp(0.0, self.last_logs_max_scroll);
        }

        let text_pad_r = if self.last_logs_max_scroll > 0.0 { 10.0 * s } else { 0.0 };
        if let Some(ref sn) = self.snap {
            let start_idx = (self.scroll_logs / line_h).floor() as usize;
            let visible = (inner_h / line_h).ceil() as usize + 1;
            for (offset, line) in sn.logs.iter().skip(start_idx).take(visible).enumerate() {
                let ly = box_y + 7.0 * s + offset as f32 * line_h;
                if ly + line_h > box_y + box_h - 4.0 * s {
                    break;
                }
                let col = match line.level.to_ascii_lowercase().as_str() {
                    "error" => [255, 130, 130, 255],
                    "warn" => [250, 200, 108, 255],
                    _ => [186, 182, 212, 255],
                };
                dl.text(
                    box_x + 10.0 * s,
                    ly,
                    box_w - 20.0 * s - text_pad_r,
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
        self.draw_scrollbar(
            pm,
            s,
            ScrollTarget::Logs,
            box_x + box_w - 4.0 * s,
            box_y + 7.0 * s,
            inner_h,
            self.scroll_logs,
            self.last_logs_max_scroll,
            total_h,
        );

        // Bottom actions
        let foot_y = 548.0 * s;
        let copied = self.is_copied_flash();
        self.render_pill_btn(
            pm,
            dl,
            SIDE_PAD * s,
            foot_y,
            160.0 * s,
            36.0 * s,
            s,
            if copied { "✓ Log copiado!" } else { "Copiar Log" },
            HitAction::CopyLog,
            true,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 172.0) * s,
            foot_y,
            138.0 * s,
            36.0 * s,
            s,
            "Restaurar Rede",
            HitAction::RestoreNetwork,
            false,
        );
        self.render_pill_btn(
            pm,
            dl,
            (SIDE_PAD + 322.0) * s,
            foot_y,
            116.0 * s,
            36.0 * s,
            s,
            "Pasta de logs",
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
        let gen_ht = self.hover_strength(&HitAction::SetTab(SettingsTab::General));
        let upd_ht = self.hover_strength(&HitAction::SetTab(SettingsTab::Updates));
        if is_gen {
            fill_round_rect(
                pm,
                tab_x + 3.0 * s,
                tab_y + 3.0 * s,
                half,
                tab_h - 6.0 * s,
                8.0 * s,
                if gen_ht > 0.0 {
                    rgba_a(144, 120, 255, 238)
                } else {
                    rgba_a(124, 98, 246, 215)
                },
            );
            if gen_ht > 0.0 {
                stroke_round_rect(pm, tab_x + 3.0 * s, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, 1.0 * s, rgba_a(210, 196, 255, (170.0 * gen_ht) as u8));
            }
        } else if gen_ht > 0.0 {
            fill_round_rect(pm, tab_x + 3.0 * s, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, rgba_a(139, 115, 255, (34.0 * gen_ht) as u8));
            stroke_round_rect(pm, tab_x + 3.0 * s, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, 1.0 * s, rgba_a(156, 136, 255, (110.0 * gen_ht) as u8));
        }
        if is_upd {
            fill_round_rect(
                pm,
                tab_x + 3.0 * s + half,
                tab_y + 3.0 * s,
                half,
                tab_h - 6.0 * s,
                8.0 * s,
                if upd_ht > 0.0 {
                    rgba_a(144, 120, 255, 238)
                } else {
                    rgba_a(124, 98, 246, 215)
                },
            );
            if upd_ht > 0.0 {
                stroke_round_rect(pm, tab_x + 3.0 * s + half, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, 1.0 * s, rgba_a(210, 196, 255, (170.0 * upd_ht) as u8));
            }
        } else if upd_ht > 0.0 {
            fill_round_rect(pm, tab_x + 3.0 * s + half, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, rgba_a(139, 115, 255, (34.0 * upd_ht) as u8));
            stroke_round_rect(pm, tab_x + 3.0 * s + half, tab_y + 3.0 * s, half, tab_h - 6.0 * s, 8.0 * s, 1.0 * s, rgba_a(156, 136, 255, (110.0 * upd_ht) as u8));
        }
        dl.text(
            tab_x + 3.0 * s,
            tab_y + 3.0 * s,
            half,
            tab_h - 6.0 * s,
            "Geral",
            if is_gen {
                [255, 255, 255, 255]
            } else if gen_ht > 0.0 {
                [242, 238, 255, 255]
            } else {
                [172, 166, 202, 255]
            },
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
            if is_upd {
                [255, 255, 255, 255]
            } else if upd_ht > 0.0 {
                [242, 238, 255, 255]
            } else {
                [172, 166, 202, 255]
            },
            11.4,
            if is_upd { 600 } else { 500 },
            TextAlign::Center,
            false,
            false,
        );
        if self.has_any_update() {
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
        let total_content_h = 258.0 * s;
        self.last_settings_max_scroll = (total_content_h - view_h).max(0.0);
        self.scroll_settings = self.scroll_settings.clamp(0.0, self.last_settings_max_scroll);

        let Some(sn) = self.snap.clone() else {
            return;
        };
        let cfg = &sn.settings;
        let x = SIDE_PAD * s;
        let w = CONTENT_W * s - if self.last_settings_max_scroll > 0.0 { 10.0 * s } else { 0.0 };
        let y = top - self.scroll_settings;

        // Clean toggle rows card (MTU is now auto-detected via native Win32 PMTU)
        let toggles: [(&str, bool, HitAction); 7] = [
            ("Trocar rota automaticamente se ping alto", cfg.auto_failover_on_instability, HitAction::ToggleAutoFailover),
            ("Manter túnel ligado após encerrar a live", cfg.economy_mode == EconomyMode::Off, HitAction::ToggleForceContinuous),
            ("Priorizar chave exclusiva no Automático", cfg.prefer_exclusive_route, HitAction::TogglePreferExclusive),
            ("Ativar automaticamente ao entrar em chamada/live", cfg.auto_activate_on_block, HitAction::ToggleAutoBlock),
            ("Atalho global", cfg.hotkey_enabled, HitAction::ToggleHotkey),
            ("Fechar minimiza na bandeja", cfg.minimize_to_tray_on_close, HitAction::ToggleMinimizeToTray),
            ("Iniciar com o Windows", cfg.start_with_windows, HitAction::ToggleStartWithWindows),
        ];
        let row_h = 35.0 * s;
        let tcard_h = toggles.len() as f32 * row_h + 8.0 * s;
        if y + tcard_h > top && y < bottom {
            let cy0 = y.max(top);
            let cy1 = (y + tcard_h).min(bottom);
            let tcard_hov = self.hover_action.as_ref().is_some_and(|ha| {
                *ha == HitAction::StartRecordHotkey || toggles.iter().any(|(_, _, a)| a == ha)
            });
            fill_round_rect(pm, x, cy0, w, cy1 - cy0, 14.0 * s, rgba(CARD_BG));
            stroke_round_rect(
                pm,
                x,
                cy0,
                w,
                cy1 - cy0,
                14.0 * s,
                1.0 * s,
                if tcard_hov { rgba_a(98, 82, 168, 255) } else { rgba(CARD_BORDER) },
            );
            let mut drawn_first = false;
            for (idx, (label, on, act)) in toggles.iter().enumerate() {
                let ry = y + 4.0 * s + idx as f32 * row_h;
                if ry < top - 1.0 || ry + row_h > bottom + 1.0 {
                    continue;
                }
                if drawn_first {
                    draw_line(pm, x + 14.0 * s, ry, x + w - 14.0 * s, ry, 1.0 * s, rgba(DIVIDER));
                }
                drawn_first = true;
                let direct_ht = self.hover_strength(act);
                let row_ht = if *act == HitAction::ToggleHotkey {
                    direct_ht.max(self.hover_strength(&HitAction::StartRecordHotkey) * 0.65)
                } else {
                    direct_ht
                };
                let row_prs = self.is_pressed(act);
                if row_ht > 0.0 {
                    fill_round_rect(
                        pm,
                        x + 4.0 * s,
                        ry + 2.0 * s,
                        w - 8.0 * s,
                        row_h - 4.0 * s,
                        9.0 * s,
                        rgba_a(139, 115, 255, ((if row_prs { 44.0 } else { 28.0 }) * row_ht) as u8),
                    );
                    stroke_round_rect(
                        pm,
                        x + 4.0 * s,
                        ry + 2.0 * s,
                        w - 8.0 * s,
                        row_h - 4.0 * s,
                        9.0 * s,
                        1.0 * s,
                        rgba_a(162, 142, 255, (92.0 * row_ht) as u8),
                    );
                    fill_round_rect(
                        pm,
                        x + 6.5 * s,
                        ry + 9.5 * s,
                        2.5 * s,
                        16.0 * s,
                        1.5 * s,
                        rgba_a(174, 156, 255, (230.0 * row_ht) as u8),
                    );
                }
                if *act == HitAction::ToggleHotkey {
                    let kb_label = if self.recording_hotkey {
                        "Pressione teclas…"
                    } else {
                        cfg.hotkey_shortcut.as_str()
                    };
                    let kb_w = if self.recording_hotkey {
                        114.0 * s
                    } else {
                        (cfg.hotkey_shortcut.chars().count() as f32 * 6.2 + 20.0).clamp(64.0, 134.0) * s
                    };
                    let kb_h = 22.0 * s;
                    let kb_x = x + w - 62.0 * s - kb_w;
                    let kb_y = ry + 6.5 * s;
                    let kb_ht = self.hover_strength(&HitAction::StartRecordHotkey);

                    let left_w = (kb_x - (x + 14.0 * s) - 8.0 * s).max(80.0 * s);
                    let (left_text, left_col) = match (self.recording_hotkey, self.hotkey_hint.as_deref()) {
                        (true, Some(hint)) => (hint, [250, 200, 108, 255]),
                        _ if row_ht > 0.0 => (*label, [255, 255, 255, 255]),
                        _ => (*label, [226, 222, 246, 255]),
                    };
                    dl.text(x + 14.0 * s, ry + 7.0 * s, left_w, 21.0 * s, left_text, left_col, 10.6, 400, TextAlign::Left, false, true);

                    if !self.recording_hotkey && kb_ht > 0.0 {
                        stroke_round_rect(
                            pm,
                            kb_x - 1.0 * s,
                            kb_y - 1.0 * s,
                            kb_w + 2.0 * s,
                            kb_h + 2.0 * s,
                            7.0 * s,
                            2.0 * s,
                            rgba_a(139, 115, 255, (64.0 * kb_ht) as u8),
                        );
                    }
                    let (fill_c, stroke_c, stroke_w, txt_c) = if self.recording_hotkey {
                        (rgba_a(54, 40, 112, 245), rgba(ACCENT_LIGHT), 1.3 * s, [242, 236, 255, 255])
                    } else if kb_ht > 0.0 {
                        (rgba_a(48, 40, 86, 255), rgba_a(178, 162, 255, 235), 1.0 * s, [255, 255, 255, 255])
                    } else {
                        (rgba_a(28, 25, 46, 255), rgba_a(66, 58, 98, 220), 1.0 * s, [196, 190, 222, 255])
                    };
                    fill_round_rect(pm, kb_x, kb_y, kb_w, kb_h, 6.0 * s, fill_c);
                    stroke_round_rect(pm, kb_x, kb_y, kb_w, kb_h, 6.0 * s, stroke_w, stroke_c);
                    dl.text(kb_x, kb_y, kb_w, kb_h, kb_label, txt_c, 9.3, 500, TextAlign::Center, false, true);

                    draw_toggle_switch(pm, x + w - 52.0 * s, ry + 7.5 * s, 38.0 * s, 20.0 * s, *on, direct_ht > 0.0);
                    dl.hit(x, ry, w, row_h, act.clone());
                    dl.hit(kb_x, kb_y, kb_w, kb_h, HitAction::StartRecordHotkey);
                } else {
                    dl.text(
                        x + 14.0 * s,
                        ry + 7.0 * s,
                        w - 76.0 * s,
                        21.0 * s,
                        *label,
                        if row_ht > 0.0 { [255, 255, 255, 255] } else { [226, 222, 246, 255] },
                        10.6,
                        400,
                        TextAlign::Left,
                        false,
                        true,
                    );
                    draw_toggle_switch(pm, x + w - 52.0 * s, ry + 7.5 * s, 38.0 * s, 20.0 * s, *on, direct_ht > 0.0);
                    dl.hit(x, ry, w, row_h, act.clone());
                }
            }
        }

        // Interactive scrollbar so users can drag or click the track to view options below
        self.draw_scrollbar(
            pm,
            s,
            ScrollTarget::Settings,
            (LOGICAL_W - SIDE_PAD) * s,
            top,
            view_h,
            self.scroll_settings,
            self.last_settings_max_scroll,
            total_content_h,
        );
    }

    /// Cosmic-glass Updates tab matching the Home aesthetic with layered emblem,
    /// capsule progress bar, animated emerald checkmark, and unified lower glass card.
    fn render_settings_updates(&self, pm: &mut Pixmap, dl: &mut DrawList, s: f32) {
        let cx = LOGICAL_W * 0.5 * s;
        let (done, total, phase) = self.updater.progress.snapshot();
        let show_bar =
            matches!(phase, UpdatePhase::Downloading | UpdatePhase::Applying | UpdatePhase::Done)
                && total > 0;
        let ratio = if matches!(phase, UpdatePhase::Applying | UpdatePhase::Done) {
            1.0
        } else {
            (done as f32 / total.max(1) as f32).clamp(0.0, 1.0)
        };
        let avail = self.updater.available.as_ref();

        // 1. Open cosmic hero emblem (no boxy card, no redundant heading)
        let emblem_cy = 216.0 * s;
        let emblem_r = 37.0 * s;
        let emblem_state = match phase {
            UpdatePhase::Downloading | UpdatePhase::Applying => {
                UpdateEmblemState::Downloading(ratio)
            }
            UpdatePhase::Checking => UpdateEmblemState::Checking,
            _ if self.updater.is_error => UpdateEmblemState::Error,
            _ if avail.is_some() => UpdateEmblemState::Available,
            _ if self.updater.up_to_date => UpdateEmblemState::UpToDate,
            _ => UpdateEmblemState::Idle,
        };
        draw_update_emblem(
            pm,
            cx,
            emblem_cy,
            emblem_r,
            s,
            emblem_state,
            self.started_at.elapsed().as_secs_f32(),
            self.updater.check_anim_start.map(|t| t.elapsed().as_secs_f32()),
        );

        // 2. Centered version pill badge
        let badge_text = if let Some(av) = avail {
            format!("v{CURRENT_VERSION}  →  v{}", av.manifest.version)
        } else {
            format!("v{CURRENT_VERSION}  ·  Windows x64")
        };
        let (badge_fill, badge_border, badge_fg) = match emblem_state {
            UpdateEmblemState::UpToDate => (
                rgba_a(34, 211, 132, 24),
                rgba_a(34, 211, 132, 92),
                [154, 242, 200, 255],
            ),
            UpdateEmblemState::Error => (
                rgba_a(244, 92, 114, 24),
                rgba_a(244, 92, 114, 96),
                [255, 168, 178, 255],
            ),
            UpdateEmblemState::Downloading(_) => (
                rgba_a(118, 178, 255, 24),
                rgba_a(118, 178, 255, 92),
                [190, 224, 255, 255],
            ),
            UpdateEmblemState::Available => (
                rgba_a(156, 126, 255, 34),
                rgba_a(178, 152, 255, 124),
                [226, 216, 255, 255],
            ),
            _ => (
                rgba_a(139, 115, 255, 26),
                rgba_a(139, 115, 255, 86),
                [206, 196, 246, 255],
            ),
        };
        let badge_w = (badge_text.chars().count() as f32 * 6.9 + 28.0).clamp(136.0, 236.0) * s;
        let badge_h = 22.0 * s;
        let badge_x = cx - badge_w * 0.5;
        let badge_y = 272.0 * s;
        fill_round_rect(pm, badge_x, badge_y, badge_w, badge_h, 11.0 * s, badge_fill);
        stroke_round_rect(pm, badge_x, badge_y, badge_w, badge_h, 11.0 * s, 1.0 * s, badge_border);
        dl.text(
            badge_x,
            badge_y + 2.5 * s,
            badge_w,
            17.0 * s,
            badge_text,
            badge_fg,
            10.2,
            600,
            TextAlign::Center,
            false,
            false,
        );

        // 3. Bold hero headline + muted subtitle
        let headline = match phase {
            UpdatePhase::Downloading if total > 0 => {
                let pct = ((done as f64 / total as f64) * 100.0).min(100.0);
                format!("Baixando… {pct:.0}%")
            }
            UpdatePhase::Downloading => "Baixando atualização…".into(),
            UpdatePhase::Applying => "Aplicando atualização…".into(),
            UpdatePhase::Checking => "Verificando…".into(),
            _ if self.updater.is_error => "Falha na verificação".into(),
            _ if let Some(ref a) = avail => {
                format!("Versão v{} disponível", a.manifest.version)
            }
            _ if self.updater.up_to_date => "Tudo atualizado".into(),
            _ => "GoLive RustCord".into(),
        };
        dl.text(
            SIDE_PAD * s,
            302.0 * s,
            CONTENT_W * s,
            28.0 * s,
            headline,
            [255, 255, 255, 255],
            18.5,
            700,
            TextAlign::Center,
            false,
            true,
        );

        let (subtitle, sub_col) = match phase {
            UpdatePhase::Downloading if total > 0 => (
                format!("{} de {}  ·  GitHub Releases", format_bytes(done), format_bytes(total)),
                [172, 188, 224, 255],
            ),
            UpdatePhase::Applying => (
                "Reiniciando automaticamente em instantes…".into(),
                [166, 226, 200, 255],
            ),
            UpdatePhase::Checking => (
                "Consultando GitHub Releases…".into(),
                [176, 168, 214, 255],
            ),
            _ if self.updater.is_error => (
                self.updater.status.clone(),
                [255, 152, 152, 255],
            ),
            _ if let Some(ref a) = avail => {
                let bytes = a.manifest.bytes;
                let txt = if bytes > 0 {
                    format!("{}  ·  Atualização rápida em 1 clique", format_bytes(bytes))
                } else {
                    "Atualização rápida em 1 clique".into()
                };
                (txt, [196, 186, 240, 255])
            }
            _ if self.updater.up_to_date => (
                format!("Você já está na versão mais recente (v{CURRENT_VERSION})"),
                [154, 232, 194, 255],
            ),
            _ => (
                "Verifique se há uma nova versão no GitHub".into(),
                [166, 160, 200, 255],
            ),
        };
        dl.text(
            SIDE_PAD * s,
            333.0 * s,
            CONTENT_W * s,
            20.0 * s,
            subtitle,
            sub_col,
            10.8,
            400,
            TextAlign::Center,
            false,
            true,
        );

        // 4. Inline capsule progress bar during download / apply
        if show_bar {
            let bar_w = 296.0 * s;
            draw_capsule_progress(
                pm,
                cx - bar_w * 0.5,
                360.0 * s,
                bar_w,
                7.5 * s,
                ratio,
                rgba(ACCENT_PURPLE),
                rgba(EMERALD),
            );
        }

        // 5. Lush centered gradient primary CTA pill
        let btn_w = 236.0 * s;
        let btn_h = 42.0 * s;
        let btn_x = cx - btn_w * 0.5;
        let btn_y = if show_bar { 380.0 * s } else { 370.0 * s };
        let is_busy = self.updater.busy()
            || matches!(
                phase,
                UpdatePhase::Checking | UpdatePhase::Downloading | UpdatePhase::Applying
            );
        let btn_label = if matches!(phase, UpdatePhase::Applying) {
            "Aplicando…"
        } else if is_busy {
            "Cancelar"
        } else if avail.is_some() {
            "Atualizar agora"
        } else if self.updater.up_to_date || self.updater.is_error {
            "Verificar novamente"
        } else {
            "Verificar atualizações"
        };
        let primary = !is_busy;
        let is_applying = matches!(phase, UpdatePhase::Applying);
        let btn_ht = if is_applying {
            0.0
        } else {
            self.hover_strength(&HitAction::UpdatePrimary)
        };
        let btn_prs = !is_applying && self.is_pressed(&HitAction::UpdatePrimary);
        draw_gradient_pill_btn(pm, btn_x, btn_y, btn_w, btn_h, s, btn_ht, btn_prs, primary);
        dl.text(
            btn_x + 12.0 * s,
            btn_y + (btn_h - 18.0 * s) * 0.5 - 1.0 * s,
            btn_w - 24.0 * s,
            20.0 * s,
            btn_label,
            if primary {
                [255, 255, 255, 255]
            } else {
                [224, 218, 250, 255]
            },
            12.4,
            600,
            TextAlign::Center,
            false,
            false,
        );
        if !is_applying {
            dl.hit(btn_x, btn_y, btn_w, btn_h, HitAction::UpdatePrimary);
        }

        // 6. Unified lower 2-row glass card (Auto-check + WireSock SDK dependency)
        let card_x = SIDE_PAD * s;
        let card_y = 446.0 * s;
        let card_w = CONTENT_W * s;
        let row_h = 62.0 * s;
        let card_h = row_h * 2.0;

        fill_round_rect(pm, card_x, card_y, card_w, card_h, 16.0 * s, rgba(CARD_BG));
        stroke_round_rect(pm, card_x, card_y, card_w, card_h, 16.0 * s, 1.0 * s, rgba(CARD_BORDER));

        // Row 1: Auto-check updates on launch
        let auto_ht = self.hover_strength(&HitAction::ToggleAutoCheckUpdates);
        if auto_ht > 0.0 {
            fill_round_rect(
                pm,
                card_x + 4.0 * s,
                card_y + 4.0 * s,
                card_w - 8.0 * s,
                row_h - 6.0 * s,
                12.0 * s,
                rgba_a(139, 115, 255, (28.0 * auto_ht) as u8),
            );
            fill_round_rect(
                pm,
                card_x + 4.0 * s,
                card_y + 15.0 * s,
                3.0 * s,
                32.0 * s,
                1.5 * s,
                rgba_a(158, 138, 255, (225.0 * auto_ht) as u8),
            );
        }
        let auto_on = self.snap.as_ref().is_none_or(|sn| sn.settings.auto_check_updates);
        dl.text(
            card_x + 18.0 * s,
            card_y + 12.0 * s,
            card_w - 92.0 * s,
            20.0 * s,
            "Verificar atualizações ao abrir",
            if auto_ht > 0.0 {
                [255, 255, 255, 255]
            } else {
                [238, 234, 255, 255]
            },
            12.0,
            600,
            TextAlign::Left,
            false,
            true,
        );
        dl.text(
            card_x + 18.0 * s,
            card_y + 34.0 * s,
            card_w - 92.0 * s,
            18.0 * s,
            "Checagem automática em segundo plano",
            [148, 142, 180, 255],
            10.0,
            400,
            TextAlign::Left,
            false,
            true,
        );
        draw_toggle_switch(
            pm,
            card_x + card_w - 58.0 * s,
            card_y + 19.5 * s,
            42.0 * s,
            23.0 * s,
            auto_on,
            auto_ht > 0.0,
        );
        dl.hit(card_x, card_y, card_w, row_h, HitAction::ToggleAutoCheckUpdates);

        // Divider between row 1 & row 2
        draw_line(
            pm,
            card_x + 16.0 * s,
            card_y + row_h,
            card_x + card_w - 16.0 * s,
            card_y + row_h,
            1.0 * s,
            rgba(DIVIDER),
        );

        // Row 2: WireSock SDK dependency (1-click install / update)
        let row2_y = card_y + row_h;
        let ws_info = self.snap.as_ref().and_then(|sn| sn.wiresock.as_ref());
        let ws_upd = self.wiresock_update_available();
        let ws_busy_msg = self.snap.as_ref().and_then(|sn| {
            if sn.busy {
                sn.busy_message
                    .as_deref()
                    .filter(|m| m.contains("WireSock"))
            } else {
                None
            }
        });
        let ws_actionable = ws_busy_msg.is_none() && (ws_info.is_none() || ws_upd.is_some());
        let ws_ht = if ws_actionable {
            self.hover_strength(&HitAction::InstallWireSock)
        } else {
            0.0
        };
        if ws_ht > 0.0 {
            fill_round_rect(
                pm,
                card_x + 4.0 * s,
                row2_y + 2.0 * s,
                card_w - 8.0 * s,
                row_h - 6.0 * s,
                12.0 * s,
                rgba_a(139, 115, 255, (28.0 * ws_ht) as u8),
            );
            fill_round_rect(
                pm,
                card_x + 4.0 * s,
                row2_y + 15.0 * s,
                3.0 * s,
                32.0 * s,
                1.5 * s,
                rgba_a(158, 138, 255, (225.0 * ws_ht) as u8),
            );
        }
        let (ws_sub, ws_sub_col) = if let Some(msg) = ws_busy_msg {
            (msg.to_string(), [196, 182, 255, 255])
        } else if let (Some(ws), Some(upd)) = (ws_info, ws_upd) {
            (
                format!("v{} → v{} disponível", ws.version_string(), upd.version_label),
                [206, 192, 255, 255],
            )
        } else if let Some(ws) = ws_info {
            (
                format!("v{} · Dependência atualizada", ws.version_string()),
                [148, 214, 184, 255],
            )
        } else {
            (
                "Não instalado · Clique para instalar".to_string(),
                [255, 188, 132, 255],
            )
        };
        dl.text(
            card_x + 18.0 * s,
            row2_y + 12.0 * s,
            card_w - 118.0 * s,
            20.0 * s,
            "WireSock SDK",
            if ws_ht > 0.0 {
                [255, 255, 255, 255]
            } else {
                [238, 234, 255, 255]
            },
            12.0,
            600,
            TextAlign::Left,
            false,
            true,
        );
        dl.text(
            card_x + 18.0 * s,
            row2_y + 34.0 * s,
            card_w - 118.0 * s,
            18.0 * s,
            ws_sub,
            ws_sub_col,
            10.0,
            400,
            TextAlign::Left,
            false,
            true,
        );
        if ws_actionable {
            let pill_w = 82.0 * s;
            let pill_h = 28.0 * s;
            let pill_x = card_x + card_w - pill_w - 14.0 * s;
            let pill_y = row2_y + (row_h - pill_h) * 0.5;
            let ws_prs = self.is_pressed(&HitAction::InstallWireSock);
            draw_gradient_pill_btn(pm, pill_x, pill_y, pill_w, pill_h, s, ws_ht, ws_prs, true);
            dl.text(
                pill_x,
                pill_y + 1.0 * s,
                pill_w,
                pill_h - 2.0 * s,
                if ws_info.is_none() { "Instalar" } else { "Atualizar" },
                [255, 255, 255, 255],
                10.2,
                600,
                TextAlign::Center,
                false,
                false,
            );
            dl.hit(card_x, row2_y, card_w, row_h, HitAction::InstallWireSock);
        } else if ws_busy_msg.is_none() && ws_info.is_some() {
            let pill_w = 72.0 * s;
            let pill_h = 24.0 * s;
            let pill_x = card_x + card_w - pill_w - 14.0 * s;
            let pill_y = row2_y + (row_h - pill_h) * 0.5;
            fill_round_rect(pm, pill_x, pill_y, pill_w, pill_h, 12.0 * s, rgba_a(34, 211, 132, 24));
            stroke_round_rect(pm, pill_x, pill_y, pill_w, pill_h, 12.0 * s, 1.0 * s, rgba_a(34, 211, 132, 92));
            fill_circle(pm, pill_x + 12.5 * s, pill_y + pill_h * 0.5, 2.8 * s, rgba(EMERALD));
            dl.text(
                pill_x + 19.0 * s,
                pill_y + 1.0 * s,
                pill_w - 25.0 * s,
                pill_h - 2.0 * s,
                "Em dia",
                [154, 242, 200, 255],
                9.6,
                600,
                TextAlign::Center,
                false,
                false,
            );
        }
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
        "settings_hotkey" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::General;
            state.scroll_settings = 200.0;
        }
        "settings_recording" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::General;
            state.scroll_settings = 200.0;
            state.recording_hotkey = true;
            state.hotkey_hint = Some("Use Ctrl, Alt ou F1–F12".into());
        }
        "settings_hover_btn" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::General;
            state.hover_action = Some(HitAction::StartRecordHotkey);
            state.ui_hover_t = 1.0;
        }
        "settings_hover_row" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::General;
            state.scroll_settings = 200.0;
            state.hover_action = Some(HitAction::ToggleForceContinuous);
            state.ui_hover_t = 1.0;
        }
        "home_standby" => {
            state.view = View::Home;
            if let Some(ref mut sn) = state.snap {
                sn.status = TunnelStatus::EconomyReleased {
                    reason: "Standby adaptativo".into(),
                };
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wgbooster.dll").to_path_buf(),
                    exe_version: (3, 10, 1, 0),
                    booster_version: (3, 10, 1, 0),
                    driver_running: true,
                    driver_name: Some("ndiswgc".into()),
                });
            }
        }
        "diagnostics_scroll" => {
            state.view = View::Diagnostics;
            if let Some(ref mut sn) = state.snap {
                for i in 0..32 {
                    sn.logs.push(crate::ipc::UiLogLine {
                        level: if i % 7 == 0 { "WARN" } else { "INFO" }.into(),
                        compact_text: format!("03:00:{:02} [INFO] Evento de diagnóstico #{i} — ping ok 32ms", i % 60),
                    });
                }
            }
        }
        "updates" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
            state.updater.up_to_date = true;
            state.updater.status = format!("Você está na versão mais recente (v{CURRENT_VERSION}).");
            if let Some(ref mut sn) = state.snap {
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wgbooster.dll").to_path_buf(),
                    exe_version: (3, 10, 1, 0),
                    booster_version: (3, 10, 1, 0),
                    driver_running: true,
                    driver_name: Some("ndiswgc".into()),
                });
            }
        }
        "updates_ws_avail" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
            state.updater.up_to_date = true;
            state.updater.status = format!("Você está na versão mais recente (v{CURRENT_VERSION}).");
            state.updater.wiresock_latest = Some(crate::wiresock::WireSockReleaseInfo::fallback());
            if let Some(ref mut sn) = state.snap {
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wgbooster.dll").to_path_buf(),
                    exe_version: (3, 8, 2, 1),
                    booster_version: (3, 8, 2, 1),
                    driver_running: true,
                    driver_name: Some("ndiswgc".into()),
                });
            }
        }
        "updates_idle" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
        }
        "updates_avail" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
            state.updater.available = Some(updater::AvailableUpdate {
                manifest: updater::UpdateManifest {
                    schema_version: 1,
                    version: "0.2.0".into(),
                    platform: "windows-x64".into(),
                    exe_url: String::new(),
                    sha256: String::new(),
                    bytes: 2_516_582,
                    published_at: String::new(),
                    notes: String::new(),
                },
            });
            state.updater.status = "Nova versão disponível.".into();
        }
        "updates_dl" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
            state.updater.available = Some(updater::AvailableUpdate {
                manifest: updater::UpdateManifest {
                    schema_version: 1,
                    version: "0.2.0".into(),
                    platform: "windows-x64".into(),
                    exe_url: String::new(),
                    sha256: String::new(),
                    bytes: 2_516_582,
                    published_at: String::new(),
                    notes: String::new(),
                },
            });
            state.updater.progress.total.store(2_516_582, std::sync::atomic::Ordering::Relaxed);
            state.updater.progress.downloaded.store(1_610_612, std::sync::atomic::Ordering::Relaxed);
            state.updater.progress.phase.store(UpdatePhase::Downloading as u8, std::sync::atomic::Ordering::Relaxed);
        }
        "updates_err" => {
            state.view = View::Settings;
            state.settings_tab = SettingsTab::Updates;
            state.updater.is_error = true;
            state.updater.status = "Sem conexão com o GitHub.".into();
        }
        "home_no_rc" => {
            state.view = View::Home;
            if let Some(ref mut sn) = state.snap {
                sn.rustcord = None;
                sn.rustcord_pids.clear();
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wgbooster.dll").to_path_buf(),
                    exe_version: (3, 10, 1, 0),
                    booster_version: (3, 10, 1, 0),
                    driver_running: true,
                    driver_name: Some("ndiswgc".into()),
                });
            }
        }
        "home_cancelling" => {
            state.view = View::Home;
            if let Some(ref mut sn) = state.snap {
                sn.status = TunnelStatus::Connecting;
                sn.busy = true;
                sn.busy_message = Some("Cancelando…".into());
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wgbooster.dll").to_path_buf(),
                    exe_version: (3, 10, 1, 0),
                    booster_version: (3, 10, 1, 0),
                    driver_running: true,
                    driver_name: Some("ndiswgc".into()),
                });
            }
        }
        "home_hover_close" => {
            state.view = View::Home;
            state.hover_action = Some(HitAction::WinClose);
            if let Some(ref mut sn) = state.snap {
                sn.status = TunnelStatus::Error("WireSock não encontrado".into());
            }
        }
        _ => {
            state.view = View::Home;
            if let Some(ref mut sn) = state.snap {
                sn.wiresock = Some(crate::wiresock::WireSockSdkInfo {
                    executable: Path::new("wiresock-client.exe").to_path_buf(),
                    booster: Path::new("wgbooster.dll").to_path_buf(),
                    exe_version: (3, 10, 1, 0),
                    booster_version: (3, 10, 1, 0),
                    driver_running: true,
                    driver_name: Some("ndiswgc".into()),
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
const TIMER_UPDATER: usize = 2;
#[cfg(windows)]
const TIMER_COPY_CLEAR: usize = 3;
#[cfg(windows)]
const WM_MOUSELEAVE: u32 = 0x02A3;
#[cfg(windows)]
const VK_ESCAPE: usize = 0x1B;
#[cfg(windows)]
const VK_RETURN: usize = 0x0D;
#[cfg(windows)]
const VK_SPACE: usize = 0x20;

#[cfg(windows)]
struct GdiRenderCache {
    px_w: u32,
    px_h: u32,
    pixmap: Option<Pixmap>,
    backdrop: Option<Pixmap>,
    backdrop_key: Option<(u32, u32, View, OrbVisualState, u32)>,
    mem_dc: windows_sys::Win32::Graphics::Gdi::HDC,
    hbm: windows_sys::Win32::Graphics::Gdi::HBITMAP,
    old_obj: windows_sys::Win32::Graphics::Gdi::HGDIOBJ,
    bits: *mut u8,
    fonts: HashMap<(i32, i32, bool), windows_sys::Win32::Graphics::Gdi::HFONT>,
}

#[cfg(windows)]
impl Default for GdiRenderCache {
    fn default() -> Self {
        Self {
            px_w: 0,
            px_h: 0,
            pixmap: None,
            backdrop: None,
            backdrop_key: None,
            mem_dc: std::ptr::null_mut(),
            hbm: std::ptr::null_mut(),
            old_obj: std::ptr::null_mut(),
            bits: std::ptr::null_mut(),
            fonts: HashMap::new(),
        }
    }
}

#[cfg(windows)]
impl GdiRenderCache {
    fn release_dib(&mut self) {
        use windows_sys::Win32::Graphics::Gdi::{DeleteDC, DeleteObject, SelectObject};
        unsafe {
            if !self.mem_dc.is_null() && !self.old_obj.is_null() {
                SelectObject(self.mem_dc, self.old_obj);
                self.old_obj = std::ptr::null_mut();
            }
            if !self.hbm.is_null() {
                DeleteObject(self.hbm as _);
                self.hbm = std::ptr::null_mut();
            }
            if !self.mem_dc.is_null() {
                DeleteDC(self.mem_dc);
                self.mem_dc = std::ptr::null_mut();
            }
        }
        self.bits = std::ptr::null_mut();
        self.px_w = 0;
        self.px_h = 0;
    }

    fn ensure_surface(
        &mut self,
        ref_dc: windows_sys::Win32::Graphics::Gdi::HDC,
        px_w: u32,
        px_h: u32,
    ) -> bool {
        use std::ptr::null_mut;
        use windows_sys::Win32::Graphics::Gdi::{
            CreateCompatibleDC, CreateDIBSection, SelectObject, BITMAPINFO, BITMAPINFOHEADER,
            BI_RGB, DIB_RGB_COLORS,
        };
        let w = px_w.max(1);
        let h = px_h.max(1);
        if self.px_w == w && self.px_h == h && !self.mem_dc.is_null() && !self.bits.is_null() && self.pixmap.is_some() {
            return true;
        }
        self.release_dib();
        self.pixmap = Pixmap::new(w, h);
        if self.pixmap.is_none() {
            return false;
        }
        let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w as i32;
        bmi.bmiHeader.biHeight = -(h as i32); // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bits: *mut std::ffi::c_void = null_mut();
        let mem_dc = unsafe { CreateCompatibleDC(ref_dc) };
        let hbm = unsafe { CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
        if hbm.is_null() || bits.is_null() {
            unsafe {
                if !hbm.is_null() {
                    windows_sys::Win32::Graphics::Gdi::DeleteObject(hbm as _);
                }
                if !mem_dc.is_null() {
                    windows_sys::Win32::Graphics::Gdi::DeleteDC(mem_dc);
                }
            }
            return false;
        }
        let old = unsafe { SelectObject(mem_dc, hbm as _) };
        self.mem_dc = mem_dc;
        self.hbm = hbm;
        self.old_obj = old;
        self.bits = bits as *mut u8;
        self.px_w = w;
        self.px_h = h;
        true
    }

    fn ensure_backdrop_ready(&mut self, px_w: u32, px_h: u32, view: View, orb_state: OrbVisualState, dpi: u32) -> bool {
        // Cache ONLY the static radial cosmic gradient (no wave ribbons baked in),
        // so animated Home waves glide over a fast memcpy backdrop (~1 ms/frame!).
        let bg_state = if view == View::Home {
            orb_state
        } else {
            OrbVisualState::Idle
        };
        let key = (px_w, px_h, view, bg_state, dpi);
        if self.backdrop_key != Some(key) || self.backdrop.is_none() {
            let Some(mut bp) = Pixmap::new(px_w.max(1), px_h.max(1)) else {
                return false;
            };
            let s = (dpi as f32 / 96.0).max(1.0);
            let orb_cy = HOME_ORB_CY * s;
            draw_cosmic_background(
                &mut bp,
                px_w as f32,
                px_h as f32,
                LOGICAL_W * 0.5 * s,
                if view == View::Home { orb_cy } else { 40.0 * s },
                bg_state,
            );
            self.backdrop = Some(bp);
            self.backdrop_key = Some(key);
        }
        true
    }

    fn get_or_create_font(&mut self, px_h: i32, weight: i32, mono: bool) -> windows_sys::Win32::Graphics::Gdi::HFONT {
        use windows_sys::Win32::Graphics::Gdi::{
            CreateFontW, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH,
            FF_DONTCARE, OUT_DEFAULT_PRECIS,
        };
        let key = (px_h, weight, mono);
        if let Some(&f) = self.fonts.get(&key) {
            return f;
        }
        let face = if mono {
            win32::wide("Consolas")
        } else {
            win32::wide("Segoe UI")
        };
        let f = unsafe {
            CreateFontW(
                px_h,
                0,
                0,
                0,
                weight,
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
        if !f.is_null() {
            self.fonts.insert(key, f);
        }
        f
    }
}

#[cfg(windows)]
impl Drop for GdiRenderCache {
    fn drop(&mut self) {
        use windows_sys::Win32::Graphics::Gdi::DeleteObject;
        self.release_dib();
        for (_, f) in self.fonts.drain() {
            if !f.is_null() {
                unsafe {
                    DeleteObject(f as _);
                }
            }
        }
    }
}

#[cfg(windows)]
fn draw_texts_gdi_cached(
    cache: &mut GdiRenderCache,
    dl: &DrawList,
    s: f32,
) {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{
        DrawTextW, SelectObject, SetBkMode, SetTextColor, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT,
        DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, TRANSPARENT,
    };

    let hdc = cache.mem_dc;
    unsafe {
        SetBkMode(hdc, TRANSPARENT as i32);
    }

    let mut wide_buf: Vec<u16> = Vec::with_capacity(128);
    let mut current_font: windows_sys::Win32::Graphics::Gdi::HFONT = std::ptr::null_mut();
    let mut saved_font: windows_sys::Win32::Graphics::Gdi::HGDIOBJ = std::ptr::null_mut();

    for cmd in &dl.cmds {
        let text = &dl.texts[cmd.text_idx];
        wide_buf.clear();
        wide_buf.extend(text.encode_utf16());
        wide_buf.push(0);
        let px_h = -((cmd.size_pt * s * 96.0 / 72.0).round() as i32);
        let font = cache.get_or_create_font(px_h, cmd.weight, cmd.mono);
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
            if font != current_font {
                let prev = SelectObject(hdc, font as _);
                if saved_font.is_null() {
                    saved_font = prev;
                }
                current_font = font;
            }
            SetTextColor(hdc, colorref);
            DrawTextW(hdc, wide_buf.as_ptr(), -1, &mut rect, flags);
        }
    }
    if !saved_font.is_null() {
        unsafe {
            SelectObject(hdc, saved_font);
        }
    }
}

#[cfg(windows)]
fn render_state_cached(
    ref_dc: windows_sys::Win32::Graphics::Gdi::HDC,
    state: &mut AppState,
    px_w: u32,
    px_h: u32,
) -> bool {
    let mut cache = std::mem::take(&mut state.render_cache);
    let ok = cache.ensure_surface(ref_dc, px_w, px_h);
    if !ok {
        state.render_cache = cache;
        return false;
    }

    let view = state.view;
    let orb_state = state.orb_state();
    let dpi = state.dpi;
    let s = state.scale();
    let dl = {
        let (w, h) = (cache.px_w, cache.px_h);
        let has_bg = cache.ensure_backdrop_ready(w, h, view, orb_state, dpi);
        let cached_bg = if has_bg {
            cache.backdrop.as_ref().map(|p| p.data())
        } else {
            None
        };
        let pm = cache.pixmap.as_mut().unwrap();
        state.render_into(pm, w, h, cached_bg)
    };
    let slice = unsafe {
        std::slice::from_raw_parts_mut(cache.bits, (cache.px_w * cache.px_h * 4) as usize)
    };
    blit_rgba_to_bgra(cache.pixmap.as_ref().unwrap().data(), slice);
    draw_texts_gdi_cached(&mut cache, &dl, s);
    state.render_cache = cache;
    true
}

#[cfg(windows)]
fn render_state_to_bmp(state: &mut AppState, px_w: u32, px_h: u32, out_path: &str) -> Result<(), String> {
    use windows_sys::Win32::Graphics::Gdi::{GetDC, ReleaseDC};
    let screen_dc = unsafe { GetDC(std::ptr::null_mut()) };
    let ok = render_state_cached(screen_dc, state, px_w, px_h);
    unsafe { ReleaseDC(std::ptr::null_mut(), screen_dc) };
    if !ok {
        return Err("Falha ao criar DIBSection".into());
    }
    let pixels = unsafe {
        std::slice::from_raw_parts(state.render_cache.bits, (px_w * px_h * 4) as usize)
    };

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
    std::fs::write(out_path, bmp).map_err(|e| format!("Falha ao gravar BMP: {e}"))
}

#[cfg(windows)]
fn sync_timers(state: &mut AppState) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{KillTimer, SetTimer};
    let desired = state.desired_anim_interval_ms();
    if desired != state.anim_timer_interval_ms {
        if desired == 0 {
            unsafe { KillTimer(state.hwnd as _, TIMER_ANIM) };
        } else {
            unsafe { SetTimer(state.hwnd as _, TIMER_ANIM, desired, None) };
        }
        state.anim_timer_interval_ms = desired;
    }

    let need_upd = state.updater.busy();
    if need_upd && !state.updater_timer_active {
        unsafe { SetTimer(state.hwnd as _, TIMER_UPDATER, 120, None) };
        state.updater_timer_active = true;
    } else if !need_upd && state.updater_timer_active {
        unsafe { KillTimer(state.hwnd as _, TIMER_UPDATER) };
        state.updater_timer_active = false;
    }

    if let Some(until) = state.copied_until {
        if !state.copy_clear_timer_active || state.copy_clear_reset_pending {
            let ms = until
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(50, 5000) as u32;
            unsafe {
                if state.copy_clear_timer_active {
                    KillTimer(state.hwnd as _, TIMER_COPY_CLEAR);
                }
                SetTimer(state.hwnd as _, TIMER_COPY_CLEAR, ms, None);
            }
            state.copy_clear_timer_active = true;
            state.copy_clear_reset_pending = false;
        }
    } else if state.copy_clear_timer_active {
        unsafe { KillTimer(state.hwnd as _, TIMER_COPY_CLEAR) };
        state.copy_clear_timer_active = false;
        state.copy_clear_reset_pending = false;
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
    win32::enable_dark_mode_app();

    let post_update = std::env::var(crate::tray_host::POST_UPDATE_ENV).as_deref() == Ok("1");

    let cls = win32::wide("GoLiveRustCord_MainWin");
    let title = win32::wide(crate::APP_WINDOW_TITLE);
    let hinst = unsafe { GetModuleHandleW(null()) };

    // Load embedded multi-size GoLive icon (resource ID 1 from app.rc)
    let icon_big = unsafe {
        LoadImageW(hinst, std::ptr::dangling::<u16>(), IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR)
    };
    let icon_sm = unsafe {
        LoadImageW(hinst, std::ptr::dangling::<u16>(), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR)
    };

    let dark_brush = unsafe { windows_sys::Win32::Graphics::Gdi::CreateSolidBrush(0x0011_0708) };
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(main_wnd_proc),
        hInstance: hinst,
        hIcon: icon_big as _,
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        hbrBackground: dark_brush,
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
    win32::allow_dark_mode_for_window(hwnd as isize);

    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let s = dpi as f32 / 96.0;
    let win_w = (LOGICAL_W * s).round() as i32;
    let win_h = (LOGICAL_H * s).round() as i32;
    // Clamp spawn position inside work area so title bar is never off-screen on 1366x768 @ 125-150% DPI!
    let mut work = windows_sys::Win32::Foundation::RECT {
        left: 0,
        top: 0,
        right: screen_w,
        bottom: screen_h,
    };
    unsafe {
        let _ = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            (&mut work as *mut windows_sys::Win32::Foundation::RECT).cast(),
            0,
        );
    }
    let work_w = (work.right - work.left).max(1);
    let work_h = (work.bottom - work.top).max(1);
    let pos_x = (work.left + (work_w - win_w) / 2).max(work.left);
    let pos_y = (work.top + (work_h - win_h) / 2).max(work.top);
    unsafe {
        SetWindowPos(
            hwnd,
            null_mut(),
            pos_x,
            pos_y,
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
        let corner_pref: u32 = 2; // DWMWCP_ROUND
        let _ = DwmSetWindowAttribute(
            hwnd,
            33,
            (&corner_pref as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let border_color: u32 = 0x0048262C; // BGR for #2C2648
        let _ = DwmSetWindowAttribute(
            hwnd,
            34,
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
    sync_timers(&mut state);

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
fn run_deferred_effect(effect: DeferredUiEffect) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyWindow, ShowWindow, SW_MINIMIZE};
    match effect {
        DeferredUiEffect::None => {}
        DeferredUiEffect::Minimize(hwnd) => unsafe {
            ShowWindow(hwnd as _, SW_MINIMIZE);
        },
        DeferredUiEffect::Destroy(hwnd) => unsafe {
            DestroyWindow(hwnd as _);
        },
        DeferredUiEffect::PickImportConf(hwnd) => {
            if let Some(path) = win32::pick_file_dialog(
                hwnd,
                "Importar configuração WireGuard (.conf)",
                &[
                    ("Configuração WireGuard (*.conf)", "*.conf"),
                    ("Todos os arquivos", "*.*"),
                ],
            ) {
                APP_STATE.with(|slot| {
                    if let Some(ref state) = *slot.borrow() {
                        state.send(UiCommand::ImportConf(path.to_string_lossy().to_string()));
                    }
                });
            }
        }
        DeferredUiEffect::PickRustCordExe(hwnd) => {
            if let Some(path) = win32::pick_file_dialog(
                hwnd,
                "Selecionar rustcord.exe",
                &[("Executável (*.exe)", "*.exe"), ("Todos os arquivos", "*.*")],
            ) {
                APP_STATE.with(|slot| {
                    if let Some(ref mut state) = *slot.borrow_mut() {
                        let path_str = path.to_string_lossy().to_string();
                        if crate::discovery::validate_rustcord_path(&path_str).is_none() {
                            if let Some(ref mut sn) = state.snap {
                                sn.last_notice = Some((
                                    "Selecione exatamente o arquivo rustcord.exe.".into(),
                                    true,
                                ));
                            }
                            return;
                        }
                        let cfg_opt = state.snap.as_mut().map(|s| {
                            s.settings.manual_rustcord_path = Some(path_str);
                            s.settings.clone()
                        });
                        if let Some(cfg) = cfg_opt {
                            state.send(UiCommand::UpdateSettings(cfg));
                            state.send(UiCommand::RefreshEnvironment);
                        }
                    }
                });
            }
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn main_wnd_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, BitBlt, EndPaint, InvalidateRect, ScreenToClient, PAINTSTRUCT, SRCCOPY,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
        VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN, VK_SHIFT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    match msg {
        WM_ERASEBKGND => 1,
        WM_CLOSE => {
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    let min_to_tray = state
                        .snap
                        .as_ref()
                        .map(|s| s.settings.minimize_to_tray_on_close)
                        .unwrap_or(true);
                    if !min_to_tray && !state.shutting_down {
                        state.shutting_down = true;
                        state.send(UiCommand::Shutdown);
                    }
                }
            });
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            let mut rc: RECT = unsafe { std::mem::zeroed() };
            unsafe { GetClientRect(hwnd, &mut rc) };
            let px_w = (rc.right - rc.left).max(1) as u32;
            let px_h = (rc.bottom - rc.top).max(1) as u32;

            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if render_state_cached(hdc, state, px_w, px_h) {
                        unsafe {
                            BitBlt(
                                hdc,
                                0,
                                0,
                                px_w as i32,
                                px_h as i32,
                                state.render_cache.mem_dc,
                                0,
                                0,
                                SRCCOPY,
                            );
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
                if let Ok(guard) = slot.try_borrow() {
                    if let Some(ref state) = *guard {
                        let s = state.scale();
                        let fy = pt.y as f32;
                        let fx = pt.x as f32;
                        if fy >= 0.0 && fy <= HEADER_H * s {
                            return !state.hits.iter().any(|h| h.contains(fx, fy));
                        }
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
                    if let Some(drag) = state.scroll_drag {
                        if let Some(sb) = state.scrollbar {
                            if sb.target == drag.target {
                                let travel = (sb.track_h - sb.thumb_h).max(1.0);
                                let new_thumb_y = (y - drag.grab_offset_y)
                                    .clamp(sb.track_y, sb.track_y + travel);
                                need_repaint =
                                    state.apply_scroll_from_thumb_y(sb, drag.target, new_thumb_y);
                            }
                        }
                        return;
                    }
                    let over_sb = state.scrollbar.is_some_and(|sb| sb.contains(x, y));
                    if over_sb != state.scrollbar_hover {
                        state.scrollbar_hover = over_sb;
                        need_repaint = true;
                    }
                    let next = if over_sb {
                        None
                    } else {
                        state
                            .hits
                            .iter()
                            .rev()
                            .find(|h| h.contains(x, y))
                            .map(|h| h.action.clone())
                    };
                    if next != state.hover_action {
                        state.ui_hover_t = if next.is_some() { 0.35 } else { 0.0 };
                        state.hover_action = next;
                        state.last_frame_at = Instant::now();
                        sync_timers(state);
                        need_repaint = true;
                    }
                }
            });
            if need_repaint {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_NCMOUSEMOVE => {
            let mut need_repaint = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if state.hover_action.is_some() {
                        state.hover_action = None;
                        state.ui_hover_t = 0.0;
                        state.last_frame_at = Instant::now();
                        sync_timers(state);
                        need_repaint = true;
                    }
                }
            });
            if need_repaint {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_MOUSELEAVE => {
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    state.tracking_leave = false;
                    state.hover_action = None;
                    state.ui_hover_t = 0.0;
                    if state.scroll_drag.is_none() {
                        state.scrollbar_hover = false;
                    }
                    state.last_frame_at = Instant::now();
                    sync_timers(state);
                }
            });
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_ACTIVATE => {
            let active = (wparam & 0xFFFF) != WA_INACTIVE as usize;
            let mut changed = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if state.is_focused != active {
                        state.is_focused = active;
                        if !active {
                            state.stop_recording_hotkey();
                            state.hover_action = None;
                            state.ui_hover_t = 0.0;
                        }
                        state.last_frame_at = Instant::now();
                        sync_timers(state);
                        changed = true;
                    }
                }
            });
            if changed {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_SIZE => {
            let minimized = wparam == SIZE_MINIMIZED as usize;
            let mut entered_min = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    entered_min = minimized && !state.is_minimized;
                    state.is_minimized = minimized;
                    if !minimized {
                        state.last_frame_at = Instant::now();
                    }
                    sync_timers(state);
                }
            });
            if entered_min {
                win32::trim_working_set();
            }
            0
        }
        WM_CAPTURECHANGED => {
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    state.pressed_action = None;
                    state.scroll_drag = None;
                }
            });
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as f32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as f32;
            let mut captured = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if let Some(sb) = state.scrollbar {
                        if sb.contains(x, y) {
                            state.stop_recording_hotkey();
                            let on_thumb = y >= sb.thumb_y && y <= sb.thumb_y + sb.thumb_h;
                            let grab_offset_y = if on_thumb {
                                y - sb.thumb_y
                            } else {
                                let half = sb.thumb_h * 0.5;
                                let travel = (sb.track_h - sb.thumb_h).max(1.0);
                                let new_thumb_y = (y - half).clamp(sb.track_y, sb.track_y + travel);
                                state.apply_scroll_from_thumb_y(sb, sb.target, new_thumb_y);
                                half
                            };
                            state.scroll_drag = Some(ScrollDrag {
                                target: sb.target,
                                grab_offset_y,
                            });
                            state.pressed_action = None;
                            state.scrollbar_hover = true;
                            captured = true;
                            return;
                        }
                    }
                    let hit = state
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.contains(x, y))
                        .map(|h| h.action.clone());
                    if state.recording_hotkey && hit.as_ref() != Some(&HitAction::StartRecordHotkey) {
                        state.stop_recording_hotkey();
                    }
                    captured = hit.is_some();
                    state.pressed_action = hit;
                }
            });
            if captured {
                unsafe { SetCapture(hwnd) };
            }
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            0
        }
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as f32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as f32;
            // Read and take drag / pressed_action BEFORE ReleaseCapture(), because ReleaseCapture()
            // synchronously fires WM_CAPTURECHANGED which clears both!
            let was_dragging = APP_STATE.with(|slot| {
                slot.borrow_mut()
                    .as_mut()
                    .is_some_and(|st| st.scroll_drag.take().is_some())
            });
            if was_dragging {
                unsafe { ReleaseCapture() };
                if unsafe { IsWindow(hwnd) } != 0 {
                    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
                }
                return 0;
            }
            let (to_run, had_pressed) = APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    let hit = state
                        .hits
                        .iter()
                        .rev()
                        .find(|h| h.contains(x, y))
                        .map(|h| h.action.clone());
                    let pressed = state.pressed_action.take();
                    let had = pressed.is_some();
                    let act = match (hit, pressed) {
                        (Some(h), Some(p)) if h == p => Some(h),
                        _ => None,
                    };
                    (act, had)
                } else {
                    (None, false)
                }
            });
            if had_pressed {
                unsafe { ReleaseCapture() };
            }
            let mut effect = DeferredUiEffect::None;
            if let Some(act) = to_run {
                APP_STATE.with(|slot| {
                    if let Some(ref mut state) = *slot.borrow_mut() {
                        effect = state.handle_action(act);
                        sync_timers(state);
                    }
                });
            }
            run_deferred_effect(effect);
            if unsafe { IsWindow(hwnd) } != 0 {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            let vk = wparam as u32;
            let mut handled = false;
            let mut changed = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if state.recording_hotkey {
                        handled = true;
                        if vk == VK_ESCAPE as u32 {
                            state.stop_recording_hotkey();
                            changed = true;
                        } else if !crate::hotkey::is_modifier_vk(vk) {
                            let ctrl = unsafe { GetKeyState(VK_CONTROL as i32) < 0 };
                            let alt = unsafe { GetKeyState(VK_MENU as i32) < 0 };
                            let shift = unsafe { GetKeyState(VK_SHIFT as i32) < 0 };
                            let win = unsafe {
                                GetKeyState(VK_LWIN as i32) < 0 || GetKeyState(VK_RWIN as i32) < 0
                            };
                            match crate::hotkey::from_vk_and_modifiers(vk, ctrl, alt, shift, win) {
                                Ok(shortcut) => {
                                    state.mutate_settings(|c| {
                                        c.hotkey_shortcut = shortcut;
                                        c.hotkey_enabled = true;
                                    });
                                    state.stop_recording_hotkey();
                                }
                                Err(hint) => {
                                    state.hotkey_hint = Some(hint.to_string());
                                }
                            }
                            changed = true;
                        }
                        return;
                    }
                    if msg == WM_KEYDOWN {
                        match wparam {
                            VK_ESCAPE if state.view != View::Home => {
                                state.clear_scroll_state();
                                state.view = View::Home;
                                sync_timers(state);
                                changed = true;
                                handled = true;
                            }
                            VK_SPACE | VK_RETURN if state.view == View::Home => {
                                let _ = state.handle_action(HitAction::ToggleTunnel);
                                sync_timers(state);
                                changed = true;
                                handled = true;
                            }
                            _ => {}
                        }
                    }
                }
            });
            if changed {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            if handled || msg == WM_KEYDOWN {
                0
            } else {
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
        WM_KILLFOCUS => {
            let mut changed = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if state.recording_hotkey {
                        state.stop_recording_hotkey();
                        changed = true;
                    }
                }
            });
            if changed {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_XBUTTONUP => {
            let xbtn = (wparam >> 16) & 0xFFFF;
            if xbtn == 1 {
                let mut changed = false;
                APP_STATE.with(|slot| {
                    if let Some(ref mut state) = *slot.borrow_mut() {
                        if state.view != View::Home {
                            state.stop_recording_hotkey();
                            state.clear_scroll_state();
                            state.view = View::Home;
                            sync_timers(state);
                            changed = true;
                        }
                    }
                });
                if changed {
                    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
                }
                return 1;
            }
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
            if (lparam & 0xFFFF) as u32 != HTCLIENT {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            static CUR_ARROW: std::sync::OnceLock<isize> = std::sync::OnceLock::new();
            static CUR_HAND: std::sync::OnceLock<isize> = std::sync::OnceLock::new();
            let over_btn = APP_STATE.with(|slot| {
                slot.try_borrow().ok().is_some_and(|g| {
                    g.as_ref().is_some_and(|st| {
                        st.hover_action.is_some() || st.scrollbar_hover || st.scroll_drag.is_some()
                    })
                })
            });
            let hcur = if over_btn {
                *CUR_HAND.get_or_init(|| unsafe { LoadCursorW(std::ptr::null_mut(), IDC_HAND) as isize })
            } else {
                *CUR_ARROW.get_or_init(|| unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) as isize })
            };
            unsafe {
                SetCursor(hcur as _);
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
                            let next_orb = state.orb_state();
                            if next_orb != state.last_orb_state {
                                state.last_orb_state = next_orb;
                                state.ripple_start = Some(Instant::now());
                            }
                            state.maybe_auto_check_update();
                            sync_timers(state);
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
            let iconic = unsafe { IsIconic(hwnd) != 0 };
            let mut should_paint = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    if iconic {
                        state.is_minimized = true;
                    } else {
                        state.advance_animations();
                        should_paint = true;
                    }
                    sync_timers(state);
                }
            });
            if should_paint {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_TIMER if wparam == TIMER_UPDATER => {
            let mut restart = false;
            let mut need_repaint = false;
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    let (upd_changed, need_restart) = state.updater.poll();
                    if upd_changed && !need_restart && !state.updater.is_error && !state.updater.busy() {
                        // Persist last_update_check_utc ONLY after a check actually succeeds!
                        let now_rfc = Utc::now().to_rfc3339();
                        state.mutate_settings(|c| c.last_update_check_utc = Some(now_rfc));
                    }
                    let (dl, _tot, ph) = state.updater.progress.snapshot();
                    let sig = (dl, ph as u8);
                    if sig != state.last_updater_sig {
                        state.last_updater_sig = sig;
                        need_repaint = true;
                    }
                    if upd_changed {
                        need_repaint = true;
                    }
                    if need_restart {
                        restart = true;
                        state.shutting_down = true;
                        state.send(UiCommand::UpdateRestart);
                    }
                    sync_timers(state);
                }
            });
            if restart {
                unsafe { DestroyWindow(hwnd) };
            } else if need_repaint {
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
            }
            0
        }
        WM_TIMER if wparam == TIMER_COPY_CLEAR => {
            APP_STATE.with(|slot| {
                if let Some(ref mut state) = *slot.borrow_mut() {
                    state.copied_until = None;
                    state.copied_anim_start = None;
                    state.copy_clear_timer_active = false;
                }
            });
            unsafe {
                KillTimer(hwnd, TIMER_COPY_CLEAR);
                InvalidateRect(hwnd, std::ptr::null(), 0);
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
                KillTimer(hwnd, TIMER_UPDATER);
                KillTimer(hwnd, TIMER_COPY_CLEAR);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
