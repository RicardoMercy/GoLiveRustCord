//! Pure-Win32 system tray host — ZERO OpenGL, ZERO WGL, ZERO eframe, ZERO VRAM!
//! Spawns `GoLiveRustCord.exe --gui` on demand when the user opens the window.
//! When closed/minimized to tray, RAM drops to ~4-8 MB and idle CPU is 0.000%.

use crate::controller::{self, ControllerCmd, ControllerHandle};
use crate::icon::{build_rgba_icon, IconTone};
use crate::ipc::{IpcServer, UiSnapshot, IPC_PORT_ENV, IPC_TOKEN_ENV};
use crate::win32;
use global_hotkey::hotkey::HotKey;
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use std::cell::RefCell;
use std::process::{Child, Command};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub const IPC_CLASS_NAME: &str = "GoLiveRustCord_IPC";
#[cfg(windows)]
pub const WM_TRAY_SYNC: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
#[cfg(windows)]
pub const WM_SHOW_MAIN_WINDOW: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 2;
#[cfg(windows)]
pub const WM_QUIT_APP: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 3;
#[cfg(windows)]
const WM_ENDSESSION: u32 = 0x0016;
#[cfg(windows)]
const WM_REAP_GUI: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 4;
#[cfg(windows)]
pub const WM_UPDATE_RESTART: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 5;
#[cfg(windows)]
const WM_QUERYENDSESSION: u32 = 0x0011;
#[cfg(windows)]
const WM_POWERBROADCAST: u32 = 0x0218;
#[cfg(windows)]
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
pub const POST_UPDATE_ENV: &str = "GOLIVE_POST_UPDATE";

struct TrayState {
    _tray: TrayIcon,
    toggle_item: MenuItem,
    last_tone: IconTone,
    last_label: &'static str,
    last_is_active: bool,
}

#[derive(Clone)]
struct TrayMenuIds {
    toggle: MenuId,
    copy_log: MenuId,
    restore: MenuId,
    quit: MenuId,
}

struct HotkeyState {
    manager: Option<GlobalHotKeyManager>,
    registered: Option<HotKey>,
    registered_spec: Option<String>,
    active_id: Arc<AtomicU32>,
}

impl Drop for HotkeyState {
    fn drop(&mut self) {
        let old = self.registered.take();
        if let (Some(mgr), Some(hk)) = (&self.manager, old) {
            let _ = mgr.unregister(hk);
        }
    }
}

struct HostContext {
    controller: ControllerHandle,
    ipc_server: Arc<IpcServer>,
    gui_child: Mutex<Option<Child>>,
    tray: RefCell<Option<TrayState>>,
    hotkey: RefCell<HotkeyState>,
    menu_ids: Arc<Mutex<Option<TrayMenuIds>>>,
    taskbar_created_msg: u32,
    exe_tracker: Mutex<Option<crate::autostart::ExeMoveTracker>>,
    shutting_down: AtomicBool,
    restart_after_exit: AtomicBool,
    post_update_pending: AtomicBool,
}

thread_local! {
    static HOST_CTX: RefCell<Option<Rc<HostContext>>> = const { RefCell::new(None) };
}

#[cfg(windows)]
/// Returns `true` if the host exited specifically to restart into a freshly updated binary.
pub fn run_tray_host(start_minimized: bool, post_update: bool) -> bool {
    use std::ptr::{null, null_mut};
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DispatchMessageW, GetMessageW, PostMessageW, RegisterClassW,
        RegisterWindowMessageW, TranslateMessage, MSG, WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
    };

    win32::set_low_priority(true);
    win32::enable_dark_mode_app();
    let _ = crate::autostart::sync_path_if_enabled();
    let exe_tracker = crate::autostart::ExeMoveTracker::for_current_exe();

    let class_name = win32::wide(IPC_CLASS_NAME);
    let tb_msg_name = win32::wide("TaskbarCreated");
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(tb_msg_name.as_ptr()) };

    // Hidden zero-size top-level window (NOT HWND_MESSAGE!) so Windows delivers
    // broadcast messages like WM_QUERYENDSESSION, WM_ENDSESSION, and TaskbarCreated.
    let ipc_hwnd: isize = unsafe {
        let hinst = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(host_wnd_proc),
            hInstance: hinst,
            lpszClassName: class_name.as_ptr(),
            ..std::mem::zeroed()
        };
        let _ = RegisterClassW(&wc);
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            class_name.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        ) as isize
    };
    win32::allow_dark_mode_for_window(ipc_hwnd);
    win32::allow_uipi_window_messages(ipc_hwnd, &[WM_QUIT_APP, WM_SHOW_MAIN_WINDOW]);

    let ui_connected = Arc::new(AtomicBool::new(false));
    let ipc_server_slot: Arc<Mutex<Option<Arc<IpcServer>>>> = Arc::new(Mutex::new(None));
    let ctrl_slot: Arc<Mutex<Option<ControllerHandle>>> = Arc::new(Mutex::new(None));

    let ipc_for_repaint = Arc::clone(&ipc_server_slot);
    let ctrl_for_repaint = Arc::clone(&ctrl_slot);
    let ui_conn_for_repaint = Arc::clone(&ui_connected);
    let on_ui_repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if !ui_conn_for_repaint.load(Ordering::Relaxed) {
            return;
        }
        let snap_opt = ctrl_for_repaint
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.snapshot()));
        if let (Some(snap), Some(srv)) = (
            snap_opt,
            ipc_for_repaint.lock().ok().and_then(|g| g.clone()),
        ) {
            srv.push_snapshot(&UiSnapshot::from_shared(&snap));
        }
    });

    let on_tray_sync: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if ipc_hwnd != 0 {
            unsafe {
                PostMessageW(
                    ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                    WM_TRAY_SYNC,
                    0,
                    0,
                );
            }
        }
    });

    let controller = controller::spawn_controller(
        Arc::clone(&ui_connected),
        on_ui_repaint,
        on_tray_sync,
    );
    *ctrl_slot.lock().unwrap() = Some(controller.clone());

    let on_shutdown: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if ipc_hwnd != 0 {
            unsafe {
                PostMessageW(
                    ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                    WM_QUIT_APP,
                    0,
                    0,
                );
            }
        }
    });

    let on_client_disconnected: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if ipc_hwnd != 0 {
            unsafe {
                PostMessageW(
                    ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                    WM_REAP_GUI,
                    0,
                    0,
                );
            }
        }
        win32::trim_working_set();
    });

    let on_update_restart: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if ipc_hwnd != 0 {
            unsafe {
                PostMessageW(
                    ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                    WM_UPDATE_RESTART,
                    0,
                    0,
                );
            }
        }
    });

    let cmd_forwarder = IpcServer::bind_controller_forwarder(
        controller.clone(),
        on_shutdown,
        on_update_restart,
    );
    let ipc_server = Arc::new(
        IpcServer::start(cmd_forwarder, on_client_disconnected, ui_connected)
            .expect("IPC server must bind on loopback"),
    );
    ipc_server.push_snapshot(&UiSnapshot::from_shared(&controller.snapshot()));
    *ipc_server_slot.lock().unwrap() = Some(Arc::clone(&ipc_server));

    let tray_setup = setup_tray();
    let tray_state = tray_setup.as_ref().map(|_| ());
    let (tray_opt, menu_ids_opt) = match tray_setup {
        Some((t, ids)) => (Some(t), Some(ids)),
        None => (None, None),
    };
    let shared_menu_ids = Arc::new(Mutex::new(menu_ids_opt));

    let hotkey_state = init_global_hotkey_state(controller.clone());
    let ctx = Rc::new(HostContext {
        controller: controller.clone(),
        ipc_server,
        gui_child: Mutex::new(None),
        tray: RefCell::new(tray_opt),
        hotkey: RefCell::new(hotkey_state),
        menu_ids: Arc::clone(&shared_menu_ids),
        taskbar_created_msg,
        exe_tracker: Mutex::new(exe_tracker),
        shutting_down: AtomicBool::new(false),
        restart_after_exit: AtomicBool::new(false),
        post_update_pending: AtomicBool::new(post_update),
    });
    HOST_CTX.with(|c| *c.borrow_mut() = Some(Rc::clone(&ctx)));

    {
        let ctrl_menu = controller.clone();
        let ids_holder = Arc::clone(&shared_menu_ids);
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            let Some(menu_ids) = ids_holder.lock().ok().and_then(|g| g.clone()) else {
                return;
            };
            if ev.id == menu_ids.toggle {
                ctrl_menu.send(ControllerCmd::ToggleTunnel);
            } else if ev.id == menu_ids.copy_log {
                ctrl_menu.send(ControllerCmd::CopyFullLog);
            } else if ev.id == menu_ids.restore {
                ctrl_menu.send(ControllerCmd::RestoreNetwork);
            } else if ev.id == menu_ids.quit {
                unsafe {
                    PostMessageW(
                        ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                        WM_QUIT_APP,
                        0,
                        0,
                    );
                }
            }
        }));

        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            // Single M1 left-click (and double-click) opens/restores the main window.
            // M2 right-click is handled natively by TrayIcon to show the dark context menu.
            if matches!(
                ev,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                unsafe {
                    PostMessageW(
                        ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                        WM_SHOW_MAIN_WINDOW,
                        0,
                        0,
                    );
                }
            }
        }));
    }

    sync_global_hotkey(&ctx);

    if !start_minimized || tray_state.is_none() {
        unsafe {
            PostMessageW(
                ipc_hwnd as windows_sys::Win32::Foundation::HWND,
                WM_SHOW_MAIN_WINDOW,
                0,
                0,
            );
        }
    } else {
        win32::trim_working_set();
    }

    // Standard Win32 blocking message pump: 0.000% CPU when idle!
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    let mut should_restart = false;
    HOST_CTX.with(|c| {
        if let Some(hctx) = c.borrow_mut().take() {
            should_restart = hctx.restart_after_exit.load(Ordering::SeqCst);
            hctx.tray.borrow_mut().take();
        }
    });
    should_restart
}

#[cfg(not(windows))]
pub fn run_tray_host(_start_minimized: bool, _post_update: bool) -> bool {
    false
}

fn init_global_hotkey_state(controller: ControllerHandle) -> HotkeyState {
    let manager = GlobalHotKeyManager::new().ok();
    let active_id = Arc::new(AtomicU32::new(0));
    let id_ref = Arc::clone(&active_id);
    GlobalHotKeyEvent::set_event_handler(Some(move |ev: GlobalHotKeyEvent| {
        let id = id_ref.load(std::sync::atomic::Ordering::SeqCst);
        if id != 0 && ev.id == id && ev.state == HotKeyState::Pressed {
            let (hk_enabled, hk_paused, _) = controller.hotkey_config();
            if !hk_paused && hk_enabled {
                controller.send(ControllerCmd::ToggleTunnel);
            }
        }
    }));
    HotkeyState {
        manager,
        registered: None,
        registered_spec: None,
        active_id,
    }
}

fn sync_global_hotkey(ctx: &Rc<HostContext>) {
    let (hk_enabled, hk_paused, hk_shortcut) = ctx.controller.hotkey_config();
    let desired: Option<String> = if hk_enabled && !hk_paused {
        Some(crate::hotkey::normalize_shortcut(&hk_shortcut))
    } else {
        None
    };

    let mut hk = ctx.hotkey.borrow_mut();
    if desired == hk.registered_spec {
        return;
    }

    let old_opt = hk.registered.take();
    if let (Some(mgr), Some(old_hk)) = (&hk.manager, old_opt) {
        let _ = mgr.unregister(old_hk);
    }
    hk.active_id.store(0, std::sync::atomic::Ordering::SeqCst);

    if let Some(spec) = desired {
        if let (Some(mgr), Some(new_hk)) = (&hk.manager, crate::hotkey::to_global_hotkey(&spec)) {
            match mgr.register(new_hk) {
                Ok(()) => {
                    hk.active_id.store(new_hk.id(), std::sync::atomic::Ordering::SeqCst);
                    hk.registered = Some(new_hk);
                    hk.registered_spec = Some(spec);
                }
                Err(_) => {
                    hk.registered = None;
                    hk.registered_spec = Some(spec.clone());
                    ctx.controller.send(ControllerCmd::ReportHotkeyConflict(spec));
                }
            }
        } else {
            hk.registered_spec = None;
        }
    } else {
        hk.registered_spec = None;
    }
}

fn setup_tray() -> Option<(TrayState, TrayMenuIds)> {
    let menu = Menu::new();
    let toggle_item = MenuItem::new("Ativar Túnel", true, None);
    let copy_log_item = MenuItem::new("Copiar Log", true, None);
    let restore_item = MenuItem::new("Restaurar Rede", true, None);
    let quit_item = MenuItem::new("Sair", true, None);

    let ids = TrayMenuIds {
        toggle: toggle_item.id().clone(),
        copy_log: copy_log_item.id().clone(),
        restore: restore_item.id().clone(),
        quit: quit_item.id().clone(),
    };

    let _ = menu.append(&toggle_item);
    let _ = menu.append(&restore_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&copy_log_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&quit_item);

    let (rgba, w, h) = build_rgba_icon(IconTone::Idle);
    let icon = Icon::from_rgba(rgba, w, h).ok()?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip("GoLive RustCord — Desativado")
        .with_icon(icon)
        .build()
        .ok()?;
    win32::flush_menu_themes();

    Some((
        TrayState {
            _tray: tray,
            toggle_item,
            last_tone: IconTone::Idle,
            last_label: "Desativado",
            last_is_active: false,
        },
        ids,
    ))
}

fn show_or_spawn_gui(ctx: &Rc<HostContext>) {
    // Clean up exited GUI handle if any
    let mut guard = ctx.gui_child.lock().unwrap();
    if let Some(ref mut child) = *guard {
        if child.try_wait().ok().flatten().is_none() {
            // Already running — bring it to front
            drop(guard);
            focus_gui_window();
            return;
        }
    }
    *guard = None;

    // Push freshest snapshot before spawning GUI so it renders instantly
    let snap = UiSnapshot::from_shared(&ctx.controller.snapshot());
    ctx.ipc_server.push_snapshot(&snap);

    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = Command::new(exe);
        cmd.arg("--gui")
            .env(IPC_PORT_ENV, ctx.ipc_server.port().to_string())
            .env(IPC_TOKEN_ENV, ctx.ipc_server.token());
        if ctx.post_update_pending.swap(false, std::sync::atomic::Ordering::SeqCst) {
            cmd.env(POST_UPDATE_ENV, "1");
        }
        if let Ok(child) = cmd.spawn() {
            *guard = Some(child);
        }
    }
}

fn focus_gui_window() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            BringWindowToTop, FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE,
            SW_SHOW,
        };
        let cls = win32::wide("GoLiveRustCord_MainWin");
        let title = win32::wide(crate::APP_WINDOW_TITLE);
        let hwnd = unsafe {
            let by_cls = FindWindowW(cls.as_ptr(), std::ptr::null());
            if !by_cls.is_null() {
                by_cls
            } else {
                FindWindowW(std::ptr::null(), title.as_ptr())
            }
        };
        if !hwnd.is_null() {
            unsafe {
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                } else {
                    ShowWindow(hwnd, SW_SHOW);
                }
                let _ = BringWindowToTop(hwnd);
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }
}

fn sync_tray_visual(ctx: &Rc<HostContext>) {
    let (tone, label, is_active) = ctx.controller.tray_visual_state();
    let mut guard = ctx.tray.borrow_mut();
    let Some(ref mut tray) = *guard else {
        return;
    };
    if tray.last_tone != tone {
        let (rgba, w, h) = build_rgba_icon(tone);
        if let Ok(icon) = Icon::from_rgba(rgba, w, h) {
            let _ = tray._tray.set_icon(Some(icon));
        }
        tray.last_tone = tone;
    }
    let label_changed = tray.last_label != label;
    if label_changed {
        let _ = tray
            ._tray
            .set_tooltip(Some(format!("GoLive RustCord — {label}")));
        tray.last_label = label;
    }
    if tray.last_is_active != is_active || label_changed {
        tray.toggle_item.set_text(if is_active {
            "Desligar Túnel"
        } else if label.starts_with("Standby") {
            "Religar Túnel"
        } else {
            "Ativar Túnel"
        });
        tray.last_is_active = is_active;
    }
}

#[cfg(windows)]
unsafe extern "system" fn host_wnd_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::UI::WindowsAndMessaging::{DefWindowProcW, PostQuitMessage};

    match msg {
        WM_TRAY_SYNC => {
            HOST_CTX.with(|c| {
                if let Some(ref ctx) = *c.borrow() {
                    sync_tray_visual(ctx);
                    sync_global_hotkey(ctx);
                }
            });
            0
        }
        WM_SHOW_MAIN_WINDOW => {
            HOST_CTX.with(|c| {
                if let Some(ref ctx) = *c.borrow() {
                    show_or_spawn_gui(ctx);
                }
            });
            0
        }
        WM_REAP_GUI => {
            HOST_CTX.with(|c| {
                if let Some(ref ctx) = *c.borrow() {
                    if let Ok(mut g) = ctx.gui_child.lock() {
                        if let Some(ref mut child) = *g {
                            if child.try_wait().ok().flatten().is_some() {
                                *g = None;
                            }
                        }
                    }
                    ctx.controller.send(ControllerCmd::SetHotkeyPaused(false));
                    sync_global_hotkey(ctx);
                    win32::trim_working_set();
                }
            });
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_POWERBROADCAST => {
            if wparam == PBT_APMRESUMEAUTOMATIC {
                HOST_CTX.with(|c| {
                    if let Some(ref ctx) = *c.borrow() {
                        ctx.controller.send(ControllerCmd::SystemResumed);
                    }
                });
            }
            1
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                HOST_CTX.with(|c| {
                    if let Some(ref ctx) = *c.borrow() {
                        if !ctx.shutting_down.swap(true, Ordering::SeqCst) {
                            if let Ok(mut t) = ctx.exe_tracker.lock() {
                                if let Some(tracker) = t.take() {
                                    let _ = tracker.sync_autostart_if_moved();
                                }
                            }
                            if let Some(ref tray) = *ctx.tray.borrow() {
                                let _ = tray._tray.set_visible(false);
                            }
                            if let Ok(mut g) = ctx.gui_child.lock() {
                                if let Some(mut child) = g.take() {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                }
                            }
                            ctx.controller.shutdown_and_wait(Duration::from_secs(6));
                        }
                    }
                });
            }
            0
        }
        WM_UPDATE_RESTART => {
            HOST_CTX.with(|c| {
                if let Some(ref ctx) = *c.borrow() {
                    if ctx.shutting_down.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    // Drop tracker WITHOUT syncing so the `.old` backup path is never written to Startup.
                    if let Ok(mut t) = ctx.exe_tracker.lock() {
                        t.take();
                    }
                    ctx.restart_after_exit.store(true, Ordering::SeqCst);
                    if let Some(ref tray) = *ctx.tray.borrow() {
                        let _ = tray._tray.set_visible(false);
                    }
                    if let Ok(mut g) = ctx.gui_child.lock() {
                        if let Some(mut child) = g.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }
                    ctx.controller.shutdown_and_wait(Duration::from_secs(12));
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
            });
            0
        }
        WM_QUIT_APP => {
            HOST_CTX.with(|c| {
                if let Some(ref ctx) = *c.borrow() {
                    if ctx.shutting_down.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    if let Ok(mut t) = ctx.exe_tracker.lock() {
                        if let Some(tracker) = t.take() {
                            let _ = tracker.sync_autostart_if_moved();
                        }
                    }
                    if let Some(ref tray) = *ctx.tray.borrow() {
                        let _ = tray._tray.set_visible(false);
                    }
                    if let Ok(mut g) = ctx.gui_child.lock() {
                        if let Some(mut child) = g.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }
                    ctx.controller.shutdown_and_wait(Duration::from_secs(12));
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
            });
            0
        }
        _ => {
            let recreated = HOST_CTX.with(|c| {
                if let Some(ref ctx) = *c.borrow() {
                    if ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg {
                        // Explorer.exe restarted — rebuild tray icon and swap MenuIds seamlessly.
                        ctx.tray.borrow_mut().take();
                        if let Some((new_tray, new_ids)) = setup_tray() {
                            if let Ok(mut g) = ctx.menu_ids.lock() {
                                *g = Some(new_ids);
                            }
                            *ctx.tray.borrow_mut() = Some(new_tray);
                            sync_tray_visual(ctx);
                        }
                        return true;
                    }
                }
                false
            });
            if recreated {
                0
            } else {
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }
}
