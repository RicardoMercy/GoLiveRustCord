//! Lightweight loopback JSON IPC between the pure-Win32 tray host and the on-demand `--gui` process.
//! Authenticated with a per-launch 128-bit random token passed strictly via environment variables.

use crate::config::{AppSettings, RouteSource};
use crate::controller::{ControllerCmd, ControllerHandle, SharedSnapshot, TunnelStatus};
use crate::rustcord_log::WatchPhase;
use crate::win32;
use crate::wiresock::{ExternalWireSockState, WireSockSdkInfo};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const IPC_PORT_ENV: &str = "GOLIVE_IPC_PORT";
pub const IPC_TOKEN_ENV: &str = "GOLIVE_IPC_TOKEN";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiRustCordInfo {
    pub exe_path: String,
    pub detected_by: String,
    pub version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiRouteView {
    pub id: String,
    pub name: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub source: RouteSource,
    pub key_hash: String,
    pub key_label: String,
    pub is_shared_key: bool,
    pub fallback_only: bool,
    pub ping_ms: Option<u32>,
    pub ping_tested: bool,
    pub last_loss_pct: Option<u32>,
}

impl UiRouteView {
    pub fn is_avoided(&self, avoided_key_hashes: &[String]) -> bool {
        !self.key_hash.is_empty()
            && avoided_key_hashes
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&self.key_hash))
    }

    pub fn key_badge(&self) -> &str {
        if self.is_shared_key {
            &self.key_label
        } else {
            "Exclusiva"
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiTelemetryView {
    pub log_exists: bool,
    pub detected_version: Option<String>,
    pub gateway_connected: bool,
    pub voice_server: Option<String>,
    pub voice_connected: bool,
    pub voice_timed_out: bool,
    pub voice_disconnect_count: u32,
    pub last_udp_ping_ms: Option<u32>,
    pub voice_packets_rx: u32,
    pub voice_packets_concealed: u32,
    pub voice_loss_pct: u32,
    pub watch_phase: WatchPhase,
    pub is_broadcasting: bool,
    pub waiting_for_peer: bool,
    pub last_event_summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiLogLine {
    pub level: String,
    pub compact_text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub status: TunnelStatus,
    pub busy: bool,
    pub busy_message: Option<String>,
    pub rustcord: Option<UiRustCordInfo>,
    pub rustcord_pids: Vec<u32>,
    pub wiresock: Option<WireSockSdkInfo>,
    pub external_ws: ExternalWireSockState,
    pub routes: Vec<UiRouteView>,
    pub resolved_auto_route_id: Option<String>,
    pub cooldown_route_ids: Vec<String>,
    pub settings: AppSettings,
    pub telemetry: UiTelemetryView,
    pub logs: Vec<UiLogLine>,
    pub active_elapsed_secs: Option<u64>,
    pub economy_countdown_secs: Option<u64>,
    pub economy_hold_note: Option<String>,
    pub block_alert: Option<String>,
    pub last_notice: Option<(String, bool)>,
    pub pinging: bool,
    pub failover_count: u32,
    pub generated_allowed_apps: String,
    pub data_dir_display: String,
}

impl UiSnapshot {
    pub fn from_shared(s: &SharedSnapshot) -> Self {
        let logs = s
            .logs
            .iter()
            .rev()
            .take(300)
            .rev()
            .map(|e| UiLogLine {
                level: e.level.to_string(),
                compact_text: e.format_compact(),
            })
            .collect();

        let routes = s
            .routes
            .iter()
            .map(|r| UiRouteView {
                id: r.id.clone(),
                name: r.name.clone(),
                endpoint_host: r.endpoint_host.clone(),
                endpoint_port: r.endpoint_port,
                source: r.source.clone(),
                key_hash: r.key_hash.clone(),
                key_label: r.key_label.clone(),
                is_shared_key: r.is_shared_key,
                fallback_only: r.fallback_only,
                ping_ms: r.ping_ms,
                ping_tested: r.ping_tested,
                last_loss_pct: r.last_loss_pct,
            })
            .collect();

        let resolved_auto_route_id = crate::config::resolve_selected_route_with_cooldown(
            &s.routes,
            &s.settings,
            &s.cooldown_route_ids,
        )
        .map(|r| r.id.clone());

        Self {
            status: s.status.clone(),
            busy: s.busy,
            busy_message: s.busy_message.clone(),
            rustcord: s.rustcord.as_ref().map(|r| UiRustCordInfo {
                exe_path: r.exe_path.to_string_lossy().to_string(),
                detected_by: r.detected_by.to_string(),
                version: r.version.clone(),
            }),
            rustcord_pids: s.rustcord_pids.clone(),
            wiresock: s.wiresock.clone(),
            external_ws: s.external_ws.clone(),
            routes,
            resolved_auto_route_id,
            cooldown_route_ids: s.cooldown_route_ids.clone(),
            settings: s.settings.clone(),
            telemetry: UiTelemetryView {
                log_exists: s.telemetry.log_exists,
                detected_version: s.telemetry.detected_version.clone(),
                gateway_connected: s.telemetry.gateway_connected,
                voice_server: s.telemetry.voice_server.clone(),
                voice_connected: s.telemetry.voice_connected,
                voice_timed_out: s.telemetry.voice_timed_out,
                voice_disconnect_count: s.telemetry.voice_disconnect_count,
                last_udp_ping_ms: s.telemetry.last_udp_ping_ms,
                voice_packets_rx: s.telemetry.voice_packets_rx,
                voice_packets_concealed: s.telemetry.voice_packets_concealed,
                voice_loss_pct: s.telemetry.voice_loss_pct,
                watch_phase: s.telemetry.watch_phase.clone(),
                is_broadcasting: s.telemetry.is_broadcasting,
                waiting_for_peer: s.telemetry.waiting_for_peer,
                last_event_summary: s.telemetry.last_event_summary.clone(),
            },
            logs,
            active_elapsed_secs: s.active_elapsed_secs,
            economy_countdown_secs: s.economy_countdown_secs,
            economy_hold_note: s.economy_hold_note.clone(),
            block_alert: s.block_alert.clone(),
            last_notice: s.last_notice.clone(),
            pinging: s.pinging,
            failover_count: s.failover_count,
            generated_allowed_apps: s.generated_allowed_apps.clone(),
            data_dir_display: s.data_dir_display.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum UiCommand {
    ToggleTunnel,
    ToggleAvoidKey { key_hash: String, label: String, switch_if_active: bool },
    ClearAvoidedKeys,
    RefreshEnvironment,
    PingAllRoutes,
    UpdateSettings(AppSettings),
    SetHotkeyPaused(bool),
    ToggleStartWithWindows(bool),
    ImportConf(String),
    LaunchRustCord,
    RestoreNetwork,
    InstallWireSock,
    CopyFullLog,
    ClearNotice,
    OpenDataDir,
    OpenRoutesDir,
    UpdateRestart,
    Shutdown,
}

impl UiCommand {
    pub fn into_controller_cmd(self) -> ControllerCmd {
        match self {
            UiCommand::ToggleTunnel => ControllerCmd::ToggleTunnel,
            UiCommand::ToggleAvoidKey {
                key_hash,
                label,
                switch_if_active,
            } => ControllerCmd::ToggleAvoidKey {
                key_hash,
                label,
                switch_if_active,
            },
            UiCommand::ClearAvoidedKeys => ControllerCmd::ClearAvoidedKeys,
            UiCommand::RefreshEnvironment => ControllerCmd::RefreshEnvironment,
            UiCommand::PingAllRoutes => ControllerCmd::PingAllRoutes,
            UiCommand::UpdateSettings(s) => ControllerCmd::UpdateSettings(s),
            UiCommand::SetHotkeyPaused(p) => ControllerCmd::SetHotkeyPaused(p),
            UiCommand::ToggleStartWithWindows(e) => ControllerCmd::ToggleStartWithWindows(e),
            UiCommand::ImportConf(p) => ControllerCmd::ImportConf(PathBuf::from(p)),
            UiCommand::LaunchRustCord => ControllerCmd::LaunchRustCord,
            UiCommand::RestoreNetwork => ControllerCmd::RestoreNetwork,
            UiCommand::InstallWireSock => ControllerCmd::InstallWireSock,
            UiCommand::CopyFullLog => ControllerCmd::CopyFullLog,
            UiCommand::ClearNotice => ControllerCmd::ClearNotice,
            UiCommand::OpenDataDir => ControllerCmd::OpenDataDir,
            UiCommand::OpenRoutesDir => ControllerCmd::OpenRoutesDir,
            UiCommand::UpdateRestart | UiCommand::Shutdown => ControllerCmd::Shutdown,
        }
    }
}

const MAX_AUTH_LINE_BYTES: usize = 4 * 1024;
const MAX_CMD_LINE_BYTES: usize = 64 * 1024;

fn read_line_bounded(reader: &mut impl BufRead, buf: &mut String, max_bytes: usize) -> std::io::Result<usize> {
    buf.clear();
    let mut bytes = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC line too long",
                ));
            }
            bytes.extend_from_slice(&avail[..take]);
            reader.consume(take);
            total += take;
            break;
        }
        let chunk_len = avail.len();
        if total + chunk_len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC line too long",
            ));
        }
        bytes.extend_from_slice(avail);
        reader.consume(chunk_len);
        total += chunk_len;
    }
    *buf = String::from_utf8(bytes)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "IPC invalid UTF-8"))?;
    Ok(total)
}

#[derive(Serialize, Deserialize)]
struct AuthMessage {
    auth: String,
}

fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    if win32::bcrypt_fill_random(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((nanos >> ((i % 16) * 8)) as u8) ^ (i as u8).wrapping_mul(73);
        }
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct IpcServer {
    port: u16,
    token: String,
    client_writer: Arc<Mutex<Option<(u64, TcpStream)>>>,
    ui_connected: Arc<AtomicBool>,
    latest_snapshot: Arc<Mutex<Option<UiSnapshot>>>,
}

impl IpcServer {
    pub fn start(
        on_command: Arc<dyn Fn(UiCommand) + Send + Sync>,
        on_client_disconnected: Arc<dyn Fn() + Send + Sync>,
        ui_connected: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Falha ao abrir IPC local: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Falha ao ler porta IPC: {e}"))?
            .port();
        let token = generate_token();
        let client_writer: Arc<Mutex<Option<(u64, TcpStream)>>> = Arc::new(Mutex::new(None));
        let latest_snapshot: Arc<Mutex<Option<UiSnapshot>>> = Arc::new(Mutex::new(None));
        let active_conn_id = Arc::new(AtomicU64::new(0));

        let token_clone = token.clone();
        let writer_clone = Arc::clone(&client_writer);
        let ui_conn_clone = Arc::clone(&ui_connected);
        let latest_clone = Arc::clone(&latest_snapshot);
        let conn_id_clone = Arc::clone(&active_conn_id);

        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else {
                    continue;
                };
                let token_c = token_clone.clone();
                let writer_c = Arc::clone(&writer_clone);
                let ui_conn_c = Arc::clone(&ui_conn_clone);
                let latest_c = Arc::clone(&latest_clone);
                let conn_id_c = Arc::clone(&conn_id_clone);
                let on_cmd_c = Arc::clone(&on_command);
                let on_disc_c = Arc::clone(&on_client_disconnected);

                thread::spawn(move || {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

                    let Ok(read_stream) = stream.try_clone() else {
                        return;
                    };
                    let mut reader = BufReader::new(read_stream);
                    let mut auth_line = String::new();
                    if read_line_bounded(&mut reader, &mut auth_line, MAX_AUTH_LINE_BYTES)
                        .unwrap_or(0)
                        == 0
                    {
                        return;
                    }
                    let Ok(auth) = serde_json::from_str::<AuthMessage>(auth_line.trim()) else {
                        return;
                    };
                    if auth.auth != token_c {
                        return;
                    }

                    // Auth succeeded — remove read timeout for long-lived session
                    let _ = reader.get_ref().set_read_timeout(None);

                    let Ok(mut first_write) = stream.try_clone() else {
                        return;
                    };
                    let my_id = conn_id_c.fetch_add(1, Ordering::SeqCst) + 1;
                    {
                        let mut w_guard = writer_c.lock().unwrap();
                        if let Some(ref snap) = *latest_c.lock().unwrap() {
                            if let Ok(json) = serde_json::to_string(snap) {
                                let _ = writeln!(first_write, "{json}");
                                let _ = first_write.flush();
                            }
                        }
                        *w_guard = Some((my_id, first_write));
                    }
                    ui_conn_c.store(true, Ordering::Relaxed);

                    // Read commands until GUI disconnects
                    let mut line = String::new();
                    loop {
                        match read_line_bounded(&mut reader, &mut line, MAX_CMD_LINE_BYTES) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let trimmed = line.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                if let Ok(cmd) = serde_json::from_str::<UiCommand>(trimmed) {
                                    on_cmd_c(cmd);
                                }
                            }
                        }
                    }

                    // Only clear active client state if no newer GUI connection took over
                    let should_notify_disc = {
                        let mut w_guard = writer_c.lock().unwrap();
                        if conn_id_c.load(Ordering::SeqCst) == my_id {
                            *w_guard = None;
                            ui_conn_c.store(false, Ordering::Relaxed);
                            true
                        } else {
                            false
                        }
                    };
                    if should_notify_disc {
                        on_disc_c();
                    }
                });
            }
        });

        Ok(Self {
            port,
            token,
            client_writer,
            ui_connected,
            latest_snapshot,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn push_snapshot(&self, snap: &UiSnapshot) {
        if let Ok(mut latest) = self.latest_snapshot.lock() {
            *latest = Some(snap.clone());
        }
        if !self.ui_connected.load(Ordering::Relaxed) {
            return;
        }
        let Ok(json) = serde_json::to_string(snap) else {
            return;
        };
        let mut drop_writer = false;
        if let Ok(mut guard) = self.client_writer.lock() {
            if let Some((_, ref mut stream)) = *guard {
                if writeln!(stream, "{json}").is_err() || stream.flush().is_err() {
                    drop_writer = true;
                }
            }
            if drop_writer {
                *guard = None;
                self.ui_connected.store(false, Ordering::Relaxed);
            }
        }
    }

    pub fn bind_controller_forwarder(
        ctrl: ControllerHandle,
        on_shutdown: Arc<dyn Fn() + Send + Sync>,
        on_update_restart: Arc<dyn Fn() + Send + Sync>,
    ) -> Arc<dyn Fn(UiCommand) + Send + Sync> {
        Arc::new(move |cmd: UiCommand| {
            let is_shutdown = matches!(cmd, UiCommand::Shutdown);
            let is_restart = matches!(cmd, UiCommand::UpdateRestart);
            ctrl.send(cmd.into_controller_cmd());
            if is_restart {
                on_update_restart();
            } else if is_shutdown {
                on_shutdown();
            }
        })
    }
}

pub struct IpcClient {
    writer: Arc<Mutex<TcpStream>>,
    pub snapshot: Arc<Mutex<Option<UiSnapshot>>>,
    pub host_disconnected: Arc<AtomicBool>,
}

impl IpcClient {
    pub fn connect_from_env(on_snapshot: Arc<dyn Fn() + Send + Sync>) -> Result<Self, String> {
        let port: u16 = std::env::var(IPC_PORT_ENV)
            .map_err(|_| "Porta IPC ausente.".to_string())?
            .parse()
            .map_err(|_| "Porta IPC inválida.".to_string())?;
        let token = std::env::var(IPC_TOKEN_ENV)
            .map_err(|_| "Token IPC ausente.".to_string())?;
        Self::connect(port, &token, on_snapshot)
    }

    pub fn connect(
        port: u16,
        token: &str,
        on_snapshot: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, String> {
        let mut stream = TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_secs(3),
        )
        .map_err(|e| format!("Falha ao conectar ao tray host: {e}"))?;
        let _ = stream.set_nodelay(true);
        let auth = serde_json::to_string(&AuthMessage {
            auth: token.to_string(),
        })
        .unwrap();
        writeln!(stream, "{auth}").map_err(|e| format!("Falha ao enviar auth IPC: {e}"))?;
        let _ = stream.flush();

        let read_stream = stream
            .try_clone()
            .map_err(|e| format!("Falha ao clonar socket IPC: {e}"))?;
        let snapshot = Arc::new(Mutex::new(None));
        let host_disconnected = Arc::new(AtomicBool::new(false));
        let snap_clone = Arc::clone(&snapshot);
        let disc_clone = Arc::clone(&host_disconnected);

        thread::spawn(move || {
            let mut reader = BufReader::new(read_stream);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(snap) = serde_json::from_str::<UiSnapshot>(trimmed) {
                            if let Ok(mut g) = snap_clone.lock() {
                                *g = Some(snap);
                            }
                            on_snapshot();
                        }
                    }
                }
            }
            disc_clone.store(true, Ordering::SeqCst);
            on_snapshot();
        });

        Ok(Self {
            writer: Arc::new(Mutex::new(stream)),
            snapshot,
            host_disconnected,
        })
    }

    pub fn send_cmd(&self, cmd: &UiCommand) {
        if let Ok(json) = serde_json::to_string(cmd) {
            if let Ok(mut w) = self.writer.lock() {
                let _ = writeln!(w, "{json}");
                let _ = w.flush();
            }
        }
    }

    pub fn latest(&self) -> Option<UiSnapshot> {
        self.snapshot.lock().ok().and_then(|g| g.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn sample_snapshot() -> UiSnapshot {
        UiSnapshot {
            status: TunnelStatus::Inactive,
            busy: false,
            busy_message: None,
            rustcord: None,
            rustcord_pids: vec![],
            wiresock: None,
            external_ws: ExternalWireSockState {
                active: false,
                owned: false,
                description: None,
            },
            routes: vec![],
            resolved_auto_route_id: None,
            cooldown_route_ids: vec![],
            settings: AppSettings::default(),
            telemetry: UiTelemetryView {
                log_exists: false,
                detected_version: Some("0.4.60".into()),
                gateway_connected: true,
                voice_server: None,
                voice_connected: false,
                voice_timed_out: false,
                voice_disconnect_count: 0,
                last_udp_ping_ms: Some(19),
                voice_packets_rx: 0,
                voice_packets_concealed: 0,
                voice_loss_pct: 0,
                watch_phase: WatchPhase::Idle,
                is_broadcasting: false,
                waiting_for_peer: false,
                last_event_summary: "ok".into(),
            },
            logs: vec![],
            active_elapsed_secs: None,
            economy_countdown_secs: None,
            economy_hold_note: None,
            block_alert: None,
            last_notice: None,
            pinging: false,
            failover_count: 0,
            generated_allowed_apps: "rustcord.exe".into(),
            data_dir_display: "C:\\data".into(),
        }
    }

    #[test]
    fn rejects_wrong_token_and_roundtrips_snapshot_and_command() {
        let (tx, rx) = mpsc::channel();
        let ui_connected = Arc::new(AtomicBool::new(false));
        let server = IpcServer::start(
            Arc::new(move |cmd| {
                let _ = tx.send(cmd);
            }),
            Arc::new(|| {}),
            Arc::clone(&ui_connected),
        )
        .unwrap();
        let snap = sample_snapshot();
        server.push_snapshot(&snap);

        // Wrong token must fail to receive snapshot
        let bad = IpcClient::connect(server.port(), "wrongtoken", Arc::new(|| {})).unwrap();
        thread::sleep(Duration::from_millis(80));
        assert!(bad.latest().is_none());
        assert!(!ui_connected.load(Ordering::Relaxed));

        // Valid token receives snapshot immediately and sends commands
        let (got_snap_tx, got_snap_rx) = mpsc::channel();
        let good = IpcClient::connect(
            server.port(),
            server.token(),
            Arc::new(move || {
                let _ = got_snap_tx.send(());
            }),
        )
        .unwrap();
        got_snap_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(good.latest().unwrap().telemetry.last_udp_ping_ms, Some(19));

        good.send_cmd(&UiCommand::CopyFullLog);
        let cmd = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(cmd, UiCommand::CopyFullLog));
    }

    #[test]
    fn second_client_replaces_first_without_disconnect_race() {
        let ui_connected = Arc::new(AtomicBool::new(false));
        let disc_count = Arc::new(AtomicU64::new(0));
        let disc_c = Arc::clone(&disc_count);
        let server = IpcServer::start(
            Arc::new(|_| {}),
            Arc::new(move || {
                disc_c.fetch_add(1, Ordering::SeqCst);
            }),
            Arc::clone(&ui_connected),
        )
        .unwrap();
        server.push_snapshot(&sample_snapshot());

        let (tx1, rx1) = mpsc::channel();
        let c1 = IpcClient::connect(
            server.port(),
            server.token(),
            Arc::new(move || {
                let _ = tx1.send(());
            }),
        )
        .unwrap();
        rx1.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(ui_connected.load(Ordering::Relaxed));

        // Second client connects before first disconnects (rapid reopen)
        let (tx2, rx2) = mpsc::channel();
        let c2 = IpcClient::connect(
            server.port(),
            server.token(),
            Arc::new(move || {
                let _ = tx2.send(());
            }),
        )
        .unwrap();
        rx2.recv_timeout(Duration::from_secs(2)).unwrap();

        // Now drop c1 — must NOT clear ui_connected or fire disconnect callback!
        drop(c1);
        thread::sleep(Duration::from_millis(100));
        assert!(ui_connected.load(Ordering::Relaxed));
        assert_eq!(disc_count.load(Ordering::SeqCst), 0);

        // Push updated snapshot — c2 must receive it
        let mut s2 = sample_snapshot();
        s2.telemetry.last_udp_ping_ms = Some(42);
        server.push_snapshot(&s2);
        rx2.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(c2.latest().unwrap().telemetry.last_udp_ping_ms, Some(42));
    }
}
